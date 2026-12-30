// Package gateway is the enforcement layer. Every protected service sits
// behind one gateway process: clients connect to the gateway, the gateway
// runs the STARTTLS upgrade (or implicit TLS) itself, sees which key-exchange
// group was negotiated, applies the one shared policy (switches, allowlist,
// schedule), logs the decision, and only then connects the client to the
// real server on a private address.
package gateway

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/silvieon/pqcgate/internal/logx"
	"github.com/silvieon/pqcgate/internal/policy"
)

// Gateway runs all listeners from one config.
type Gateway struct {
	cfg      atomic.Pointer[policy.Config]
	Log      *logx.Logger
	Resolver *Resolver

	mu        sync.Mutex
	listeners []*listener
	certs     map[string]*tls.Certificate
	wg        sync.WaitGroup
	closed    atomic.Bool
	limits    connLimits
	timeouts  timeouts

	// Dial is used for backend and outbound connections (tests may replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

type listener struct {
	name string
	ln   net.Listener
	pc   net.PacketConn // UDP side of dns and kerberos listeners
}

func New(cfg *policy.Config, log *logx.Logger) *Gateway {
	g := &Gateway{Log: log, Resolver: NewResolver(), certs: map[string]*tls.Certificate{}, timeouts: defaultTimeouts()}
	d := &net.Dialer{Timeout: 30 * time.Second}
	g.Dial = d.DialContext
	g.cfg.Store(cfg)
	return g
}

func (g *Gateway) Config() *policy.Config { return g.cfg.Load() }

// Reload swaps in a new policy. Switches, schedules, allowlists, groups and
// certificates take effect for new sessions at once; listener addresses and
// backends that changed need a restart (reported, not applied).
func (g *Gateway) Reload(cfg *policy.Config) error {
	if err := g.loadCerts(cfg); err != nil {
		return err
	}
	old := g.Config()
	g.cfg.Store(cfg)
	if old != nil {
		oldL := map[string]policy.Listener{}
		for _, l := range old.Listeners {
			oldL[l.Name] = l
		}
		for _, l := range cfg.Listeners {
			if o, ok := oldL[l.Name]; !ok || o.Listen != l.Listen || o.Protocol != l.Protocol {
				g.Log.Event("reload_needs_restart", map[string]any{"listener": l.Name, "why": "new listener or changed listen/protocol"})
			}
		}
	}
	g.Log.Event("config_reloaded", nil)
	return nil
}

func (g *Gateway) loadCerts(cfg *policy.Config) error {
	m := map[string]*tls.Certificate{}
	for _, l := range cfg.Listeners {
		if l.Cert == "" {
			continue
		}
		c, err := tls.LoadX509KeyPair(l.Cert, l.Key)
		if err != nil {
			return fmt.Errorf("listener %s: %w", l.Name, err)
		}
		m[l.Name] = &c
	}
	g.mu.Lock()
	g.certs = m
	g.mu.Unlock()
	return nil
}

func (g *Gateway) cert(name string) (*tls.Certificate, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c := g.certs[name]; c != nil {
		return c, nil
	}
	return nil, fmt.Errorf("no certificate for listener %s", name)
}

// Start opens every listener. It returns once all are listening.
func (g *Gateway) Start() error {
	cfg := g.Config()
	if err := g.loadCerts(cfg); err != nil {
		return err
	}
	for _, l := range cfg.Listeners {
		udp := l.Protocol == "dns" || l.Protocol == "kerberos"
		ln, pc, err := listenPair(l.Listen, udp)
		if err != nil {
			g.Close()
			return fmt.Errorf("listener %s: %w", l.Name, err)
		}
		rl := &listener{name: l.Name, ln: ln, pc: pc}
		if udp {
			g.wg.Add(1)
			go g.udpLoop(rl, l.Protocol)
		}
		g.mu.Lock()
		g.listeners = append(g.listeners, rl)
		g.mu.Unlock()
		g.Log.Event("listening", map[string]any{"listener": l.Name, "protocol": l.Protocol, "addr": ln.Addr().String(), "switch": l.Switch, "backend": l.Backend})
		g.wg.Add(1)
		go g.acceptLoop(rl)
	}
	return nil
}

// Addr returns the bound address of a listener (useful with port 0).
func (g *Gateway) Addr(name string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, l := range g.listeners {
		if l.name == name {
			return l.ln.Addr().String()
		}
	}
	return ""
}

func (g *Gateway) Close() {
	g.closed.Store(true)
	g.mu.Lock()
	for _, l := range g.listeners {
		l.ln.Close()
		if l.pc != nil {
			l.pc.Close()
		}
	}
	g.mu.Unlock()
}

// Wait blocks until all accept loops have stopped.
func (g *Gateway) Wait() { g.wg.Wait() }

func (g *Gateway) acceptLoop(rl *listener) {
	defer g.wg.Done()
	for {
		c, err := rl.ln.Accept()
		if err != nil {
			if g.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		cfg := g.Config()
		release, limit := g.limits.admit(cfg.Limits, c.RemoteAddr())
		if limit != "" {
			g.refuseOverLimit(cfg, rl.name, limit, c)
			continue
		}
		go func() {
			defer release()
			g.handle(rl.name, c)
		}()
	}
}

func (g *Gateway) handle(name string, c net.Conn) {
	cfg := g.Config()
	spec := listenerSpec(cfg, name)
	if spec == nil {
		c.Close()
		return
	}
	s := &session{gw: g, cfg: cfg, l: *spec, client: c, id: newID(), start: time.Now()}
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		s.ip = ta.IP
	}
	defer func() {
		if r := recover(); r != nil {
			g.Log.Event("session_panic", map[string]any{"session": s.id, "listener": name, "error": fmt.Sprint(r)})
		}
		s.close()
	}()
	switch spec.Protocol {
	case "smtp", "submission":
		s.serveSMTP()
	case "smtp-outbound":
		s.serveSMTPOutbound()
	case "imap":
		s.serveIMAP()
	case "pop3":
		s.servePOP3()
	case "xmpp-c2s", "xmpp-s2s":
		s.serveXMPP()
	case "ldap":
		s.serveLDAP()
	case "tls":
		s.serveImplicitTLS()
	case "dns":
		s.serveDNSTCP()
	case "kerberos":
		s.serveKerberosTCP()
	}
}

func (g *Gateway) udpLoop(rl *listener, proto string) {
	defer g.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := rl.pc.ReadFrom(buf)
		if err != nil {
			if g.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if lim := g.Config().Limits; !g.limits.admitUDP(lim) {
			g.logLimit(rl.name, "udp", limitTotal, lim.Connections(), addr)
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func() {
			defer g.limits.releaseUDP()
			cfg := g.Config()
			spec := listenerSpec(cfg, rl.name)
			if spec == nil {
				return
			}
			ua, _ := addr.(*net.UDPAddr)
			s := &udpSession{gw: g, cfg: cfg, l: *spec, addr: addr, id: newID()}
			if ua != nil {
				s.ip = ua.IP
			}
			var out []byte
			if proto == "dns" {
				out = s.dns(pkt, false)
			} else {
				out = s.kerberos(pkt, false)
			}
			if out != nil {
				_, _ = rl.pc.WriteTo(out, addr)
			}
		}()
	}
}

// udpSession is one request/response exchange on a UDP listener.
type udpSession struct {
	gw   *Gateway
	cfg  *policy.Config
	l    policy.Listener
	addr net.Addr
	ip   net.IP
	id   string
}

func (u *udpSession) logDecision(d policy.Decision, extra map[string]any) {
	f := map[string]any{
		"session": u.id, "listener": u.l.Name, "protocol": u.l.Protocol, "switch": u.l.Switch,
		"client": u.addr.String(), "pqc": d.Compliant, "mode": d.Mode.String(),
		"switch_mode": d.OwnMode.String(), "global_mode": d.GlobalMode.String(),
		"verdict": d.Verdict, "reason": d.Reason, "allowlisted": d.Allowlisted,
	}
	if d.FromGlobal {
		f["set_by"] = "global"
	}
	for k, v := range extra {
		f[k] = v
	}
	u.gw.Log.Event("decision", f)
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// session is one client connection.
type session struct {
	gw     *Gateway
	cfg    *policy.Config
	l      policy.Listener
	client net.Conn
	ip     net.IP
	id     string
	start  time.Time

	backend net.Conn
	dec     *policy.Decision
}

func (s *session) close() {
	if s.backend != nil {
		s.backend.Close()
	}
	if s.dec != nil && !s.dec.Allow() {
		linger(s.client, s.gw.timeouts.refusedLinger)
	}
	s.client.Close()
}

func (s *session) fields() map[string]any {
	return map[string]any{
		"session":  s.id,
		"listener": s.l.Name,
		"protocol": s.l.Protocol,
		"switch":   s.l.Switch,
		"client":   s.client.RemoteAddr().String(),
	}
}

// serverTLS runs the server side of a handshake on the client connection.
func (s *session) serverTLS(raw net.Conn) (*tls.Conn, error) {
	eff := s.cfg.EffectiveAt(s.l.Switch, policy.Clock())
	ipAllow := s.cfg.IPAllowlisted(s.l.Switch, s.ip, policy.Clock()) != ""
	conf := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: s.cfg.ServerGroups(eff, ipAllow),
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.gw.cert(s.l.Name)
		},
	}
	if eff.Mode == policy.Enforce && eff.Strict && !ipAllow && eff.RequireTLS13 {
		conf.MinVersion = tls.VersionTLS13
	}
	tc := tls.Server(raw, conf)
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	err := tc.Handshake()
	_ = raw.SetDeadline(time.Time{})
	if err != nil {
		f := s.fields()
		f["error"] = err.Error()
		f["mode"] = eff.Mode.String()
		if eff.Mode == policy.Enforce && eff.Strict && !ipAllow {
			f["verdict"] = policy.VerdictReject
			f["reason"] = "strict handshake: client offered no accepted PQC group or TLS 1.3"
		}
		s.gw.Log.Event("tls_handshake_failed", f)
		return nil, err
	}
	s.client = tc
	return tc, nil
}

// decide applies the policy to what was observed and logs it.
func (s *session) decide(obs policy.Observation, peer policy.Peer, extra map[string]any) policy.Decision {
	if peer.IP == nil {
		peer.IP = s.ip
	}
	if peer.Names == nil && peer.IP != nil {
		ip := peer.IP
		peer.Names = func() []string { return s.gw.Resolver.Names(ip) }
	}
	d := s.cfg.Evaluate(s.l.Switch, peer, obs)
	s.dec = &d
	f := s.fields()
	for k, v := range extra {
		f[k] = v
	}
	f["tls"] = policy.TLSVersionName(obs.Version)
	if !obs.TLS {
		f["tls"] = "none"
	}
	f["group"] = policy.GroupName(obs.Group)
	f["pqc"] = d.Compliant
	f["mode"] = d.Mode.String()
	f["switch_mode"] = d.OwnMode.String()
	f["global_mode"] = d.GlobalMode.String()
	f["verdict"] = d.Verdict
	f["reason"] = d.Reason
	f["allowlisted"] = d.Allowlisted
	if d.FromGlobal {
		f["set_by"] = "global"
	}
	s.gw.Log.Event("decision", f)
	return d
}

// dialBackend connects to the protected server.
func (s *session) dialBackend() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, err := s.gw.Dial(ctx, "tcp", s.l.Backend)
	if err != nil {
		f := s.fields()
		f["error"] = err.Error()
		s.gw.Log.Event("backend_unreachable", f)
		return nil, err
	}
	if s.l.BackendProxyProtocol {
		h := []byte(proxyV1(s.client, b))
		if s.l.BackendProxyVersion == 2 {
			h = proxyV2(s.client)
		}
		if _, err := b.Write(h); err != nil {
			b.Close()
			return nil, err
		}
	}
	s.backend = b
	return b, nil
}

func proxyV1(client, backend net.Conn) string {
	src, ok1 := client.RemoteAddr().(*net.TCPAddr)
	dst, ok2 := client.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return "PROXY UNKNOWN\r\n"
	}
	fam := "TCP4"
	if src.IP.To4() == nil {
		fam = "TCP6"
	}
	sip, dip := src.IP.String(), dst.IP.String()
	if fam == "TCP4" {
		sip, dip = src.IP.To4().String(), dst.IP.To4().String()
		if dst.IP.To4() == nil {
			dip = "0.0.0.0"
		}
	}
	return fmt.Sprintf("PROXY %s %s %s %d %d\r\n", fam, sip, dip, src.Port, dst.Port)
}

// proxyV2 is the binary PROXY header for a TCP client.
func proxyV2(client net.Conn) []byte {
	h := []byte("\r\n\r\n\x00\r\nQUIT\n")
	src, ok1 := client.RemoteAddr().(*net.TCPAddr)
	dst, ok2 := client.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return append(h, 0x20, 0, 0, 0) // LOCAL: no addresses
	}
	fam, sip, dip := byte(0x11), src.IP.To4(), dst.IP.To4() // TCP over IPv4
	if sip == nil || dip == nil {
		fam, sip, dip = 0x21, src.IP.To16(), dst.IP.To16() // TCP over IPv6
	}
	h = append(h, 0x21, fam) // version 2, PROXY
	h = binary.BigEndian.AppendUint16(h, uint16(2*len(sip)+4))
	h = append(append(h, sip...), dip...)
	h = binary.BigEndian.AppendUint16(h, uint16(src.Port))
	return binary.BigEndian.AppendUint16(h, uint16(dst.Port))
}

// pipe copies both ways until either side closes. Any bytes already
// buffered from the client are written to the backend first. From here on the
// backend decides how long an idle client may stay; once the backend is gone,
// the client can't keep the session open.
func (s *session) pipe(client net.Conn, clientBuf *bufio.Reader, backend net.Conn, backendBuf *bufio.Reader) {
	_ = client.SetReadDeadline(time.Time{}) // left over from waiting for the first command
	done := make(chan struct{}, 2)
	go func() {
		var src io.Reader = client
		if clientBuf != nil {
			src = clientBuf
		}
		_, _ = io.Copy(backend, src)
		closeWrite(backend)
		done <- struct{}{}
	}()
	go func() {
		var src io.Reader = backend
		if backendBuf != nil {
			src = backendBuf
		}
		_, _ = io.Copy(stallWriter{client, s.gw.timeouts.stalledWrite}, src)
		closeWrite(client)
		_ = client.SetReadDeadline(time.Now().Add(s.gw.timeouts.afterBackendGone))
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	switch t := c.(type) {
	case *net.TCPConn:
		_ = t.CloseWrite()
	case *tls.Conn:
		_ = t.CloseWrite()
	default:
		_ = c.Close()
	}
}

// rejectText is the human-readable reason sent to a refused peer.
func (s *session) rejectText(d policy.Decision) string {
	groups := strings.Join(s.cfg.Defaults.PQCGroups, ", ")
	return fmt.Sprintf("PQC-secured channel required (%s); accepted groups: %s", d.Reason, groups)
}

// readLine reads a CRLF or LF terminated line, limited to max bytes.
func readLine(r *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		sb.Write(frag)
		if sb.Len() > max {
			return "", errors.New("line too long")
		}
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

func writeLine(w io.Writer, line string) error {
	_, err := io.WriteString(w, line+"\r\n")
	return err
}

// listenPair opens the TCP listener and, for UDP protocols, a UDP socket on
// the same port. With port 0 the system picks a port that is free for one
// protocol but may not be for the other. Windows reserves whole ranges per
// protocol and hands out ports in order, so retrying the same way can stay
// inside such a range: let TCP and UDP take turns at picking.
func listenPair(addr string, udp bool) (net.Listener, net.PacketConn, error) {
	if !udp {
		ln, err := net.Listen("tcp", addr)
		return ln, nil, err
	}
	_, port, _ := net.SplitHostPort(addr)
	tries := 1
	if port == "0" {
		tries = 20
	}
	var err error
	for i := 0; i < tries; i++ {
		var ln net.Listener
		var pc net.PacketConn
		if i%2 == 0 {
			if ln, err = net.Listen("tcp", addr); err != nil {
				return nil, nil, err
			}
			if pc, err = net.ListenPacket("udp", ln.Addr().String()); err == nil {
				return ln, pc, nil
			}
			err = fmt.Errorf("udp: %w", err)
			ln.Close()
			continue
		}
		if pc, err = net.ListenPacket("udp", addr); err != nil {
			return nil, nil, fmt.Errorf("udp: %w", err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			return ln, pc, nil
		}
		pc.Close()
	}
	return nil, nil, err
}
