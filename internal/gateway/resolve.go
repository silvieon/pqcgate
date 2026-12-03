package gateway

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Resolver does forward-confirmed reverse DNS (for domain allowlists on
// inbound sessions) and MX lookups (outbound).
type Resolver struct {
	R     *net.Resolver
	mu    sync.Mutex
	cache map[string]rdnsEntry
}

type rdnsEntry struct {
	names []string
	exp   time.Time
}

func NewResolver() *Resolver {
	return &Resolver{R: net.DefaultResolver, cache: map[string]rdnsEntry{}}
}

// Names returns PTR names of ip whose A/AAAA records point back to ip.
// Unconfirmed PTR names are dropped: anyone controls their own PTR zone.
func (r *Resolver) Names(ip net.IP) []string {
	key := ip.String()
	r.mu.Lock()
	if e, ok := r.cache[key]; ok && time.Now().Before(e.exp) {
		r.mu.Unlock()
		return e.names
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var out []string
	ptrs, _ := r.R.LookupAddr(ctx, key)
	for _, p := range ptrs {
		p = strings.TrimSuffix(strings.ToLower(p), ".")
		addrs, err := r.R.LookupIPAddr(ctx, p)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.IP.Equal(ip) {
				out = append(out, p)
				break
			}
		}
	}
	r.mu.Lock()
	r.cache[key] = rdnsEntry{names: out, exp: time.Now().Add(10 * time.Minute)}
	r.mu.Unlock()
	return out
}

// MX returns mail exchanger hosts in preference order (RFC 5321 §5.1),
// falling back to the domain itself when there is no MX record.
func (r *Resolver) MX(ctx context.Context, domain string) ([]string, error) {
	mxs, err := r.R.LookupMX(ctx, domain)
	if err != nil || len(mxs) == 0 {
		if dnsErr, ok := err.(*net.DNSError); ok && !dnsErr.IsNotFound {
			return nil, err
		}
		return []string{domain}, nil
	}
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	out := make([]string, 0, len(mxs))
	for _, m := range mxs {
		h := strings.TrimSuffix(m.Host, ".")
		if h == "" { // null MX (RFC 7505)
			return nil, &net.DNSError{Err: "domain publishes a null MX and accepts no mail", Name: domain}
		}
		out = append(out, h)
	}
	return out, nil
}
