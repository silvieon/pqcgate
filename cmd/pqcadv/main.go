// Command pqcadv is the test adversary: an on-path attacker that tries to
// push sessions off post-quantum protection (STARTTLS stripping or blocking,
// ClientHello group downgrade, TLS interception, DNSSEC signature stripping,
// forged AD bit, Kerberos etype downgrade). It only accepts loopback,
// private and link-local addresses, so it cannot be aimed at the Internet.
// It exists to test pqcgate; do not run it on production networks.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/silvieon/pqcgate/internal/adversary"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:8000", "address to accept victims on (private/loopback only)")
	target := flag.String("target", "", "real server address (private/loopback only)")
	proto := flag.String("proto", "smtp", "smtp|imap|pop3|xmpp|ldap|tls|dns|kerberos")
	attack := flag.String("attack", "strip", "attack to run (see -list)")
	cert := flag.String("cert", "", "certificate for -attack intercept")
	key := flag.String("key", "", "key for -attack intercept")
	strip := flag.String("strip-algs", "253,254", "DNSSEC algorithms removed by rrsig-strip")
	list := flag.Bool("list", false, "list attacks")
	flag.Parse()
	if *list {
		var ps []string
		for p := range adversary.Attacks {
			ps = append(ps, p)
		}
		sort.Strings(ps)
		for _, p := range ps {
			fmt.Printf("%-9s %s\n", p, strings.Join(adversary.Attacks[p], ", "))
		}
		return
	}
	c := &adversary.Config{Listen: *listen, Target: *target, Proto: *proto, Attack: *attack, Log: os.Stdout}
	for _, s := range strings.Split(*strip, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			c.StripAlgorithms = append(c.StripAlgorithms, uint8(n))
		}
	}
	if *cert != "" {
		kp, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		c.Cert = &kp
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := adversary.Run(ctx, c); err != nil {
		fmt.Fprintln(os.Stderr, "pqcadv:", err)
		os.Exit(1)
	}
}
