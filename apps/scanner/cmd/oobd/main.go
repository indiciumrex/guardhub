// Command oobd is GuardHub's production out-of-band collaborator (ADR-0008 §6, docs/admin/oob.md).
//
//	oobd --domain oob.example.net --secret-file /run/oobd/secret \
//	     [--probe-listen :8080] [--api-listen :8081] [--trusted-proxy 172.16.0.0/12]
//
// It sits behind the host's reverse proxy: plain HTTP for http://<domain>/<id> (or <id>.<domain>)
// goes to the probe listener (an empty 204, recorded); https://<domain>/v1/ goes to the API
// listener (bearer secret). Interactions are kept in memory for 24 hours and written as JSON lines to stdout; no
// request body, header or secret is ever logged.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active/oobserver"
)

func main() { os.Exit(run()) }

func run() int {
	domain := flag.String("domain", "", "interaction domain: probes are http://<domain>/<id>")
	secretFile := flag.String("secret-file", "", "file holding the query bearer secret (>= 32 chars)")
	probeListen := flag.String("probe-listen", ":8080", "probe listener (inert 204)")
	apiListen := flag.String("api-listen", ":8081", "query API listener")
	trusted := flag.String("trusted-proxy", "", "comma-separated CIDRs whose X-Real-IP is believed")
	flag.Parse()

	d := strings.ToLower(strings.Trim(strings.TrimSpace(*domain), "."))
	if d == "" || strings.ContainsAny(d, "/: ") {
		log.Fatal("oobd: --domain is required (e.g. oob.example.net)")
	}
	raw, err := os.ReadFile(filepath.Clean(*secretFile))
	if err != nil {
		log.Fatal("oobd: cannot read --secret-file")
	}
	secret := []byte(strings.TrimSpace(string(raw)))
	if len(secret) < 32 {
		log.Fatal("oobd: the secret must be at least 32 characters")
	}
	var proxies []netip.Prefix
	for _, c := range strings.Split(*trusted, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			log.Fatalf("oobd: bad --trusted-proxy %q", c)
		}
		proxies = append(proxies, p)
	}

	l := &oobserver.Listener{Domain: d, Secret: secret, TrustedProxies: proxies, Log: os.Stdout}
	servers := []*http.Server{server(*probeListen, l.Probe()), server(*apiListen, l.API())}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) { errc <- s.ListenAndServe() }(s)
	}
	log.Printf("oobd: probes on %s for *.%s, query API on %s", *probeListen, d, *apiListen)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	code := 0
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("oobd: %v", err)
			code = 1
		}
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shut)
	}
	return code
}

func server(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
	}
}
