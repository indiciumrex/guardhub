package checks

// third_party_scripts: scripts the home page loads from a domain nobody owns
// any more (docs/checks/third_party_scripts.md). Whoever registers that domain
// decides what runs in every visitor's browser.
//
//   - script_domain_unregistered: the domain does not exist in DNS and its
//     registry says it is not registered.
//   - script_domain_lapsing: it does not exist in DNS and the registry is about
//     to delete it (redemption period or pending delete).
//   - resource_domain_unregistered / resource_domain_lapsing: the same for a
//     stylesheet or a frame (<link rel=stylesheet>, <iframe>): whoever registers
//     the domain restyles or fills part of the page (it cannot run script in it).
//
// Preloads (<link rel=preload|modulepreload>) and import-map entries are left
// out: they only fetch or name a script, so the page alone does not prove it runs.
//
// Both sources must agree, so a typo, a DNS outage or a switched-off server is
// never reported. The script's server is never contacted: the check reads the
// home page, asks the resolver and, only for a name that does not exist, the
// public registry (internal/rdap).

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/rdap"
)

// ThirdPartyScripts implements the third_party_scripts check.
type ThirdPartyScripts struct {
	RDAP *rdap.Client
}

// ID implements Check.
func (ThirdPartyScripts) ID() string { return evidence.CheckThirdPartyScripts }

const tpMaxHosts = 10 // script hosts resolved per scan

// Run implements Check.
func (c ThirdPartyScripts) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root == nil || root.StatusCode != 200 || root.RedirectRefused || !isHTMLDocument(root) {
		return nil, f.done()
	}
	page := root.URL
	own, _ := c.RDAP.Registrable(page.Hostname())

	// scripts first, then stylesheets and frames: the host cap keeps the scripts
	var hosts []string
	script := map[string]string{} // host -> its first resource
	kindOf := map[string]string{} // host -> that resource's kind
	res := subresources(page, root.Body)
	for _, pass := range []func(csResource) bool{
		func(r csResource) bool { return r.kind == "script" && javaScriptType(r.typ) },
		func(r csResource) bool { return r.kind == "stylesheet" || r.kind == "iframe" },
	} {
		for _, r := range res {
			if !pass(r) || r.integrity ||
				(page.Scheme == "https" && r.url.Scheme != "https") { // browsers block it (content_signals reports it)
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(r.url.Hostname(), "."))
			domain, ok := c.RDAP.Registrable(host)
			if !ok || domain == own || script[host] != "" {
				continue
			}
			script[host], kindOf[host] = r.url.String(), r.kind
			hosts = append(hosts, host)
		}
	}
	if len(hosts) > tpMaxHosts {
		hosts = hosts[:tpMaxHosts]
	}

	dead := map[string]string{} // domain nobody serves -> the host that leads there
	d := &dnsLookups{t: t}
	chains := &takeoverRun{t: t, d: d}
	for _, host := range hosts {
		chain, end, err := chains.cnameChain(ctx, host)
		if err != nil {
			return nil, err
		}
		if end != chainNX {
			continue // it resolves, or we could not tell
		}
		name := host
		if len(chain) > 0 {
			name = chain[len(chain)-1]
		}
		domain, ok := c.RDAP.Registrable(name)
		if !ok || domain == own || dead[domain] != "" {
			continue
		}
		gone, err := domainGone(ctx, d, domain)
		if err != nil {
			return nil, err
		}
		if gone {
			dead[domain] = host
		}
	}

	domains := make([]string, 0, len(dead))
	for domain := range dead {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	var out []evidence.Finding
	var failed error
	for _, domain := range domains {
		reg, err := c.RDAP.Domain(ctx, domain)
		key, says := "", ""
		switch {
		case errors.Is(err, rdap.ErrNotRegistered):
			key, says = "script_domain_unregistered", "not registered (HTTP 404)"
		case errors.Is(err, rdap.ErrNoServer):
			continue // this ending has no public registry server: not provable
		case errors.Is(err, rdap.ErrUnavailable):
			failed = err // the check could not finish; the other domains still count
			continue
		case err != nil:
			return out, err
		case reg.Status["redemptionperiod"] || reg.Status["pendingdelete"]:
			key, says = "script_domain_lapsing", registrationText(reg)
		default:
			continue // registered, only without DNS at the moment
		}
		host := dead[domain]
		params := map[string]string{"domain": domain, "script": evidence.Truncate(script[host], 200)}
		loads := "the script"
		if k := kindOf[host]; k != "script" {
			key = strings.Replace(key, "script_", "resource_", 1)
			params = map[string]string{"domain": domain, "resource": evidence.Truncate(script[host], 200), "kind": k}
			loads = map[string]string{"stylesheet": "the stylesheet", "iframe": "the frame"}[k]
		}
		via := ""
		if d, _ := c.RDAP.Registrable(host); d != domain {
			via = fmt.Sprintf("\n%s is an alias (CNAME) that ends at %s.", host, domain)
		}
		out = append(out, evidence.New(c.ID(), key, params,
			evidence.KindDnsRecord, domain, fmt.Sprintf("GET %s -> HTTP 200 (HTML). It loads %s\n%s%s\nDNS: %s does not exist (NXDOMAIN, asked twice).\nRegistry: %s",
				page.String(), loads, evidence.Truncate(script[host], 200), via, domain, says)))
	}
	return out, failed
}

// domainGone: the domain itself has no entry in its parent zone, twice.
func domainGone(ctx context.Context, d *dnsLookups, domain string) (bool, error) {
	for range 2 {
		if _, st, err := d.query(ctx, domain, dns.TypeNS); err != nil || st != lookupNone {
			return false, err
		}
	}
	return true, nil
}

// javaScriptType: a <script> with another type is data and is not fetched
// (HTML, "the script element").
func javaScriptType(typ string) bool {
	typ, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(typ)), ";")
	switch typ {
	case "", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript",
		"application/x-javascript", "application/x-ecmascript", "text/x-javascript", "text/x-ecmascript",
		"text/jscript", "text/livescript":
		return true
	}
	return strings.HasPrefix(typ, "text/javascript1.")
}
