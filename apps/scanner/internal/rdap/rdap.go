// Package rdap asks the public domain registries about a domain name (RDAP,
// RFC 9082 and 9083: what WHOIS used to be). Only the domain name is sent, to
// the registry that runs its ending and to nobody else: the servers come from
// IANA's list, embedded here, never from a scanned page or a redirect.
//
// Like GitHub and OSV (ADR-0006) a registry is a fixed third-party service and
// not a scan target, so requests use the egress transport: certificates are
// verified (an answer cannot be forged on the way) and the IP guard applies.
package rdap

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	userAgent = "GuardHub-Scanner/1.0 (+https://guardhub.dev/scanner)"
	bodyCap   = 512 << 10
)

// Errors of Client.Domain.
var (
	// ErrNoServer: the ending's registry runs no RDAP server on IANA's list.
	ErrNoServer = errors.New("rdap: no registry server for this ending")
	// ErrNotRegistered: the registry says the domain does not exist (404).
	ErrNotRegistered = errors.New("rdap: domain not registered")
	// ErrUnavailable: no usable answer (network, rate limit, unexpected reply).
	ErrUnavailable = errors.New("rdap: registry gave no usable answer")
)

//go:embed servers.json
var serversJSON []byte

var servers = func() map[string]string {
	var f struct {
		Servers map[string][]string `json:"servers"`
	}
	if err := json.Unmarshal(serversJSON, &f); err != nil {
		panic("rdap: servers.json: " + err.Error())
	}
	out := map[string]string{}
	for base, tlds := range f.Servers {
		for _, t := range tlds {
			out[t] = base
		}
	}
	return out
}()

// Domain is the part of a registry's answer GuardHub uses.
type Domain struct {
	Name string
	// Status holds the status values in lower case without spaces, so that
	// "client transfer prohibited" (RFC 8056) and "clientTransferProhibited"
	// (EPP) are the same.
	Status map[string]bool
	// Expires is the registry's own expiration date (zero: not given).
	Expires time.Time
	// ICANNProfile: the registry answers by ICANN's RDAP response profile.
	ICANNProfile bool
}

// Client asks registries. The zero value is not usable; see New.
type Client struct {
	base   string // overrides the embedded list (the validation lab's stand-in)
	suffix string // an extra ending names are registered under (the lab's "lab.test")
	http   *http.Client
}

// New builds a client on transport. base "" = the registries' own servers;
// suffix is "" outside the validation lab.
func New(base, suffix string, transport http.RoundTripper, timeout time.Duration) *Client {
	if base != "" {
		base = strings.TrimRight(base, "/") + "/"
	}
	return &Client{base: base, suffix: suffix, http: &http.Client{Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Registrable returns the domain somebody registered for host ("example.co.uk"
// for "www.example.co.uk"). ok is false for IP addresses, single labels,
// endings themselves, and names a company hands out below its own domain
// ("shop.github.io"): those are not registered with a registry.
func (c *Client) Registrable(host string) (domain string, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if net.ParseIP(strings.Trim(host, "[]")) != nil || !strings.Contains(host, ".") {
		return "", false
	}
	if below, found := strings.CutSuffix(host, "."+c.suffix); c.suffix != "" && found {
		return below[strings.LastIndexByte(below, '.')+1:] + "." + c.suffix, true
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	if !icann && strings.Contains(suffix, ".") {
		return "", false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	return domain, err == nil
}

func (c *Client) server(domain string) string {
	if c.base != "" {
		return c.base
	}
	return servers[domain[strings.LastIndexByte(domain, '.')+1:]]
}

// Domain asks the registry about domain, with one request. The error is
// ErrNoServer, ErrNotRegistered, ErrUnavailable (wrapped) or the context's.
func (c *Client) Domain(ctx context.Context, domain string) (*Domain, error) {
	base := c.server(domain)
	if base == "" {
		return nil, ErrNoServer
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"domain/"+domain, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	req.Header.Set("Accept", "application/rdap+json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	// A registry answers with JSON, also when it says no. Anything else is a
	// web server or a gateway talking, and its 404 means nothing.
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if media != "application/rdap+json" && media != "application/json" {
		return nil, fmt.Errorf("%w: HTTP %d, content type %q", ErrUnavailable, resp.StatusCode, media)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrNotRegistered
	default:
		return nil, fmt.Errorf("%w: HTTP %d", ErrUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, bodyCap))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return parse(domain, body)
}

func parse(domain string, body []byte) (*Domain, error) {
	var a struct {
		Class       string   `json:"objectClassName"`
		Name        string   `json:"ldhName"`
		Status      []string `json:"status"`
		Conformance []string `json:"rdapConformance"`
		Events      []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, fmt.Errorf("%w: not RDAP JSON", ErrUnavailable)
	}
	if a.Class != "domain" || !strings.EqualFold(strings.TrimSuffix(a.Name, "."), domain) {
		return nil, fmt.Errorf("%w: the answer is not about %s", ErrUnavailable, domain)
	}
	d := &Domain{Name: domain, Status: map[string]bool{}}
	for _, s := range a.Status {
		d.Status[strings.ToLower(strings.ReplaceAll(s, " ", ""))] = true
	}
	for _, s := range a.Conformance {
		d.ICANNProfile = d.ICANNProfile || strings.HasPrefix(s, "icann_rdap_response_profile")
	}
	for _, e := range a.Events {
		// "registrar expiration" is the reseller's date, not the registry's
		if strings.EqualFold(e.Action, "expiration") {
			if t, err := time.Parse(time.RFC3339, e.Date); err == nil {
				d.Expires = t.UTC()
			}
		}
	}
	return d, nil
}
