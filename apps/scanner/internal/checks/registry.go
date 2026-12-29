package checks

import (
	"crypto/x509"
	"net/http"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/deps"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/rdap"
)

// Options configures the production checks. The zero value is production:
// system roots for certificate verification.
type Options struct {
	// Roots verifies certificate chains; nil = the system roots. The
	// validation lab passes its own CA (test_corpus), production never does.
	Roots *x509.CertPool
	// DNSRecursionProbe is the out-of-zone name dns_email asks nameservers
	// (default "example.com."; the internet-less lab uses a lab name).
	DNSRecursionProbe string
	// CTURL is the Certificate Transparency search endpoint of
	// subdomain_takeover ("" = crt.sh, "off" = DNS-only discovery; the lab
	// uses its own stand-in).
	CTURL string
	// StorageEndpoints: cloud_storage's lab stand-ins (nil = the providers).
	StorageEndpoints map[string]string
	// OSVURL and OSVTransport reach the OSV API for js_libraries ("" =
	// api.osv.dev; the lab uses its replay stand-in). The transport is the
	// scanner's egress transport; nil = http.DefaultTransport (tests).
	OSVURL       string
	OSVTransport http.RoundTripper
	// RDAPURL and RDAPSuffix: the registry stand-in of the lab and the ending
	// its domains are registered under. Empty = the registries themselves
	// (internal/rdap). Reached through OSVTransport as well.
	RDAPURL    string
	RDAPSuffix string
}

// siteMaxVulns caps OSV advisory detail fetches per site scan (js_libraries).
const siteMaxVulns = 100

// Registry maps check ids to checks. Adding a check = new file + one line in
// Default().
type Registry struct {
	byID  map[string]Check
	order []string
}

// NewRegistry builds a registry from checks, in the given order. It panics
// on duplicate ids or ids missing from check-ids.json (programming errors).
func NewRegistry(cs ...Check) *Registry {
	r := &Registry{byID: make(map[string]Check, len(cs))}
	for _, c := range cs {
		id := c.ID()
		if _, ok := evidence.FindingKeys[id]; !ok {
			panic("checks: id not in check-ids.json: " + id)
		}
		if into := evidence.RetiredChecks[id]; into != "" {
			panic("checks: " + id + " is retired into " + into + " (check-ids.json retired_into)")
		}
		if _, dup := r.byID[id]; dup {
			panic("checks: duplicate check id: " + id)
		}
		r.byID[id] = c
		r.order = append(r.order, id)
	}
	return r
}

// Default returns every production check in catalog order.
func Default() *Registry { return DefaultWith(Options{}) }

// DefaultWith is Default with injected options (validation lab).
func DefaultWith(o Options) *Registry {
	transport := o.OSVTransport
	if transport == nil {
		transport = http.DefaultTransport
	}
	registries := rdap.New(o.RDAPURL, o.RDAPSuffix, transport, 10*time.Second)
	tlsCert := NewTLSCert()
	tlsCert.Roots = o.Roots
	return NewRegistry(
		SecurityHeaders{},
		tlsCert,
		OpenAdmin{},
		DefaultCreds{},
		InfoLeak{},
		TLSConfig{Roots: o.Roots},
		HTTPHardening{},
		DNSEmail{RecursionProbe: o.DNSRecursionProbe},
		SubdomainTakeover{CTURL: o.CTURL},
		TLSDepth{Roots: o.Roots},
		HeaderQuality{},
		DNSDepth{Roots: o.Roots},
		CookieDepth{},
		ExposedFiles{},
		JSLibraries{OSV: deps.NewOSV(o.OSVURL, transport, 20*time.Second, siteMaxVulns)},
		ContentSignals{},
		JSSecrets{},
		ComputeConsole{},
		SourceMaps{},
		CloudStorage{Endpoints: o.StorageEndpoints},
		GraphQLExposure{},
		SecurityTxt{},
		ExposedServices{},
		WeakSigningKeys{},
		CMSExposure{OSV: deps.NewOSV(o.OSVURL, transport, 20*time.Second, siteMaxVulns)},
		FormSecurity{},
		BaaSConfig{},
		OIDCConfig{},
		SSHConfig{},
		DomainRegistration{RDAP: registries},
		ThirdPartyScripts{RDAP: registries},
	)
}

// Get returns the check with id.
func (r *Registry) Get(id string) (Check, bool) {
	c, ok := r.byID[id]
	return c, ok
}

// IDs returns the registered ids in registration order.
func (r *Registry) IDs() []string {
	return append([]string(nil), r.order...)
}
