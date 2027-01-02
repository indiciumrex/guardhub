package checks

// cloud_storage: a storage bucket served under the verified domain (a name
// under the verified host whose DNS CNAME points at the bucket) that lets
// anyone LIST its contents. Conservative by design (founder's scope; the module
// stays off until it is approved for production):
//   - Only buckets that are a CNAME of the verified domain: the verified host
//     itself and names under it ("<host>", "*.<host>", as subdomain_takeover)
//     that the site's own root page or CSP names. A raw provider URL on the
//     page (a third party's bucket, or one not proven to be the owner's) is
//     NEVER asked. No name is guessed, permuted or enumerated.
//   - The CNAME chain (resolver, A queries, as subdomain_takeover) must reach
//     an AWS S3 bucket endpoint (<bucket>.s3[-website][.region].amazonaws.com),
//     an Azure Blob Storage account (<account>.blob.core.windows.net), or
//     Google Cloud Storage's CNAME endpoint (c.storage.googleapis.com). For
//     Azure the container is the first path segment the page itself uses on
//     that name; for GCS the bucket IS the name (Google serves a CNAME only
//     for the bucket named exactly like the host, whose domain ownership
//     Google itself verified).
//   - At most cloudStorageMaxBuckets buckets, ONE anonymous list request each,
//     asking for a single entry (max-keys=1 / maxresults=1; GCS through its
//     XML API, list-type=2), through the scan's
//     probe client (GET only, rate limit, budget, address guard), redirects not
//     followed. No object is fetched; no write, ACL or permission probe.
//   - Evidence keeps the name, its CNAME chain, the provider, the bucket and
//     whether listing returned any entry -- never an object name.
//   - Severity: listing with entries (object names disclosed) high
//     (bucket_listing_public); an empty listing medium
//     (bucket_listing_public_empty).
// A 403/404 or any other answer is not a finding.

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

const (
	cloudStorageMaxBuckets = 5
	cloudStorageMaxNames   = 8 // in-scope names resolved per scan
)

// CloudStorage implements the cloud_storage check. Endpoints maps a provider
// ("s3", "azure", "gcs") to a stand-in base URL for the validation lab; production
// leaves it empty and the providers' own endpoints are used.
type CloudStorage struct {
	Endpoints map[string]string
}

// ID implements Check.
func (CloudStorage) ID() string { return evidence.CheckCloudStorage }

type bucketRef struct {
	provider string // "s3", "azure" or "gcs"
	account  string // azure storage account
	bucket   string // s3 or gcs bucket, or azure container
	name     string // the verified-domain name whose CNAME points here
	chain    []string
}

func (b bucketRef) key() string { return b.provider + "|" + b.account + "|" + b.bucket }

func (b bucketRef) label() string {
	if b.provider == "azure" {
		return b.account + "/" + b.bucket
	}
	return b.bucket
}

var (
	// absolute URLs on the page: host and first path segment
	pageURLRe = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.-]{0,252})(?::\d{1,5})?(?:/([a-z0-9$][a-z0-9-]{0,62}))?`)
	// CNAME targets
	s3HostRe    = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:-website)?(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com$`)
	azureHostRe = regexp.MustCompile(`^([a-z0-9]{3,24})\.blob\.core\.windows\.net$`)
	gcsCNAME    = "c.storage.googleapis.com"
	// a GCS bucket named like a host: dot-separated labels, 3..222 characters
	gcsNameRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$`)
	s3NameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	containerRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$`)
)

// scopedNames returns the names under host that text names (the host itself
// first), each with the first path segments used on it, at most
// cloudStorageMaxNames, in a stable order.
func scopedNames(text []byte, host string) (names []string, segs map[string][]string) {
	segs = map[string][]string{host: nil}
	seen := map[string]map[string]bool{host: {}}
	for _, m := range pageURLRe.FindAllSubmatch(text, -1) {
		n, ok := inScope(string(m[1]), host)
		if !ok {
			continue
		}
		if seen[n] == nil {
			seen[n] = map[string]bool{}
			segs[n] = nil
		}
		if sg := strings.ToLower(string(m[2])); sg != "" && !seen[n][sg] {
			seen[n][sg] = true
			segs[n] = append(segs[n], sg)
		}
	}
	for n := range segs {
		if n != host {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	names = append([]string{host}, names...)
	if len(names) > cloudStorageMaxNames {
		names = names[:cloudStorageMaxNames]
	}
	for _, s := range segs {
		sort.Strings(s)
	}
	return names, segs
}

// bucketsBehind maps one name's CNAME chain to the buckets it serves: the
// first hop that is a provider bucket endpoint decides.
func bucketsBehind(name string, chain []string, segs []string) []bucketRef {
	for _, hop := range chain {
		h := strings.TrimSuffix(strings.ToLower(hop), ".")
		if m := s3HostRe.FindStringSubmatch(h); m != nil {
			if !s3NameRe.MatchString(m[1]) || strings.Contains(m[1], "..") {
				return nil
			}
			return []bucketRef{{provider: "s3", bucket: m[1], name: name, chain: chain}}
		}
		if h == gcsCNAME {
			if b := strings.ToLower(name); len(b) <= 222 && gcsNameRe.MatchString(b) {
				return []bucketRef{{provider: "gcs", bucket: b, name: name, chain: chain}}
			}
			return nil
		}
		if m := azureHostRe.FindStringSubmatch(h); m != nil {
			var out []bucketRef
			for _, c := range segs {
				if containerRe.MatchString(c) {
					out = append(out, bucketRef{provider: "azure", account: m[1], bucket: c, name: name, chain: chain})
				}
			}
			return out
		}
	}
	return nil
}

// listURL is the one anonymous list request for b (a single entry asked for).
func (c CloudStorage) listURL(b bucketRef) string {
	if base := strings.TrimRight(c.Endpoints[b.provider], "/"); base != "" {
		switch b.provider { // lab stand-ins: path-style on the stand-in host
		case "s3", "gcs":
			return base + "/" + url.PathEscape(b.bucket) + "?list-type=2&max-keys=1"
		case "azure":
			return base + "/" + url.PathEscape(b.bucket) + "?restype=container&comp=list&maxresults=1"
		}
	}
	switch b.provider {
	case "s3":
		return "https://" + b.bucket + ".s3.amazonaws.com/?list-type=2&max-keys=1"
	case "azure":
		return "https://" + b.account + ".blob.core.windows.net/" + url.PathEscape(b.bucket) + "?restype=container&comp=list&maxresults=1"
	case "gcs": // the XML API, path-style (a dotted bucket name has no valid TLS name under storage.googleapis.com)
		return "https://storage.googleapis.com/" + url.PathEscape(b.bucket) + "?list-type=2&max-keys=1"
	}
	return ""
}

// listingAllowed parses the provider's list-result document. It returns
// whether anonymous listing succeeded and whether any entry came back.
func listingAllowed(b bucketRef, r *probe.Response) (allowed, entries bool) {
	// The content type varies by provider (application/xml, text/xml); the
	// document's own root element is what is checked.
	if r == nil || r.StatusCode != 200 {
		return false, false
	}
	switch b.provider {
	case "s3", "gcs": // GCS's XML API answers with the S3-compatible ListBucketResult
		var doc struct {
			XMLName  xml.Name   `xml:"ListBucketResult"`
			Name     string     `xml:"Name"`
			KeyCount *int       `xml:"KeyCount"`
			Contents []struct{} `xml:"Contents"`
		}
		if xml.Unmarshal(r.Body, &doc) != nil || !strings.EqualFold(doc.Name, b.bucket) {
			return false, false
		}
		return true, len(doc.Contents) > 0 || (doc.KeyCount != nil && *doc.KeyCount > 0)
	case "azure":
		var doc struct {
			XMLName       xml.Name `xml:"EnumerationResults"`
			ContainerName string   `xml:"ContainerName,attr"`
			Blobs         struct {
				Blob []struct{} `xml:"Blob"`
			} `xml:"Blobs"`
		}
		if xml.Unmarshal(r.Body, &doc) != nil || doc.XMLName.Local != "EnumerationResults" {
			return false, false
		}
		if doc.ContainerName != "" && !strings.EqualFold(doc.ContainerName, b.bucket) {
			return false, false
		}
		return true, len(doc.Blobs.Blob) > 0
	}
	return false, false
}

// Run implements Check.
func (c CloudStorage) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	host := strings.ToLower(t.Origin.Hostname())
	if net.ParseIP(strings.Trim(host, "[]")) != nil || !strings.Contains(host, ".") {
		return nil, nil // an IP address has no names under it and no CNAME
	}
	f := newFetcher(t)
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, f.done()
	}
	text := append([]byte(strings.Join(root.Header.Values("Content-Security-Policy"), " ")+"\n"), root.Body...)
	out, err := c.scan(ctx, t, host, text)
	if err != nil {
		return out, err
	}
	return out, f.done()
}

// scan resolves the in-scope names text uses under host and asks each bucket
// behind them once.
func (c CloudStorage) scan(ctx context.Context, t Target, host string, text []byte) ([]evidence.Finding, error) {
	names, segs := scopedNames(text, host)
	r := &takeoverRun{t: t, d: &dnsLookups{t: t}}
	seen := map[string]bool{}
	var buckets []bucketRef
	for _, n := range names {
		chain, _, err := r.cnameChain(ctx, n)
		if err != nil {
			if isFatal(ctx, err) {
				return nil, err
			}
			continue // the resolver did not answer for this name: not a finding
		}
		for _, b := range bucketsBehind(n, chain, segs[n]) {
			if !seen[b.key()] && len(buckets) < cloudStorageMaxBuckets {
				seen[b.key()] = true
				buckets = append(buckets, b)
			}
		}
	}
	var out []evidence.Finding
	for _, b := range buckets {
		u := c.listURL(b)
		resp, err := t.Probe.GetNoFollow(ctx, u)
		if err != nil {
			if isFatal(ctx, err) {
				return out, err
			}
			continue // the provider did not answer: not a finding, not the target's failure
		}
		ok, entries := listingAllowed(b, resp)
		if !ok {
			continue
		}
		key, listed := "bucket_listing_public_empty", "no"
		if entries {
			key, listed = "bucket_listing_public", "yes"
		}
		out = append(out, evidence.New(c.ID(), key,
			map[string]string{"provider": b.provider, "bucket": b.label()},
			evidence.KindHttpResponse, u,
			fmt.Sprintf("Name: %s (named by the site's own page)\nCNAME chain: %s\nThat is the %s bucket %q. One anonymous list request asking for a single entry answered HTTP 200 with a listing (entries returned: %s). No object was read; object names are not kept.",
				b.name, strings.Join(append([]string{b.name}, b.chain...), " -> "), providerName(b.provider), b.label(), listed)))
	}
	return out, nil
}

func providerName(p string) string {
	switch p {
	case "azure":
		return "Azure Blob Storage"
	case "gcs":
		return "Google Cloud Storage"
	}
	return "Amazon S3"
}
