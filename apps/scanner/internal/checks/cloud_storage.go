package checks

// cloud_storage: a storage bucket that the verified site itself references and
// that lets anyone LIST its contents. Conservative by design (founder's scope,
// pending approval before it is ever switched on):
//   - Buckets come only from the site's own root page and its CSP header; no
//     name is guessed, permuted or enumerated.
//   - Only provider-shaped URLs are read: AWS S3 (virtual-hosted and
//     path-style) and Azure Blob Storage containers.
//   - At most cloudStorageMaxBuckets buckets, ONE anonymous list request each,
//     asking for a single entry (max-keys=1 / maxresults=1), through the scan's
//     probe client (GET only, rate limit, budget, address guard), redirects not
//     followed. No object is fetched; no write, ACL or permission probe.
//   - Evidence keeps the provider, the bucket name (as the site's own page shows
//     it) and whether listing returned any entry — never an object name.
// A 403/404 or any other answer is not a finding; a bucket serving the objects
// the page links to is normal and never reported.

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

const cloudStorageMaxBuckets = 5

// CloudStorage implements the cloud_storage check. Endpoints maps a provider
// ("s3", "azure") to a stand-in base URL for the validation lab; production
// leaves it empty and the providers' own endpoints are used.
type CloudStorage struct {
	Endpoints map[string]string
}

// ID implements Check.
func (CloudStorage) ID() string { return evidence.CheckCloudStorage }

type bucketRef struct {
	provider string // "s3" or "azure"
	account  string // azure storage account
	bucket   string // s3 bucket or azure container
}

func (b bucketRef) key() string { return b.provider + "|" + b.account + "|" + b.bucket }

func (b bucketRef) label() string {
	if b.provider == "azure" {
		return b.account + "/" + b.bucket
	}
	return b.bucket
}

// URL shapes. A reference must end the host/path segment with "/" or a quote,
// whitespace, ")" , "?" or "#", so a longer look-alike host never matches.
var (
	s3VirtualRe = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com(?:[/"'\s)?#]|$)`)
	s3PathRe    = regexp.MustCompile(`(?i)https?://s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:[/"'\s)?#]|$)`)
	azureBlobRe = regexp.MustCompile(`(?i)https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?)(?:[/"'\s)?#]|$)`)
	s3NameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

// bucketRefs returns the distinct provider buckets named in text, in a stable
// order, at most cloudStorageMaxBuckets.
func bucketRefs(text []byte) []bucketRef {
	seen := map[string]bucketRef{}
	add := func(b bucketRef) {
		b.bucket = strings.ToLower(b.bucket)
		b.account = strings.ToLower(b.account)
		if b.provider == "s3" && (!s3NameRe.MatchString(b.bucket) || strings.Contains(b.bucket, "..") || b.bucket == "s3") {
			return
		}
		seen[b.key()] = b
	}
	for _, m := range s3VirtualRe.FindAllSubmatch(text, -1) {
		add(bucketRef{provider: "s3", bucket: string(m[1])})
	}
	for _, m := range s3PathRe.FindAllSubmatch(text, -1) {
		add(bucketRef{provider: "s3", bucket: string(m[1])})
	}
	for _, m := range azureBlobRe.FindAllSubmatch(text, -1) {
		add(bucketRef{provider: "azure", account: string(m[1]), bucket: string(m[2])})
	}
	out := make([]bucketRef, 0, len(seen))
	for _, b := range seen {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	if len(out) > cloudStorageMaxBuckets {
		out = out[:cloudStorageMaxBuckets]
	}
	return out
}

// listURL is the one anonymous list request for b (a single entry asked for).
func (c CloudStorage) listURL(b bucketRef) string {
	if base := strings.TrimRight(c.Endpoints[b.provider], "/"); base != "" {
		switch b.provider { // lab stand-ins: path-style on the stand-in host
		case "s3":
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
	case "s3":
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
	f := newFetcher(t)
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, f.done()
	}
	text := append([]byte(strings.Join(root.Header.Values("Content-Security-Policy"), " ")+"\n"), root.Body...)
	var out []evidence.Finding
	for _, b := range bucketRefs(text) {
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
		listed := "no"
		if entries {
			listed = "yes"
		}
		out = append(out, evidence.New(c.ID(), "bucket_listing_public",
			map[string]string{"provider": b.provider, "bucket": b.label()},
			evidence.KindHttpResponse, u,
			fmt.Sprintf("The site's own page references the %s bucket %q. One anonymous list request asking for a single entry answered HTTP 200 with a listing (entries returned: %s). No object was read; object names are not kept.",
				providerName(b.provider), b.label(), listed)))
	}
	return out, f.done()
}

func providerName(p string) string {
	if p == "azure" {
		return "Azure Blob Storage"
	}
	return "Amazon S3"
}
