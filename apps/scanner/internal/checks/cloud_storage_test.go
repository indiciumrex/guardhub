package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

func TestBucketRefs(t *testing.T) {
	page := []byte(`<img src="https://shop-assets.s3.amazonaws.com/logo.png">
<img src="https://cdn-eu.s3.eu-west-1.amazonaws.com/a.jpg">
<a href="https://s3.us-east-2.amazonaws.com/press-kit/kit.zip">kit</a>
<script src="https://shopdata.blob.core.windows.net/public/app.js"></script>
<a href="https://S3-ASSETS.s3-us-west-2.amazonaws.com/x">mixed case</a>`)
	got := map[string]bool{}
	for _, b := range bucketRefs(page) {
		got[b.provider+":"+b.label()] = true
	}
	for _, want := range []string{"s3:shop-assets", "s3:cdn-eu", "s3:press-kit", "azure:shopdata/public", "s3:s3-assets"} {
		if !got[want] {
			t.Errorf("missed %s (got %v)", want, got)
		}
	}
	// look-alikes: other hosts, too-short names, a name embedded in prose
	for _, s := range []string{
		`https://shop.s3.amazonaws.com.evil.example/x`,
		`https://shop.s3.amazonaws.community/x`,
		`https://x.s3.amazonaws.com/`,
		`https://s3.amazonaws.com/ab/`,
		`https://acct.blob.core.windows.net.evil.example/c/`,
		`https://acct.blob.core.windows.net/$web/index.html`,
		`see s3.amazonaws.com docs`,
	} {
		if refs := bucketRefs([]byte(s)); len(refs) != 0 {
			t.Errorf("look-alike %q gave %v", s, refs)
		}
	}
	// at most cloudStorageMaxBuckets
	var many strings.Builder
	for _, n := range []string{"aaa1", "aaa2", "aaa3", "aaa4", "aaa5", "aaa6", "aaa7"} {
		many.WriteString(`https://` + n + `.s3.amazonaws.com/x `)
	}
	if n := len(bucketRefs([]byte(many.String()))); n != cloudStorageMaxBuckets {
		t.Errorf("want %d buckets at most, got %d", cloudStorageMaxBuckets, n)
	}
}

const (
	s3List = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<Name>shop-assets</Name><Prefix></Prefix><KeyCount>1</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>true</IsTruncated>` +
		`<Contents><Key>backups/db-2026.sql.gz</Key><Size>91</Size></Contents></ListBucketResult>`
	s3Denied   = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`
	s3NoBucket = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>`
	azureList  = `<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint="https://shopdata.blob.core.windows.net/" ContainerName="public">` +
		`<MaxResults>1</MaxResults><Blobs><Blob><Name>exports/customers.csv</Name></Blob></Blobs><NextMarker/></EnumerationResults>`
)

func TestListingAllowed(t *testing.T) {
	s3 := bucketRef{provider: "s3", bucket: "shop-assets"}
	az := bucketRef{provider: "azure", account: "shopdata", bucket: "public"}
	if ok, entries := listingAllowed(s3, resp(200, "application/xml", s3List)); !ok || !entries {
		t.Error("S3 public listing not recognised")
	}
	if ok, entries := listingAllowed(az, resp(200, "application/xml", azureList)); !ok || !entries {
		t.Error("Azure public listing not recognised")
	}
	for name, c := range map[string]struct {
		b bucketRef
		r *probe.Response
	}{
		"403 AccessDenied":            {s3, resp(403, "application/xml", s3Denied)},
		"404 NoSuchBucket":            {s3, resp(404, "application/xml", s3NoBucket)},
		"200 listing of another name": {bucketRef{provider: "s3", bucket: "other"}, resp(200, "application/xml", s3List)},
		"200 HTML page":               {s3, resp(200, "text/html", "<html>ListBucketResult</html>")},
		"200 error document":          {s3, resp(200, "application/xml", s3Denied)},
		"azure 404":                   {az, resp(404, "application/xml", `<Error><Code>ResourceNotFound</Code></Error>`)},
		"azure other container":       {bucketRef{provider: "azure", account: "shopdata", bucket: "private"}, resp(200, "application/xml", azureList)},
	} {
		if ok, _ := listingAllowed(c.b, c.r); ok {
			t.Errorf("reported %s", name)
		}
	}
}

// End to end against stand-in endpoints: only the referenced, listable bucket is
// reported; one request per bucket; no object name reaches the evidence.
func TestCloudStorageRun(t *testing.T) {
	var listCalls int
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		listCalls++
		if r.Method != http.MethodGet || r.URL.Query().Get("max-keys") != "1" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/shop-assets":
			_, _ = w.Write([]byte(s3List))
		case "/private-bucket":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(s3Denied))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(s3NoBucket))
		}
	}))
	defer storage.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<img src="https://shop-assets.s3.amazonaws.com/logo.png">` +
			`<img src="https://private-bucket.s3.amazonaws.com/a.png"><img src="https://gone-bucket.s3.amazonaws.com/b.png">`))
	}))
	defer site.Close()
	su, _ := url.Parse(site.URL)
	pc := probe.New(probe.Options{Timeout: 3 * time.Second, AllowPrivateHosts: []string{"127.0.0.1"}, MaxRequests: 50})
	defer pc.Close()
	c := CloudStorage{Endpoints: map[string]string{"s3": storage.URL}}
	fs, err := c.Run(context.Background(), Target{Origin: su, Probe: pc})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Params["bucket"] != "shop-assets" || fs[0].Params["provider"] != "s3" {
		t.Fatalf("want one finding for shop-assets, got %+v", fs)
	}
	if listCalls != 3 {
		t.Errorf("want one list request per referenced bucket (3), got %d", listCalls)
	}
	all := fs[0].Evidence.RedactedPayload + fs[0].Evidence.Location
	if strings.Contains(all, "backups") || strings.Contains(all, "db-2026") {
		t.Errorf("an object name leaked into the evidence: %q", all)
	}
}
