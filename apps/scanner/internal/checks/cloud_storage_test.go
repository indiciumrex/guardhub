package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

func TestScopedNames(t *testing.T) {
	page := []byte(`<img src="https://media.example.test/logo.png">
<script src="https://FILES.example.test/public/app.js"></script>
<a href="https://files.example.test/press/kit.zip">kit</a>
<img src="https://example.test/static/a.png">
<img src="https://shop-assets.s3.amazonaws.com/logo.png">
<img src="https://media.example.test.evil.example/x.png">
<img src="https://example.test.evil.example/x.png">
<img src="https://sibling.test/x.png">`)
	names, segs := scopedNames(page, "example.test")
	if strings.Join(names, ",") != "example.test,files.example.test,media.example.test" {
		t.Fatalf("names %v", names)
	}
	if strings.Join(segs["files.example.test"], ",") != "press,public" {
		t.Errorf("segments %v", segs)
	}
	var many strings.Builder
	for i := range 12 {
		many.WriteString("https://n" + string(rune('a'+i)) + ".example.test/ ")
	}
	if n, _ := scopedNames([]byte(many.String()), "example.test"); len(n) != cloudStorageMaxNames {
		t.Errorf("want %d names at most, got %d", cloudStorageMaxNames, len(n))
	}
}

func TestBucketsBehind(t *testing.T) {
	for _, c := range []struct {
		chain []string
		segs  []string
		want  string
	}{
		{[]string{"shop-assets.s3.amazonaws.com"}, nil, "s3:shop-assets"},
		{[]string{"media.example.test.s3.eu-west-1.amazonaws.com"}, nil, "s3:media.example.test"},
		{[]string{"d1.cloudfront.net", "site.s3-website-eu-west-1.amazonaws.com"}, nil, "s3:site"},
		{[]string{"shopdata.blob.core.windows.net"}, []string{"public", "bad_name"}, "azure:shopdata/public"},
		{[]string{"shopdata.blob.core.windows.net"}, nil, ""},
		{[]string{"s3.amazonaws.com"}, nil, ""},
		{[]string{"shop.s3.amazonaws.com.evil.example"}, nil, ""},
		{[]string{"acct.web.core.windows.net"}, []string{"public"}, ""},
		{[]string{"lb.example.net"}, nil, ""},
		{[]string{"c.storage.googleapis.com."}, []string{"public"}, "gcs:x.example.test"},
		{[]string{"cdn.example.net", "c.storage.googleapis.com"}, nil, "gcs:x.example.test"},
		{[]string{"storage.googleapis.com"}, nil, ""},
		{[]string{"c.storage.googleapis.com.evil.example"}, nil, ""},
		{[]string{"evil-c.storage.googleapis.com"}, nil, ""},
	} {
		var got []string
		for _, b := range bucketsBehind("x.example.test", c.chain, c.segs) {
			got = append(got, b.provider+":"+b.label())
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%v: got %v want %q", c.chain, got, c.want)
		}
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
	gcs := bucketRef{provider: "gcs", bucket: "assets.example.test"}
	if ok, entries := listingAllowed(gcs, resp(200, "application/xml", strings.ReplaceAll(s3List, "shop-assets", "assets.example.test"))); !ok || !entries {
		t.Error("GCS public listing not recognised")
	}
	if ok, _ := listingAllowed(gcs, resp(200, "application/xml", s3List)); ok {
		t.Error("a GCS listing of another bucket was accepted")
	}
	empty := `<ListBucketResult><Name>shop-assets</Name><KeyCount>0</KeyCount></ListBucketResult>`
	if ok, entries := listingAllowed(s3, resp(200, "application/xml", empty)); !ok || entries {
		t.Error("an empty S3 listing is allowed listing without entries")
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

// End to end below the root fetch: a fake resolver gives the CNAMEs, a
// stand-in endpoint the storage. Only buckets behind names under the verified
// host are asked, one request each; a raw bucket URL and a sibling's name are
// never asked; an empty listing is medium, one with entries high; no object
// name reaches the evidence.
func TestCloudStorageScan(t *testing.T) {
	var asked []string
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if r.Method != http.MethodGet || (r.URL.Query().Get("max-keys") != "1" && r.URL.Query().Get("maxresults") != "1") {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/gh-pub", "/gh-raw":
			_, _ = w.Write([]byte(strings.ReplaceAll(s3List, "shop-assets", strings.TrimPrefix(r.URL.Path, "/"))))
		case "/gh-empty":
			_, _ = w.Write([]byte(`<ListBucketResult><Name>gh-empty</Name><KeyCount>0</KeyCount></ListBucketResult>`))
		case "/public":
			_, _ = w.Write([]byte(azureList))
		case "/assets.example.test", "/gcs-raw":
			if r.URL.Query().Get("list-type") != "2" {
				t.Errorf("GCS list request without list-type=2: %s", r.URL)
			}
			_, _ = w.Write([]byte(strings.ReplaceAll(s3List, "shop-assets", strings.TrimPrefix(r.URL.Path, "/"))))
		case "/gh-priv":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(s3Denied))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(s3NoBucket))
		}
	}))
	defer storage.Close()
	page := []byte(`<img src="https://media.example.test/logo.png"><img src="https://empty.example.test/a.png">` +
		`<script src="https://files.example.test/public/app.js"></script><img src="https://priv.example.test/b.png">` +
		`<img src="https://gh-raw.s3.amazonaws.com/c.png"><img src="https://media.sibling.test/d.png">` +
		`<img src="https://assets.example.test/e.png"><img src="https://storage.googleapis.com/gcs-raw/f.png">`)
	d := newFakeDNS(t)
	d.configure(func(f *fakeDNS) {
		f.add("media.example.test. 300 IN CNAME gh-pub.s3.amazonaws.com.", "gh-pub.s3.amazonaws.com. 300 IN A 192.0.2.10",
			"empty.example.test. 300 IN CNAME gh-empty.s3.us-east-2.amazonaws.com.", "gh-empty.s3.us-east-2.amazonaws.com. 300 IN A 192.0.2.10",
			"files.example.test. 300 IN CNAME shopdata.blob.core.windows.net.", "shopdata.blob.core.windows.net. 300 IN A 192.0.2.11",
			"priv.example.test. 300 IN CNAME gh-priv.s3.amazonaws.com.", "gh-priv.s3.amazonaws.com. 300 IN A 192.0.2.10",
			"media.sibling.test. 300 IN CNAME gh-sib.s3.amazonaws.com.", "gh-sib.s3.amazonaws.com. 300 IN A 192.0.2.10",
			"assets.example.test. 300 IN CNAME c.storage.googleapis.com.", "c.storage.googleapis.com. 300 IN A 192.0.2.12")
	})
	su, _ := url.Parse(storage.URL)
	pc := probe.New(probe.Options{Timeout: 3 * time.Second, AllowPrivateHosts: []string{"127.0.0.1"}, MaxRequests: 50, DNSServer: d.addr})
	defer pc.Close()
	c := CloudStorage{Endpoints: map[string]string{"s3": storage.URL, "azure": storage.URL, "gcs": storage.URL}}
	fs, err := c.scan(context.Background(), Target{Origin: su, Probe: pc}, "example.test", page)
	if err != nil {
		t.Fatal(err)
	}
	validateFindings(t, fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.FindingKey+":"+f.Params["provider"]+":"+f.Params["bucket"])
		all := f.Evidence.RedactedPayload + f.Evidence.Location
		if strings.Contains(all, "backups") || strings.Contains(all, "customers") {
			t.Errorf("an object name leaked into the evidence: %q", all)
		}
	}
	sort.Strings(got)
	want := "bucket_listing_public:azure:shopdata/public,bucket_listing_public:gcs:assets.example.test,bucket_listing_public:s3:gh-pub,bucket_listing_public_empty:s3:gh-empty"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v want %s", got, want)
	}
	sort.Strings(asked)
	if strings.Join(asked, ",") != "/assets.example.test,/gh-empty,/gh-priv,/gh-pub,/public" {
		t.Errorf("asked %v: one request per in-scope bucket, never the raw URL's or the sibling's", asked)
	}
}
