package queue

import (
	"errors"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

func TestParseJobValid(t *testing.T) {
	j, err := ParseJob(`{"v":1,"kind":"scan","job_id":"9b2f-1","scan_id":"5a7c-2","target":"https://Example.com/","checks":["exposed_env","security_headers"],"deadline_seconds":120,"future_field":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if j.Target != "https://example.com" || len(j.Checks) != 2 || j.Deadline() != 120*time.Second {
		t.Fatalf("%+v", j)
	}
	v, err := ParseJob(`{"v":1,"kind":"verify","job_id":"abc","target":"http://example.com:8080","token":"ghv_abc123","reply_key":"gh:verify-reply:abc"}`)
	if err != nil || v.Token != "ghv_abc123" || v.ReplyKey != "gh:verify-reply:abc" {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestDeadlineClamp(t *testing.T) {
	cases := map[int]time.Duration{0: 180 * time.Second, -5: 180 * time.Second, 30: 30 * time.Second, 300: 300 * time.Second, 9999: 300 * time.Second}
	for in, want := range cases {
		if got := (Job{DeadlineSeconds: in}).Deadline(); got != want {
			t.Errorf("deadline %d: got %v want %v", in, got, want)
		}
	}
}

func TestParseJobMalformed(t *testing.T) {
	cases := map[string]string{
		"not json":         `{{{`,
		"empty":            ``,
		"wrong version":    `{"v":2,"kind":"scan","job_id":"a","scan_id":"b","target":"https://x.test"}`,
		"unknown kind":     `{"v":1,"kind":"exploit","job_id":"a","target":"https://x.test"}`,
		"missing job_id":   `{"v":1,"kind":"scan","scan_id":"b","target":"https://x.test"}`,
		"bad scan_id":      `{"v":1,"kind":"scan","job_id":"a","scan_id":"b:evil","target":"https://x.test"}`,
		"target with path": `{"v":1,"kind":"scan","job_id":"a","scan_id":"b","target":"https://x.test/admin"}`,
		"target scheme":    `{"v":1,"kind":"scan","job_id":"a","scan_id":"b","target":"file:///etc/passwd"}`,
		"target creds":     `{"v":1,"kind":"scan","job_id":"a","scan_id":"b","target":"https://u:p@x.test"}`,
		"bad reply_key":    `{"v":1,"kind":"verify","job_id":"a","target":"https://x.test","token":"t","reply_key":"gh:jobs"}`,
		"missing token":    `{"v":1,"kind":"verify","job_id":"a","target":"https://x.test","reply_key":"gh:verify-reply:a"}`,
		"token with space": `{"v":1,"kind":"verify","job_id":"a","target":"https://x.test","token":"a b","reply_key":"gh:verify-reply:a"}`,
	}
	for name, payload := range cases {
		if _, err := ParseJob(payload); !errors.Is(err, ErrMalformedJob) {
			t.Errorf("%s: expected ErrMalformedJob, got %v", name, err)
		}
	}
	// Partial decode is kept so the API can be told.
	j, err := ParseJob(`{"v":1,"kind":"scan","job_id":"a","scan_id":"s1","target":"nope"}`)
	if err == nil || j.ScanID != "s1" {
		t.Fatalf("partial job not returned: %+v %v", j, err)
	}
}

// observe_scan (profile prompt item 3): a target without an ownership proof may
// receive observe-only checks and nothing else.
func TestParseObserveScanAllowsOnlyObserveChecks(t *testing.T) {
	ok := `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com","checks":["tls_cert","security_headers","dns_depth"]}`
	if _, err := ParseJob(ok); err != nil {
		t.Fatalf("observe-only checks refused: %v", err)
	}
	for name, payload := range map[string]string{
		"no checks":       `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com"}`,
		"path probing":    `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com","checks":["tls_cert","exposed_env"]}`,
		"credentials":     `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com","checks":["default_creds"]}`,
		"zone transfer":   `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com","checks":["dns_email"]}`,
		"active payloads": `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com","checks":["active_xss"]}`,
		"other ports":     `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com","checks":["tls_cert","exposed_services"]}`,
		"ssh port":        `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s1","target":"https://example.com","checks":["tls_cert","ssh_config"]}`,
		"bad scan_id":     `{"v":1,"kind":"observe_scan","job_id":"o1","scan_id":"s:1","target":"https://example.com","checks":["tls_cert"]}`,
	} {
		if _, err := ParseJob(payload); !errors.Is(err, ErrMalformedJob) {
			t.Errorf("%s: want ErrMalformedJob, got %v", name, err)
		}
	}
	for id := range evidence.ObserveChecks {
		if evidence.ActiveChecks[id] || evidence.RepoChecks[id] {
			t.Errorf("%s is observe-only but also active/repo", id)
		}
	}
	for _, forbidden := range []string{"exposed_env", "exposed_files", "open_admin", "default_creds", "info_leak", "dns_email", "subdomain_takeover", "js_secrets", "exposed_services", "ssh_config"} {
		if evidence.ObserveChecks[forbidden] {
			t.Errorf("%s probes, harvests or tries access: it must not be observe-only", forbidden)
		}
	}
}
