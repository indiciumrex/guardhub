package queue

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/checks"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// spender GETs distinct paths until it has made want requests or the probe
// refuses one; it reports one finding per answered request.
type spender struct {
	id   string
	want int
	got  *int
}

func (s spender) ID() string { return s.id }

func (s spender) Run(ctx context.Context, t checks.Target) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for i := 0; i < s.want; i++ {
		if _, err := t.Probe.Get(ctx, t.URL(fmt.Sprintf("/%s/%d", s.id, i))); err != nil {
			*s.got = len(out)
			return out, err
		}
		out = append(out, evidence.Finding{CheckID: s.id})
	}
	*s.got = len(out)
	return out, nil
}

type bulkSpender struct{ spender }

func (bulkSpender) BulkProbe() {}

// A bulk prober registered first still runs last, spends only what the other
// checks leave, and is reported done with what it found; the checks after it
// in registry order get their full share.
func TestBulkProberRunsLastAndYields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	var bulkGot, aGot, bGot int
	reg := checks.NewRegistry(
		bulkSpender{spender{id: evidence.CheckOpenAdmin, want: 100, got: &bulkGot}},
		spender{id: evidence.CheckSecurityHeaders, want: 12, got: &aGot},
		spender{id: evidence.CheckInfoLeak, want: 14, got: &bGot},
	)
	client := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		BackoffBase: time.Millisecond, Timeout: 2 * time.Second, MaxRequests: 40})
	defer client.Close()
	target, err := checks.NewTarget(srv.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Registry: reg}
	_, results := s.RunChecks(context.Background(), target, reg.IDs())
	if aGot != 12 || bGot != 14 {
		t.Fatalf("non-bulk checks starved: security_headers %d/12, info_leak %d/14", aGot, bGot)
	}
	if bulkGot != 40-12-14 {
		t.Fatalf("bulk prober spent %d requests, want the 14 left", bulkGot)
	}
	for _, r := range results {
		if r.Status != "done" {
			t.Errorf("%s: status %s (error %v), want done", r.CheckID, r.Status, r.Error)
		}
	}
	if got := client.RequestsUsed(); got != 40 {
		t.Fatalf("requests used %d, want the whole budget (40)", got)
	}
}

// Held budget: while a non-bulk check is still to run, a bulk prober stops at
// the held line even though the scan budget is not spent.
func TestBulkProberLeavesHeldBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	client := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		BackoffBase: time.Millisecond, Timeout: 2 * time.Second, MaxRequests: heldPerCheck + 5})
	defer client.Close()
	target, err := checks.NewTarget(srv.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	var bulkGot, otherGot int
	s := &Service{Registry: checks.NewRegistry(
		bulkSpender{spender{id: evidence.CheckOpenAdmin, want: 100, got: &bulkGot}},
		spender{id: evidence.CheckInfoLeak, want: heldPerCheck, got: &otherGot},
	)}
	share := s.shareBudget(client, []string{evidence.CheckOpenAdmin, evidence.CheckInfoLeak})
	found, res := s.isolatedCheck(share.begin(context.Background(), evidence.CheckOpenAdmin), evidence.CheckOpenAdmin, target)
	if bulkGot != 5 || len(found) != 5 || res.Status != "done" {
		t.Fatalf("bulk prober with info_leak still to run: spent %d, %d findings, status %s; want 5, 5, done", bulkGot, len(found), res.Status)
	}
	_, res = s.isolatedCheck(share.begin(context.Background(), evidence.CheckInfoLeak), evidence.CheckInfoLeak, target)
	share.end(evidence.CheckInfoLeak)
	if otherGot != heldPerCheck || res.Status != "done" {
		t.Fatalf("info_leak got %d of its held %d (status %s)", otherGot, heldPerCheck, res.Status)
	}
}

// reservedSpender is a bulk prober with a reserved share (checks.Reserver): it sends its first
// `reserved` requests without yielding, then yields like any bulk prober.
type reservedSpender struct {
	spender
	reserved int
	first    *int
}

func (reservedSpender) BulkProbe() {}

func (r reservedSpender) ReservedProbes() int { return r.reserved }

func (r reservedSpender) Run(ctx context.Context, t checks.Target) ([]evidence.Finding, error) {
	nc := probe.WithoutYield(ctx)
	for i := 0; i < r.reserved; i++ {
		if _, err := t.Probe.Get(nc, t.URL(fmt.Sprintf("/reserved/%d", i))); err != nil {
			return nil, err
		}
		*r.first++
	}
	return r.spender.Run(ctx, t)
}

// A merged-in check's requests (exposed_files' secret files) survive an earlier bulk prober
// (open_admin) that would otherwise spend the whole budget: its reserved share is held from
// the start of the scan, it spends that share first, and only then yields.
func TestReservedShareSurvivesAnotherBulkProber(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	var adminGot, filesGot, filesFirst, hdrGot int
	reg := checks.NewRegistry(
		bulkSpender{spender{id: evidence.CheckOpenAdmin, want: 100, got: &adminGot}},
		spender{id: evidence.CheckSecurityHeaders, want: 5, got: &hdrGot},
		reservedSpender{spender: spender{id: evidence.CheckExposedFiles, want: 100, got: &filesGot}, reserved: 9, first: &filesFirst},
	)
	client := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		BackoffBase: time.Millisecond, Timeout: 2 * time.Second, MaxRequests: 40})
	defer client.Close()
	target, err := checks.NewTarget(srv.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Registry: reg}
	_, results := s.RunChecks(context.Background(), target, reg.IDs())
	if hdrGot != 5 || filesFirst != 9 {
		t.Fatalf("security_headers %d/5, exposed_files reserved %d/9", hdrGot, filesFirst)
	}
	if adminGot != 40-5-9 {
		t.Fatalf("open_admin spent %d, want %d (the budget minus both held shares)", adminGot, 40-5-9)
	}
	for _, r := range results {
		if r.Status != "done" {
			t.Errorf("%s: status %s (error %v), want done", r.CheckID, r.Status, r.Error)
		}
	}
}

// The reserved share is held against the bulk probers before the reserver,
// not against the reserver's own list: alone, it spends the whole remainder.
func TestReservedShareIsNotLostToTheReserversOwnList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	var filesGot, filesFirst, hdrGot int
	reg := checks.NewRegistry(
		spender{id: evidence.CheckSecurityHeaders, want: 5, got: &hdrGot},
		reservedSpender{spender: spender{id: evidence.CheckExposedFiles, want: 100, got: &filesGot}, reserved: 9, first: &filesFirst},
	)
	client := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		BackoffBase: time.Millisecond, Timeout: 2 * time.Second, MaxRequests: 40})
	defer client.Close()
	target, err := checks.NewTarget(srv.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Registry: reg}
	s.RunChecks(context.Background(), target, reg.IDs())
	if hdrGot != 5 || filesFirst != 9 || filesFirst+filesGot != 40-5 {
		t.Fatalf("security_headers %d/5, exposed_files reserved %d/9, total %d/%d", hdrGot, filesFirst, filesFirst+filesGot, 40-5)
	}
}
