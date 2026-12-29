package queue

import (
	"context"
	"errors"

	"github.com/hksolutions/guardhub/apps/scanner/internal/checks"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// heldPerCheck is the part of the scan's request budget set aside for each
// check that is not a bulk prober, until it finishes. It covers what the
// other checks spend on the largest lab sites (graphql_exposure 14,
// dns_depth 15); the 220-request scan budget itself does not change.
const heldPerCheck = 16

// budgetShare runs bulk probers (checks.BulkProber) after the other checks
// and keeps them from spending the budget those checks still need.
type budgetShare struct {
	client   *probe.Client
	bulk     map[string]bool
	reserved map[string]int // bulk probers' own held share (checks.Reserver)
}

// shareBudget holds heldPerCheck requests for every non-bulk check in ids.
func (s *Service) shareBudget(client *probe.Client, ids []string) *budgetShare {
	b := &budgetShare{client: client, bulk: map[string]bool{}, reserved: map[string]int{}}
	for _, id := range ids {
		if c, ok := s.Registry.Get(id); ok && checks.IsBulk(c) {
			b.bulk[id] = true
			if n := checks.Reserved(c); n > 0 {
				b.reserved[id] = n
				client.Hold(n)
			}
		} else {
			client.Hold(heldPerCheck)
		}
	}
	return b
}

// order is the run order of ids (as indexes): every non-bulk check in the
// given order, then the bulk probers in the given order.
func (b *budgetShare) order(ids []string) []int {
	out := make([]int, 0, len(ids))
	for pass := 0; pass < 2; pass++ {
		for i, id := range ids {
			if b.bulk[id] == (pass == 1) {
				out = append(out, i)
			}
		}
	}
	return out
}

// begin returns the context check id runs with: yielding for a bulk prober.
// A bulk prober's own reserved share is released as it starts: it was held
// only against the bulk probers before it (checks run one at a time), and
// holding it through its own run would take it out of that prober's own
// yielding list as well.
func (b *budgetShare) begin(ctx context.Context, id string) context.Context {
	if !b.bulk[id] {
		return ctx
	}
	if n := b.reserved[id]; n > 0 {
		b.client.Release(n)
		delete(b.reserved, id) // released once
	}
	return probe.WithYield(ctx)
}

// end releases what was held for a non-bulk check once it has finished.
func (b *budgetShare) end(id string) {
	if !b.bulk[id] {
		b.client.Release(heldPerCheck)
	}
}

// yielded reports whether a check stopped only to leave budget to the others:
// it is done (with what it found so far), not failed.
func yielded(err error) bool { return errors.Is(err, probe.ErrBudgetYield) }
