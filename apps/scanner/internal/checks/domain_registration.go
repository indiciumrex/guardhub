package checks

// domain_registration: what the public registry says about the registration of
// the site's own domain (docs/checks/domain_registration.md):
//
//   - domain_expired: the registry's expiration date has passed.
//   - domain_expiring_soon: it is at most two weeks away.
//   - domain_transfer_lock_missing: neither the registrar nor the registry
//     blocks a transfer to another registrar. Judged for generic endings
//     (.com, .shop, ...) only: they all use these locks; many country
//     registries protect transfers in other ways and show nothing.
//
// One request to the registry (internal/rdap), none to the site. A registry
// that gives no date, or an ending without a public server, gives no finding.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/rdap"
)

// DomainRegistration implements the domain_registration check.
type DomainRegistration struct {
	RDAP *rdap.Client
	now  func() time.Time // tests only
}

// ID implements Check.
func (DomainRegistration) ID() string { return evidence.CheckDomainRegistration }

const (
	domainExpiringWithin = 14 * 24 * time.Hour
	// a registry that renews by itself may do so some hours after the date
	domainExpiredGrace = 24 * time.Hour
)

// Run implements Check.
func (c DomainRegistration) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	domain, ok := c.RDAP.Registrable(t.Host())
	if !ok {
		return nil, nil
	}
	d, err := c.RDAP.Domain(ctx, domain)
	if errors.Is(err, rdap.ErrNoServer) || errors.Is(err, rdap.ErrNotRegistered) {
		return nil, nil // nothing to read; the site answers, so "not registered" cannot be the whole story
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	var out []evidence.Finding
	add := func(key string, params map[string]string) {
		params["domain"] = domain
		out = append(out, evidence.New(c.ID(), key, params, evidence.KindDnsRecord, domain, registrationText(d)))
	}
	if !d.Expires.IsZero() {
		day := d.Expires.Format(time.DateOnly)
		switch left := d.Expires.Sub(now); {
		case left < -domainExpiredGrace:
			add("domain_expired", map[string]string{"expired_on": day})
			return out, nil
		case left <= domainExpiringWithin:
			add("domain_expiring_soon", map[string]string{"expires_on": day, "days_left": strconv.Itoa(max(0, int(left/(24*time.Hour))))})
		}
	}
	if genericEnding(domain) && d.ICANNProfile && len(d.Status) > 0 &&
		!d.Status["clienttransferprohibited"] && !d.Status["servertransferprohibited"] {
		add("domain_transfer_lock_missing", map[string]string{})
	}
	return out, nil
}

// genericEnding: country endings have two letters or, in other scripts, are
// encoded (xn--); the encoded generic ones are left out with them.
func genericEnding(domain string) bool {
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	return len(tld) > 2 && !strings.HasPrefix(tld, "xn--")
}

func registrationText(d *rdap.Domain) string {
	status := make([]string, 0, len(d.Status))
	for s := range d.Status {
		status = append(status, s)
	}
	sort.Strings(status)
	expires := "not given"
	if !d.Expires.IsZero() {
		expires = d.Expires.Format(time.RFC3339)
	}
	return fmt.Sprintf("Public registry entry (RDAP) of %s\nExpiration: %s\nStatus: %s", d.Name, expires,
		evidence.Truncate(strings.Join(status, ", "), 400))
}
