package checks

import "github.com/hksolutions/guardhub/apps/scanner/internal/evidence"

// Handover is a finding that moved to a new module: the legacy check keeps
// reporting it until the owner runs in the same scan, so a surface is never
// unscanned while the new module is switched off, and never reported twice
// while both run.
type Handover struct {
	Check, Key, Owner string
}

// Handovers lists every finding whose surface a newer module owns, from
// check-ids.json ("owner" on a finding key, generated into evidence.FindingOwners):
// the admin console reads the same catalogue, so the two never disagree.
var Handovers = handovers()

func handovers() []Handover {
	var out []Handover
	for check, keys := range evidence.FindingOwners {
		for key, owner := range keys {
			out = append(out, Handover{Check: check, Key: key, Owner: owner})
		}
	}
	return out
}

// ApplyOwnership drops a legacy finding when its owner completed in the same
// scan (completed: the check ids that finished without error). A failed or
// absent owner leaves the legacy finding in place.
func ApplyOwnership(findings []evidence.Finding, completed map[string]bool) []evidence.Finding {
	out := findings[:0:0]
	for _, f := range findings {
		if ownedElsewhere(f, completed) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func ownedElsewhere(f evidence.Finding, completed map[string]bool) bool {
	for _, h := range Handovers {
		if f.CheckID == h.Check && f.FindingKey == h.Key && completed[h.Owner] {
			return true
		}
	}
	return false
}
