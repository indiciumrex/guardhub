package deps

import "testing"

func TestCompareWordPress(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.10.0.4", "1.9.9.9", 1, true},
		{"6.8", "6.8.0", 0, true},
		{"5.4.1", "5.4.2", -1, true},
		{"1.8.1.3", "1.8.1.2", 1, true},
		{"2.0-beta", "2.0", 0, false},
		{"trunk", "1.0", 0, false},
		{"1.2.3.4.5", "1.0", 0, false},
		{"01.2", "1.2", 0, false},
	} {
		got, ok := Compare(EcosystemWPPlugin, tc.a, tc.b)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAffectsWordPress(t *testing.T) {
	rec := func(eco, name, typ string, events ...map[string]string) *Vuln {
		v := &Vuln{ID: "CVE-2099-1"}
		a := Affected{Ranges: []Range{{Type: typ, Events: events}}}
		a.Package.Ecosystem, a.Package.Name = eco, name
		v.Affected = []Affected{a}
		return v
	}
	plugin := func(v string) Package { return Package{Ecosystem: EcosystemWPPlugin, Name: "wpforms-lite", Version: v} }
	in0 := map[string]string{"introduced": "0"}
	for _, tc := range []struct {
		name            string
		pkg             Package
		r               *Vuln
		affected, known bool
	}{
		{"below fixed", plugin("1.8.1.2"), rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", in0, map[string]string{"fixed": "1.8.1.3"}), true, true},
		{"at fixed", plugin("1.8.1.3"), rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", in0, map[string]string{"fixed": "1.8.1.3"}), false, true},
		{"at last_affected", plugin("1.10.0.4"), rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", in0, map[string]string{"last_affected": "1.10.0.4"}), true, true},
		{"above last_affected", plugin("1.10.0.5"), rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", in0, map[string]string{"last_affected": "1.10.0.4"}), false, true},
		{"below introduced", plugin("3.5.9"), rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", map[string]string{"introduced": "3.6.0"}, map[string]string{"last_affected": "3.6.0"}), false, true},
		{"another ecosystem", plugin("1.0"), rec(EcosystemWPTheme, "wpforms-lite", "ECOSYSTEM", in0, map[string]string{"fixed": "9"}), false, false},
		{"another name", plugin("1.0"), rec(EcosystemWPPlugin, "wpforms", "ECOSYSTEM", in0, map[string]string{"fixed": "9"}), false, false},
		{"GIT only", plugin("1.0"), rec(EcosystemWPPlugin, "wpforms-lite", "GIT", in0, map[string]string{"fixed": "7bb6134da7917fef23cd185831574c264fe6b1f0"}), false, false},
		{"an event that does not parse", plugin("1.0"), rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", in0, map[string]string{"fixed": "2.0-rc1"}), false, false},
		{"a version that does not parse", plugin("trunk"), rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", in0, map[string]string{"fixed": "9"}), false, false},
	} {
		affected, known := Affects(tc.pkg, tc.r)
		if affected != tc.affected || known != tc.known {
			t.Errorf("%s: Affects = %v, %v; want %v, %v", tc.name, affected, known, tc.affected, tc.known)
		}
	}
	w := rec(EcosystemWPPlugin, "wpforms-lite", "ECOSYSTEM", in0)
	w.Withdrawn = "2026-01-01T00:00:00Z"
	if a, k := Affects(plugin("1.0"), w); a || k {
		t.Error("a withdrawn record counted")
	}
}
