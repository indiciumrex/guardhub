package config

import (
	"log/slog"
	"testing"
	"time"
)

func lookupFrom(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := FromLookup(lookupFrom(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RequestTimeout != 10*time.Second || cfg.HostRPS != 4 || cfg.HostBurst != 2 ||
		cfg.MaxRequestsPerScan != 220 || cfg.Workers != 4 || cfg.CheckConcurrency != 3 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.LogLevel != slog.LevelInfo || cfg.RedisURL == "" || cfg.ConsumerName == "" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if len(cfg.AllowPrivateHosts) != 0 {
		t.Fatalf("allowlist must be empty by default")
	}
}

func TestOverrides(t *testing.T) {
	cfg, err := FromLookup(lookupFrom(map[string]string{
		"REDIS_URL":                     "redis://redis:6379/0",
		"LOG_LEVEL":                     "debug",
		"SCANNER_REQUEST_TIMEOUT":       "5",
		"SCANNER_HOST_RPS":              "2.5",
		"SCANNER_MAX_REQUESTS_PER_SCAN": "40",
		"SCANNER_WORKERS":               "8",
		"SCANNER_CHECK_CONCURRENCY":     "2",
		"SCANNER_ALLOW_PRIVATE_HOSTS":   " demo-target , Localhost ,",
		"SCANNER_CONSUMER_NAME":         "scanner-1",
		"SCANNER_VERIFY_DEADLINE":       "1500ms",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RedisURL != "redis://redis:6379/0" || cfg.LogLevel != slog.LevelDebug ||
		cfg.RequestTimeout != 5*time.Second || cfg.HostRPS != 2.5 || cfg.MaxRequestsPerScan != 40 ||
		cfg.Workers != 8 || cfg.CheckConcurrency != 2 || cfg.ConsumerName != "scanner-1" ||
		cfg.VerifyDeadline != 1500*time.Millisecond {
		t.Fatalf("overrides not applied: %+v", cfg)
	}
	if len(cfg.AllowPrivateHosts) != 2 || cfg.AllowPrivateHosts[0] != "demo-target" || cfg.AllowPrivateHosts[1] != "localhost" {
		t.Fatalf("allowlist parsed wrong: %#v", cfg.AllowPrivateHosts)
	}
}

func TestInvalidValues(t *testing.T) {
	for k, v := range map[string]string{
		"SCANNER_HOST_RPS":        "-1",
		"SCANNER_WORKERS":         "0",
		"SCANNER_REQUEST_TIMEOUT": "abc",
		"LOG_LEVEL":               "loud",
		"SCANNER_CT_URL":          "ftp://ct.example",
		"SCANNER_RDAP_URL":        "rdap.example",
	} {
		if _, err := FromLookup(lookupFrom(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%q: expected error", k, v)
		}
	}
}

func TestCTURL(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", ""}, {"off", "off"}, {"  https://ct.example/	", "https://ct.example/"},
	} {
		cfg, err := FromLookup(lookupFrom(map[string]string{"SCANNER_CT_URL": c.in}))
		if err != nil || cfg.CTURL != c.want {
			t.Errorf("SCANNER_CT_URL=%q: got %q %v", c.in, cfg.CTURL, err)
		}
	}
}

func TestOOBCollaborator(t *testing.T) {
	ok := map[string]string{
		"SCANNER_ACTIVE_OOB_URL":         "https://q.oob.example.net/",
		"SCANNER_ACTIVE_OOB_DOMAIN":      " OOB.Example.NET. ",
		"SCANNER_ACTIVE_OOB_SECRET_FILE": "/run/guardhub-oob/secret",
	}
	cfg, err := FromLookup(lookupFrom(ok))
	if err != nil || cfg.ActiveOOBDomain != "oob.example.net" || cfg.ActiveOOBURL != "https://q.oob.example.net" ||
		cfg.ActiveOOBSecretFile != "/run/guardhub-oob/secret" {
		t.Fatalf("%+v %v", cfg, err)
	}
	bad := []map[string]string{
		{"SCANNER_ACTIVE_OOB_DOMAIN": "oob.example.net", "SCANNER_ACTIVE_OOB_SECRET_FILE": "/s"},                                                       // no query API
		{"SCANNER_ACTIVE_OOB_DOMAIN": "oob.example.net", "SCANNER_ACTIVE_OOB_URL": "http://q.oob.example.net", "SCANNER_ACTIVE_OOB_SECRET_FILE": "/s"}, // not https
		{"SCANNER_ACTIVE_OOB_DOMAIN": "oob.example.net", "SCANNER_ACTIVE_OOB_URL": "https://q.oob.example.net"},                                        // no secret
		{"SCANNER_ACTIVE_OOB_DOMAIN": "oob/../x", "SCANNER_ACTIVE_OOB_URL": "https://q.oob.example.net", "SCANNER_ACTIVE_OOB_SECRET_FILE": "/s"},
		{"SCANNER_ACTIVE_OOB_DOMAIN": "localhost", "SCANNER_ACTIVE_OOB_URL": "https://q.oob.example.net", "SCANNER_ACTIVE_OOB_SECRET_FILE": "/s"},
	}
	for _, m := range bad {
		if _, err := FromLookup(lookupFrom(m)); err == nil {
			t.Errorf("%v: expected error", m)
		}
	}
	if cfg, err := FromLookup(lookupFrom(map[string]string{"SCANNER_ACTIVE_OOB_URL": "http://oob.lab.test"})); err != nil || cfg.ActiveOOBDomain != "" {
		t.Fatalf("lab collaborator: %+v %v", cfg, err) // the lab protocol is unchanged
	}
}

func TestIntelSettings(t *testing.T) {
	cfg, err := FromLookup(lookupFrom(map[string]string{}))
	if err != nil || !cfg.IntelEnabled || cfg.IntelInterval != DefaultIntelInterval {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	cfg, err = FromLookup(lookupFrom(map[string]string{"SCANNER_INTEL_ENABLED": "false", "SCANNER_INTEL_INTERVAL": "6h"}))
	if err != nil || cfg.IntelEnabled || cfg.IntelInterval != 6*time.Hour {
		t.Fatalf("overrides: %+v %v", cfg, err)
	}
	for _, bad := range []map[string]string{
		{"SCANNER_INTEL_ENABLED": "yes"},
		{"SCANNER_INTEL_INTERVAL": "10m"},
		{"SCANNER_INTEL_INTERVAL": "soon"},
	} {
		if _, err := FromLookup(lookupFrom(bad)); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}
