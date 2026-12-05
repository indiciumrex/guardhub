package checks

// compute_console: finds compute consoles reachable from the internet —
// products whose purpose is to run arbitrary code for whoever is logged in.
// First product: Jupyter (Jupyter Server / JupyterLab / Notebook 7). Each hit
// needs a product-specific signature on a 200 answer; a 401/403 never counts.
// Only GETs; no kernel is started, no code is run, no form is submitted.

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// ComputeConsole implements the compute_console check.
type ComputeConsole struct{}

// ID implements Check.
func (ComputeConsole) ID() string { return evidence.CheckComputeConsole }

// computeConsoleProbes: one group per product. The open-API probe comes first;
// when it matches, the login probe of the same product is skipped.
var computeConsoleProbes = []pathProbe{
	// /api/kernelspecs is AUTHENTICATED by default in jupyter_server (403 JSON without a
	// token): a 200 with Jupyter's own kernelspec document means authentication is off, so
	// anyone can start a kernel and run code on the server.
	{path: "/api/kernelspecs", key: "jupyter_open", product: "Jupyter", group: "jupyter", match: jupyterKernelspecsMatch},
	// The login page of a token/password-protected server: reachable, but locked.
	{path: "/login", key: "jupyter_login_exposed", product: "Jupyter", group: "jupyter", match: jupyterLoginMatch},
}

// jupyterKernelspecsMatch: a JSON object with a "default" kernel name and a
// "kernelspecs" object whose entries carry a "spec" (jupyter_server's
// /api/kernelspecs model). Parsed, not substring-matched.
func jupyterKernelspecsMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 200 || !isJSON(r) {
		return "", false
	}
	var doc struct {
		Default     string                     `json:"default"`
		Kernelspecs map[string]json.RawMessage `json:"kernelspecs"`
	}
	if err := json.Unmarshal(r.Body, &doc); err != nil || doc.Default == "" || len(doc.Kernelspecs) == 0 {
		return "", false
	}
	if _, ok := doc.Kernelspecs[doc.Default]; !ok {
		return "", false
	}
	for _, raw := range doc.Kernelspecs {
		var ks struct {
			Spec json.RawMessage `json:"spec"`
		}
		if json.Unmarshal(raw, &ks) != nil || len(ks.Spec) == 0 {
			return "", false
		}
	}
	return `Jupyter kernelspecs answered without authentication ("default" + "kernelspecs" with "spec")`, true
}

// jupyterLoginMatch: jupyter_server's login page — its password/token field and
// the Jupyter page shell (id="jupyter-main-app" or the jupyter_server brand).
func jupyterLoginMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 200 || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") {
		return "", false
	}
	if !passwordInputRe.Match(r.Body) || !bodyAll(`id="password_input"`)(r.Body) {
		return "", false
	}
	if bodyAny(`id="jupyter-main-app"`, `id="jupyter_server"`)(r.Body) {
		return `Jupyter login page (password_input + Jupyter page shell)`, true
	}
	return "", false
}

// Run implements Check.
func (c ComputeConsole) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	return runProbes(ctx, c.ID(), t, computeConsoleProbes)
}
