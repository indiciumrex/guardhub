package checks

import (
	"net/http"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

func resp(status int, ctype, body string) *probe.Response {
	h := http.Header{}
	h.Set("Content-Type", ctype)
	return &probe.Response{StatusCode: status, Header: h, Body: []byte(body)}
}

// jupyter_server's /api/kernelspecs model (services/kernelspecs/handlers.py).
const openKernelspecs = `{"default": "python3", "kernelspecs": {"python3": {"name": "python3", ` +
	`"spec": {"argv": ["python", "-m", "ipykernel_launcher", "-f", "{connection_file}"], ` +
	`"display_name": "Python 3 (ipykernel)", "language": "python"}, "resources": {}}}}`

func TestJupyterKernelspecsMatch(t *testing.T) {
	if _, ok := jupyterKernelspecsMatch(resp(200, "application/json", openKernelspecs)); !ok {
		t.Fatal("open Jupyter kernelspecs not matched")
	}
	negatives := map[string]*probe.Response{
		"403 with a token (the default)":      resp(403, "application/json", `{"message": "Forbidden", "reason": null}`),
		"served as HTML":                      resp(200, "text/html", openKernelspecs),
		"JSON that only mentions the words":   resp(200, "application/json", `{"doc": "default kernelspecs spec"}`),
		"default not among the kernelspecs":   resp(200, "application/json", `{"default": "r", "kernelspecs": {"python3": {"spec": {"argv": []}}}}`),
		"kernelspec entry without a spec":     resp(200, "application/json", `{"default": "python3", "kernelspecs": {"python3": {"name": "python3"}}}`),
		"empty kernelspecs":                   resp(200, "application/json", `{"default": "python3", "kernelspecs": {}}`),
		"a soft-404 JSON error from some API": resp(200, "application/json", `{"error": "not found", "status": 404}`),
		"an array (e.g. /api/kernels-like)":   resp(200, "application/json", `[]`),
		"truncated JSON":                      resp(200, "application/json", `{"default": "python3", "kernelspecs": {"python3": {"spec"`),
	}
	for name, r := range negatives {
		if _, ok := jupyterKernelspecsMatch(r); ok {
			t.Errorf("matched a look-alike: %s", name)
		}
	}
}

// jupyter_server's templates/login.html inside page.html.
const jupyterLogin = `<!DOCTYPE HTML><html><head><title>Jupyter Server</title></head><body>` +
	`<div id="header"><div id="jupyter_server" class="nav navbar-brand"><a href="/" title="dashboard">` +
	`<img src='/static/logo/logo.png' alt='Jupyter Server'/></a></div></div>` +
	`<div id="jupyter-main-app" class="container"><form action="/login?next=%2Flab" method="post">` +
	`<label for="password_input"><strong>Password or token:</strong></label>` +
	`<input type="password" name="password" id="password_input" class="form-control">` +
	`<button type="submit" class="btn btn-default" id="login_submit">Log in</button></form>` +
	`<h3>Token authentication is enabled</h3></div></body></html>`

func TestJupyterLoginMatch(t *testing.T) {
	if _, ok := jupyterLoginMatch(resp(200, "text/html; charset=UTF-8", jupyterLogin)); !ok {
		t.Fatal("Jupyter login page not matched")
	}
	negatives := map[string]*probe.Response{
		"a generic login page":                   resp(200, "text/html", `<html><title>Sign in</title><form><input type="password" id="password_input" name="p"></form></html>`),
		"Jupyter words without a password field": resp(200, "text/html", `<div id="jupyter-main-app">Welcome to our Jupyter tutorial</div>`),
		"a blog post quoting the markup as text": resp(200, "text/plain", jupyterLogin),
		"401":                                    resp(401, "text/html", jupyterLogin),
	}
	for name, r := range negatives {
		if _, ok := jupyterLoginMatch(r); ok {
			t.Errorf("matched a look-alike: %s", name)
		}
	}
}
