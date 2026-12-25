"""Independent ground truth for js_secrets (CI's header-truth job, via oracles/headers/run.sh).

    python3 oracle_secrets.py ORIGIN [ORIGIN ...]   -> JSON on stdout: {origin: {secret_keys, notes}}

Nothing here shares code with the scanner:
  - the home page is fetched with curl (at most 3 same-host redirects, the documented rule) and
    its <script src> tags are read with Python's HTML parser; every same-origin script is fetched
    (cross-origin ones never are);
  - for every same-origin script, its source map is followed exactly as the scanner documents (a
    SourceMap/X-SourceMap response header, else the last //# sourceMappingURL= comment in the last
    4 KiB; same-origin, non-data: maps only) and the original source it embeds (sourcesContent) is
    written out and scanned too. A map over 256 KiB is the scanner's truncation point, so it is not
    reconstructed. The raw map JSON is fetched outside the scan directory, so gitleaks never scans
    the map file itself (only the delivered scripts and the reconstructed source);
  - gitleaks v8.21.2, unmodified with its default rules, scans the page, the scripts and the
    reconstructed source;
  - its findings are kept only for the credential kinds js_secrets declares (docs/checks/
    js_secrets.md); gitleaks rules for publishable browser keys (gcp-api-key) and its generic
    rule are out of that scope and listed in the notes only.
Key: "<key>:<url>#<GuardHub rule id>", the scanner's evidence location; for a credential found in
reconstructed source, <url> is the source map's URL (one key per map and rule).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

# gitleaks rule -> (GuardHub rule id, key); stripe-access-token is split by its mode prefix
RULES = {
    "github-pat": ("github_pat", "secret_in_javascript"),
    "github-fine-grained-pat": ("github_pat", "secret_in_javascript"),
    "github-oauth": ("github_oauth", "secret_in_javascript"),
    "github-refresh-token": ("github_oauth", "secret_in_javascript"),
    "gitlab-pat": ("gitlab_pat", "secret_in_javascript"),
    "slack-bot-token": ("slack_token", "secret_in_javascript"),
    "slack-user-token": ("slack_token", "secret_in_javascript"),
    "slack-app-token": ("slack_token", "secret_in_javascript"),
    "slack-webhook-url": ("slack_webhook", "secret_in_javascript"),
    "private-key": ("private_key", "secret_in_javascript"),
    "npm-access-token": ("npm_token", "secret_in_javascript"),
    "sendgrid-api-token": ("sendgrid_key", "secret_in_javascript"),
    "openai-api-key": ("openai_key", "secret_in_javascript"),
    "anthropic-api-key": ("anthropic_key", "secret_in_javascript"),
    "anthropic-admin-api-key": ("anthropic_key", "secret_in_javascript"),
    "pypi-upload-token": ("pypi_token", "secret_in_javascript"),
    "shopify-access-token": ("shopify_token", "secret_in_javascript"),
    "shopify-custom-access-token": ("shopify_token", "secret_in_javascript"),
    "shopify-private-app-access-token": ("shopify_token", "secret_in_javascript"),
    "digitalocean-pat": ("digitalocean_token", "secret_in_javascript"),
    "huggingface-access-token": ("huggingface_token", "secret_in_javascript"),
    "telegram-bot-api-token": ("telegram_bot_token", "secret_in_javascript"),
    "huggingface-organization-api-token": ("huggingface_org_token", "secret_in_javascript"),
    "cohere-api-token": ("cohere_key", "secret_in_javascript"),
    "1password-service-account-token": ("onepassword_service_token", "secret_in_javascript"),
    "age-secret-key": ("age_secret_key", "secret_in_javascript"),
    "doppler-api-token": ("doppler_token", "secret_in_javascript"),
    "postman-api-token": ("postman_key", "secret_in_javascript"),
    "pulumi-api-token": ("pulumi_token", "secret_in_javascript"),
    "linear-api-key": ("linear_key", "secret_in_javascript"),
    "square-access-token": ("square_token", "secret_in_javascript"),
    "databricks-api-token": ("databricks_token", "secret_in_javascript"),
    "planetscale-api-token": ("planetscale_token", "secret_in_javascript"),
    "grafana-service-account-token": ("grafana_token", "secret_in_javascript"),
    "prefect-api-token": ("prefect_key", "secret_in_javascript"),
    "rubygems-api-token": ("rubygems_key", "secret_in_javascript"),
    "dynatrace-api-token": ("dynatrace_token", "secret_in_javascript"),
    "hashicorp-tf-api-token": ("terraform_cloud_token", "secret_in_javascript"),
    "vault-service-token": ("vault_token", "secret_in_javascript"),
    "planetscale-oauth-token": ("planetscale_token", "secret_in_javascript"),
    "planetscale-password": ("planetscale_token", "secret_in_javascript"),
    "grafana-cloud-api-token": ("grafana_token", "secret_in_javascript"),
    # second set (2026-12): gitleaks provider rules with a distinctive prefix or structure
    "digitalocean-access-token": ("digitalocean_token", "secret_in_javascript"),
    "digitalocean-refresh-token": ("digitalocean_token", "secret_in_javascript"),
    "slack-legacy-bot-token": ("slack_token", "secret_in_javascript"),
    "shopify-shared-secret": ("shopify_token", "secret_in_javascript"),
    "adobe-client-secret": ("adobe_client_secret", "secret_in_javascript"),
    "authress-service-client-access-key": ("authress_key", "secret_in_javascript"),
    "azure-ad-client-secret": ("azure_ad_client_secret", "secret_in_javascript"),
    "clojars-api-token": ("clojars_token", "secret_in_javascript"),
    "cloudflare-origin-ca-key": ("cloudflare_origin_ca_key", "secret_in_javascript"),
    "easypost-api-token": ("easypost_key", "secret_in_javascript"),
    "easypost-test-api-token": ("easypost_test_key", "test_secret_in_javascript"),
    "flutterwave-secret-key": ("flutterwave_test_secret", "test_secret_in_javascript"),
    "flutterwave-encryption-key": ("flutterwave_test_secret", "test_secret_in_javascript"),
    "flyio-access-token": ("flyio_token", "secret_in_javascript"),
    "frameio-api-token": ("frameio_token", "secret_in_javascript"),
    "gitlab-cicd-job-token": ("gitlab_token", "secret_in_javascript"),
    "gitlab-deploy-token": ("gitlab_token", "secret_in_javascript"),
    "gitlab-feed-token": ("gitlab_token", "secret_in_javascript"),
    "gitlab-incoming-mail-token": ("gitlab_token", "secret_in_javascript"),
    "gitlab-kubernetes-agent-token": ("gitlab_token", "secret_in_javascript"),
    "gitlab-oauth-app-secret": ("gitlab_token", "secret_in_javascript"),
    "gitlab-ptt": ("gitlab_token", "secret_in_javascript"),
    "gitlab-rrt": ("gitlab_token", "secret_in_javascript"),
    "gitlab-runner-authentication-token": ("gitlab_token", "secret_in_javascript"),
    "gitlab-scim-token": ("gitlab_token", "secret_in_javascript"),
    "grafana-api-key": ("grafana_api_key", "secret_in_javascript"),
    "harness-api-key": ("harness_key", "secret_in_javascript"),
    "infracost-api-token": ("infracost_token", "secret_in_javascript"),
    "intra42-client-secret": ("intra42_secret", "secret_in_javascript"),
    "mailgun-private-api-token": ("mailgun_key", "secret_in_javascript"),
    "microsoft-teams-webhook": ("teams_webhook", "secret_in_javascript"),
    "new-relic-user-api-key": ("newrelic_key", "secret_in_javascript"),
    "new-relic-insert-key": ("newrelic_key", "secret_in_javascript"),
    "octopus-deploy-api-key": ("octopus_deploy_key", "secret_in_javascript"),
    "openshift-user-token": ("openshift_token", "secret_in_javascript"),
    "readme-api-token": ("readme_key", "secret_in_javascript"),
    "scalingo-api-token": ("scalingo_token", "secret_in_javascript"),
    "sendinblue-api-token": ("brevo_key", "secret_in_javascript"),
    "sidekiq-sensitive-url": ("sidekiq_credentials", "secret_in_javascript"),
    "slack-config-access-token": ("slack_config_token", "secret_in_javascript"),
    "slack-config-refresh-token": ("slack_config_token", "secret_in_javascript"),
    "twilio-api-key": ("twilio_key", "secret_in_javascript"),
    "typeform-api-token": ("typeform_token", "secret_in_javascript"),
    "vault-batch-token": ("vault_batch_token", "secret_in_javascript"),
    "yandex-api-key": ("yandex_api_key", "secret_in_javascript"),
    "defined-networking-api-token": ("defined_networking_token", "secret_in_javascript"),
    "gocardless-api-token": ("gocardless_token", "secret_in_javascript"),
}

# gitleaks rules covering a live and a test mode in one id: split by the secret's own prefix,
# as stripe-access-token is (sk_live_ / sk_test_)
SPLIT = {
    "duffel-api-token": [(r"duffel_live_", "duffel_live_token", "secret_in_javascript"),
                         (r"duffel_test_", "duffel_test_token", "test_secret_in_javascript")],
    "shippo-api-token": [(r"shippo_live_", "shippo_live_token", "secret_in_javascript"),
                         (r"shippo_test_", "shippo_test_token", "test_secret_in_javascript")],
    "plaid-api-token": [(r"access-(?:development|production)-", "plaid_access_token", "secret_in_javascript"),
                        (r"access-sandbox-", "plaid_sandbox_token", "test_secret_in_javascript")],
    "lob-api-key": [(r"live_", "lob_live_key", "secret_in_javascript"),
                    (r"test_", "lob_test_key", "test_secret_in_javascript")],
}

# the scanner's source-map comment (exposed_files sourceMapRe), applied to the last 4 KiB
SMAP_RE = re.compile(r"(?m)^[ \t]*//[#@] sourceMappingURL=([^\s'\"]+)\s*$")
BODY_CAP = 256 * 1024  # the probe's body cap: a larger map is truncated and never parses


def same_host_hop(src: str, dst: str) -> bool:
    a, b = urlparse(src), urlparse(dst)
    if b.scheme not in ("http", "https") or (a.hostname or "").lower() != (b.hostname or "").lower():
        return False
    if a.scheme == "https" and b.scheme == "http":
        return False
    port = lambda u: u.port or (443 if u.scheme == "https" else 80)  # noqa: E731
    if a.scheme == b.scheme:
        return port(a) == port(b)
    return b.port in (None, 443) or b.port == a.port


def fetch(url: str, dest: str, hdr: str) -> tuple[int, str, str, dict]:
    """(status, content type, final URL, response headers) after at most 3 same-host redirects;
    body in dest, the final response's headers dumped to hdr."""
    for _ in range(4):
        out = subprocess.run(["curl", "-sS", "-k", "--max-time", "15", "-o", dest, "-D", hdr,
                              "-w", "%{http_code} %{redirect_url} %{content_type}", url],
                             capture_output=True, text=True)
        if out.returncode not in (0, 23, 63):
            return 0, "", url, {}
        code, _, rest = out.stdout.partition(" ")
        loc, _, ctype = rest.partition(" ")
        st = int(code or 0)
        if st in (301, 302, 303, 307, 308) and loc and same_host_hop(url, loc):
            url = loc
            continue
        headers: dict[str, str] = {}
        try:
            with open(hdr, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if ":" in line and not line[:1].isspace() and not line.startswith("HTTP/"):
                        k, _, v = line.partition(":")
                        headers[k.strip().lower()] = v.strip()
        except OSError:
            pass
        return st, ctype, url, headers
    return 0, "", url, {}


class Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.src: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            for k, v in attrs:
                if k == "src" and v:
                    self.src.append(v)


def source_map_ref(body_path: str, headers: dict) -> str:
    """The source-map reference a script declares: a SourceMap/X-SourceMap header, else the last
    //# sourceMappingURL= comment in the last 4 KiB of the body."""
    ref = headers.get("sourcemap") or headers.get("x-sourcemap") or ""
    if not ref:
        try:
            with open(body_path, "rb") as f:
                tail = f.read()[-4096:].decode("utf-8", "replace")
        except OSError:
            return ""
        m = SMAP_RE.findall(tail)
        ref = m[-1] if m else ""
    return ref.strip()


def reconstruct_source_map(work: str, scratch: str, tag: str, body_path: str, script_url: str,
                           headers: dict, files: dict, notes: list) -> None:
    """Follow a script to its source map and write the original source (sourcesContent) into work,
    each file keyed to the map URL. The raw map is fetched into scratch, not work, so gitleaks
    scans only the reconstructed source, never the map JSON (which holds the secret as a string)."""
    ref = source_map_ref(body_path, headers)
    if not ref or ref.startswith("data:"):
        return
    map_url = urljoin(script_url, ref).split("#")[0]
    pm, ps = urlparse(map_url), urlparse(script_url)
    if (pm.scheme, pm.netloc.lower()) != (ps.scheme, ps.netloc.lower()):
        return
    mpath = os.path.join(scratch, f"{tag}.map")
    st, _, _, _ = fetch(map_url, mpath, mpath + ".hdr")
    if st != 200:
        notes.append(f"source map {map_url}: HTTP {st}")
        return
    if os.path.getsize(mpath) > BODY_CAP:
        notes.append(f"source map {map_url}: over 256 KiB, not reconstructed (scanner truncates)")
        return
    try:
        with open(mpath, encoding="utf-8", errors="replace") as f:
            sm = json.load(f)
    except (OSError, json.JSONDecodeError):
        notes.append(f"source map {map_url}: not JSON")
        return
    if not isinstance(sm, dict) or sm.get("version") != 3:
        notes.append(f"source map {map_url}: not a version 3 map")
        return
    contents = [c for c in (sm.get("sourcesContent") or []) if isinstance(c, str) and c.strip()]
    if not contents:
        notes.append(f"source map {map_url}: no sourcesContent (nothing to reconstruct)")
        return
    notes.append(f"source map {map_url}: version 3, {len(contents)} source(s) reconstructed")
    for j, c in enumerate(contents):
        sname = f"{tag}_src{j}.js"
        with open(os.path.join(work, sname), "w", encoding="utf-8") as f:
            f.write(c)
        files[sname] = map_url  # a gitleaks finding here keys to the map URL


def truth(origin: str) -> dict:
    keys, notes = set(), []
    work = tempfile.mkdtemp()
    scratch = tempfile.mkdtemp()  # header dumps and raw source maps: never scanned by gitleaks
    try:
        files = {}
        st, ctype, page, _ = fetch(origin + "/", os.path.join(work, "f0.html"), os.path.join(scratch, "f0.hdr"))
        if st == 0:
            return {"secret_keys": [], "notes": [f"fetch failed: {origin}/"]}
        notes.append(f"GET / -> {st} {page}")
        if st != 200 or "html" not in ctype.lower():
            return {"secret_keys": [], "notes": notes}
        files["f0.html"] = page
        p = Scripts()
        with open(os.path.join(work, "f0.html"), encoding="utf-8", errors="replace") as f:
            p.feed(f.read())
        base = urlparse(page)
        for i, src in enumerate(p.src, 1):
            u = urljoin(page, src.strip()).split("#")[0]
            pu = urlparse(u)
            if (pu.scheme, pu.netloc.lower()) != (base.scheme, base.netloc.lower()):
                continue
            name = f"f{i}.js"
            body = os.path.join(work, name)
            s, ct, final, hdrs = fetch(u, body, os.path.join(scratch, name + ".hdr"))
            if s == 200 and "html" not in ct.lower():
                files[name] = final
                reconstruct_source_map(work, scratch, f"f{i}", body, final, hdrs, files, notes)
            elif os.path.exists(body):
                os.remove(body)
        report = os.path.join(scratch, "r.json")
        subprocess.run(["gitleaks", "detect", "--no-git", "--no-banner", "--source", work,
                        "--report-format", "json", "--report-path", report, "--exit-code", "0"],
                       capture_output=True, text=True, check=True)
        with open(report, encoding="utf-8") as f:
            found = json.load(f) or []
        for r in found:
            url = files.get(os.path.basename(r["File"]), r["File"])
            rid = r["RuleID"]
            notes.append(f"gitleaks {rid} in {url} line {r['StartLine']}")
            if rid == "stripe-access-token":
                secret = r.get("Secret", "")
                if re.match(r"(?:sk|rk)_live_", secret):
                    keys.add(f"secret_in_javascript:{url}#stripe_live_secret")
                elif re.match(r"(?:sk|rk)_test_", secret):
                    keys.add(f"test_secret_in_javascript:{url}#stripe_test_secret")
                continue
            if rid in SPLIT:
                secret = r.get("Secret", "")
                for pre, gid, key in SPLIT[rid]:
                    if re.match(pre, secret):
                        keys.add(f"{key}:{url}#{gid}")
                        break
                continue
            if rid in RULES:
                gid, key = RULES[rid]
                keys.add(f"{key}:{url}#{gid}")
            else:
                notes.append(f"  ({rid} is outside js_secrets' declared kinds)")
        return {"secret_keys": sorted(keys), "notes": notes}
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps({o: truth(o.rstrip("/")) for o in sys.argv[1:]}, indent=1))
