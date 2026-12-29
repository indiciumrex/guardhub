# Validation lab (`test_corpus/`)

The lab measures how accurate each check is: **true positives, false positives and false
negatives against known targets**, so that no check is switched on without a measured
precision and recall (`docs/accuracy/`). Run it with:

```bash
bash test_corpus/run.sh     # fresh lab, measure, write docs/accuracy + packages/shared/accuracy.json, tear down
```

## Safety

- **Deliberately vulnerable software.** Everything runs on the `lab` docker network, which is
  `internal: true`: no route to the internet, nothing published to the host. Never deploy any
  of it.
- The scanner runs as `scanner lab`, the production checks, probe client and request budget,
  but it **refuses any origin that is not a `*.lab.test` host on its private-host allowlist**
  (`queue.ScanLabOrigin`). `.test` is a reserved TLD that never resolves publicly, so a wrong
  manifest cannot make the lab scan a real site. There is no other path that scans without an
  ownership proof.
- Certificates (`cmd/labpki`) and the leaky site's secrets (`leaky-init.sh`) are generated at
  every start. Nothing secret-shaped is committed.
- Third-party images are pinned by digest.
- Provider zones such as `s3.amazonaws.com` and `azurewebsites.net` exist only inside the lab's
  resolver (`dns-res`), on a network with no internet. They let the curated provider list be
  measured as shipped, with no lab-only suffixes.

## Ground truth (the oracle)

`manifests/<target>.yaml` says, for one target, which findings each scored check MUST report
(`expect`, each with a `why`), and optionally which it may report (`tolerate`, also with a
`why`). Anything else a check reports there is a **false positive**. Ground truth is written
from the lab's own configuration (synthetic targets) or from behaviour verified by hand with
curl/openssl inside the lab, **never from scanner output**. When a run disagrees with a
manifest, the disagreement is investigated: either the check is wrong (fix the check, add a
regression test) or the manifest is wrong (fix it and say so in the `why`).

`outside: true` marks a real issue beyond what a check declares it covers (e.g. a product not
in its fixed catalogue). Missing it still counts: it lowers "Recall (all)", but not the recall
the gate uses. Every use names the declared scope.

**Header oracle (`oracles/headers/`).** `header_quality` truth comes from Mozilla's HTTP
Observatory scanner and Google's CSP Evaluator, versions locked in `package-lock.json`, run
unmodified inside the lab network (the Dockerfile has the command). It prints, per origin, the
keys the tools find; the `hq-*` expectations cite that output. The same oracle gives the
`cookie_depth` truth: every `Set-Cookie` header goes through tough-cookie 5.1.2 (Observatory's cookie
jar, prefix security "strict"), and the `ck-*` expectations cite what it refused or stored.

**Files oracle (`oracles/files/`).** `exposed_files` truth comes from curl and libmagic (`file`): every
path of the check's documented list is fetched, PHP source, archives and `.DS_Store` are recognised by
libmagic's signatures, dumps need data rows (after zcat), and source maps are found with Python's HTML
parser. `oracles/headers/run.sh` runs it next to the header oracle (third-party apps one at a time),
and `compare.py` compares all six checks.

**JS oracle (`oracles/js/`).** `js_libraries` truth comes from retire.js 6.1.1 (its own matchers,
unmodified) with its vulnerability repository pinned to a commit and checked by sha256. Same-origin
scripts are judged by their content only (never their file name); cross-origin scripts by their URL,
never fetched. The `js-*` targets serve the libraries' real npm files (`jslab/Dockerfile`), and the
OSV replay holds an answer for every library version the lab loads (`osv/site-queries.txt`,
`labrepo record --keep`).

**Content oracle (`oracles/content/`).** `content_signals` mixed-content truth comes from Chromium
itself (Playwright 1.65.1, Microsoft's image pinned by digest): each home page is loaded and the
DevTools Audits domain reports the browser's own decisions (blocked = active, upgraded or warned =
passive). Its `sri_missing` truth is Mozilla HTTP Observatory's subresource-integrity test, run by the
header oracle for pages that name a script on another host.

**Secrets oracle (`oracles/secrets/`).** `js_secrets` truth is gitleaks v8.21.2 with its default
rules on the home page and every same-origin script (curl, Python's HTML parser); its findings count
only for the credential kinds the check declares (publishable browser keys and the generic rule are
out of scope). The planted secrets are templates filled at lab start (`ks-init`: `labrepo
materialize`), so none is committed. Its only change to the tools'
setup: an empty HSTS preload list, which the Observatory loads at start-up but its CSP
verdicts do not read. CI's `header-truth` job runs `oracles/headers/run.sh` on every
push: light targets together, then each third-party app alone (start, wait, measure,
remove), and `compare.py` fails the job when any manifest disagrees with the oracle or a
target could not be read.

**BaaS oracle (`oracles/baas/`).** `baas_config` truth comes from the providers' documented
key formats (Supabase API keys and JWT claims, Firebase API keys), applied by a separate script: curl and
Python's HTML parser fetch the same surface, PyJWT 2.15.1 decodes the JWTs and judges `exp`, signature
sizes follow RFC 7518. Only a `service_role` JWT (iss `supabase`), an `sb_secret_` key or an account access token (`sbp_`) counts; anon and
publishable keys and Firebase config are public by design. It never contacts any provider.

**DNS oracle (`oracles/dns/`).** `dns_depth` truth comes from BIND's `dig` and `delv` (DNSSEC
validated with the parent's DS records as the only trust anchor), OpenSSL (DKIM key sizes) and
curl (the MTA-STS policy, lab CA, no redirects), run unmodified in the lab network;
`oracle_dns.py` applies the RFC rules to their output and compares the result with every
manifest. CI's `dns-truth` job runs `oracles/dns/run.sh` (DNS stand-ins and light fronts only)
and fails on any disagreement. Names served by Docker's resolver rather than a lab zone answer
SERVFAIL for most record types: the oracle lists them as "no DNS data", where neither it nor the
check may derive a finding.

## Targets

| Target | What it is | Main use |
|---|---|---|
| `clean` | nginx, hardened (TLS 1.2+, full chain, strict headers, flagged cookie) | false positives: must find nothing |
| `tls-*` | `clean`, wrong in exactly one TLS property each | `tls_cert` |
| `td-*` | `clean`, wrong in one certificate property (no SCT, SHA-1, 825-day lifetime, OCSP stapled / not stapled, HSTS preload ineligible) | `tls_depth` (truth: testssl.sh 3.2) |
| `hq-*` | `clean`, wrong in one browser-policy header (`nginx/hq.conf`); `hq-wasm`, `hq-private` and `hq-isook` are look-alike negatives; nonces are nginx's per-request `$request_id` except in `hq-noncereuse` | `header_quality` (truth: `oracles/headers`) |
| `dd-*` | own zones under `dd.lab.test` (`dns/dd/`), signed at lab start by `labdns`; `dd-good` with one DNS or e-mail transport difference each; `dd-good`, `dd-www`, `dd-nomail` are negatives | `dns_depth` (truth: `oracles/dns`) |
| `ck-*` | `clean`, different only in its `Set-Cookie` header (`nginx/ck.conf`); `ck-analytics` and `ck-foreign` are look-alike negatives | `cookie_depth` (truth: tough-cookie in `oracles/headers`) |
| `ef-*` | `clean`'s headers and TLS with one forgotten file each (content from `ef-init.sh`, nginx `ef.conf`); `ef-schema`, `ef-phprun`, `ef-mapnames`, `ef-mapguessnames` and `ef-mapspa` are look-alike negatives; `ef-mapbig` (a map larger than the scanner's read) and `ef-mapguess` (a map without a reference) are source-map depth positives | `exposed_files` (truth: `oracles/files`) |
| `js-*` | `clean`'s headers and TLS with real library files from npm (`jslab/`, nginx `js.conf`): jQuery 1.12.4, Bootstrap 3.3.7, Moment 2.18.1, jQuery UI 1.12.1 from code.jquery.com; `js-current`, `js-renamed` and `js-mention` are look-alike negatives; `js-more1/2/3`, `js-bundle`, `js-morecdn` (second set: 15 more libraries, one vendor bundle) with `js-morecurrent` and `js-moremention` as negatives | `js_libraries` (truth: `oracles/js`) |
| `cs-*` | `clean`'s headers and TLS, one page each (`cs/`, nginx `cs.conf`; the CSP allows exactly the test hosts): an http:// script, stylesheet and image, a cross-site script without integrity; `cs-sriok` and `cs-markup` are look-alike negatives | `content_signals` (truth: `oracles/content`, Observatory) |
| `ks-*` | `clean`'s headers and TLS, planted credentials filled at lab start (`ks/`, nginx `ks.conf`): a GitHub token in a script, a Stripe live key inline, a private key, a Stripe test key; `ks-public` holds publishable keys, placeholders and labels only; `ks-kinds` one value of each kind added in 2026-12 (AI providers, developer platforms), `ks-kindsfake` their look-alikes; `ks-kinds2` one value of each kind of the second 2026-12 set (gitleaks provider rules, live and test modes), `ks-kinds2fake` their look-alikes; `ks-baas-*` Supabase keys (a `service_role` JWT in a script, inline and only in a source map, an `sb_secret_` key, an account access token) and four negatives: anon and publishable keys, Firebase web config, other JWTs, a docs page | `js_secrets` (truth: `oracles/secrets`, gitleaks); `baas_config` (truth: `oracles/baas`) |
| `gx-*` | `clean`'s headers and TLS with GraphQL paths passed to `gqllab` (graphql-core 3.2.14; nginx `gx.conf`): introspection open (with GraphiQL; with GraphQL Playground and a second endpoint), field suggestions with introspection off (with Apollo Sandbox); `gx-masked` (suggestions masked) and `gx-docs` (a page quoting every marker) are look-alike negatives, `gx-postonly` is outside (POST only) | `graphql_exposure` (truth: `oracles/graphql/oracle_gql_passive.py`) |
| `sx-*` | `clean`'s headers and TLS, one security.txt each (`sx/`, nginx `sx.conf`): expired (plain, signed, at the old address), no / empty / misspelt Contact, no / unreadable / repeated Expires, only at the old address; `sx-good`, `sx-redirect` and `sx-forbidden` are negatives, `sx-catchall` a text not-found page. Sites using `common.inc` serve a valid file | `security_txt` (truth: `oracles/securitytxt`, sectxt) |
| `xs-*` | `clean`'s headers and TLS with services on the same address (nginx `xs.conf`): Redis, MongoDB, Memcached + Redis, Elasticsearch (heavy) and a Docker-compatible API (Podman, unprivileged, read-only proxy), all without a login; `xs-safe` (password, access control, look-alike pages on the service ports) and `xs-refuse` (protected mode, 401, TLS only) are negatives | `exposed_services` (truth: `oracles/services`, the products' own clients) |
| `wk-*` | `clean`'s headers and TLS in front of real Flask, Django, PyJWT and Express sites (`wk/`, nginx `wk.conf`) that sign their cookies with published keys, two of them only on the linked login page; `wk-safe`, `wk-expsafe` and `wk-cssafe` use a random key of their own, `wk-docs` only prints such tokens (negatives) | `weak_signing_keys` (truth: `oracles/signing`, badsecrets) |
| `cw-*` | `clean`'s headers and TLS in front of real, installed WordPress 6.8.3 and 5.4.1 and Joomla 5.4.1 sites (`cw/`, nginx `cw.conf`), as they ship; `cw-log` hides everything but writes its error log into the public folder; `cw-hard` (all closed) and `cw-docs` (an article quoting the markers) are negatives | `cms_exposure` (truth: `oracles/cms`, the products' own interfaces) |
| `fs-*` | `clean`'s headers and TLS, one page with forms each (`fs/`, nginx `fs.conf`): login forms that post to http://, on the home page and on the linked login page, or that use GET; newsletter forms that post to http://, one through `<base href>`; negatives: HTTPS forms, an http:// action the browser upgrades or the CSP refuses, a form a script submits, forms only in a template, a comment and text | `form_security` (truth: `oracles/forms`, Chromium submitting the forms) |
| `oi-*` | `clean`'s headers and TLS with one login server's published settings each (`oi/`, nginx `oi.conf`, keys generated at lab start): a private RSA or EC key or a shared secret in the key set, 1024-bit signing keys, http:// addresses, PKCE without S256; two real Dex 2.46.1 servers, one correct and one with an http:// issuer; `oi-foreign`, `oi-alike` and `oi-spa` are look-alike negatives | `oidc_config` (truth: `oracles/oidc`, jwcrypto + OpenSSL) |
| `ss-*` | `clean`'s headers and TLS with an SSH server on the same address (nginx `ss.conf`, `ss/`): real OpenSSH 8.6 (defaults; set up for old clients) and 10.3 with retired algorithms, a stand-in whose name says 1.99, `ss-rsa1k` (8.6 with a 1024-bit RSA host key); `ss-safe` (10.3 defaults), `ss-hard` (8.6, AES-GCM and AES-CTR only) `ss-rsa2k` (10.3, 2048-bit RSA key) and `ss-alike` (HTTP on port 22) are negatives | `ssh_config` (truth: `oracles/ssh`, ssh-audit) |
| `dr-*` | `clean`'s headers and TLS (nginx `dr.conf`); the registry stand-in `dr/rdap.py` holds the differences: expired, ending in 3, 6 and 10 days, no transfer lock; `dr-good`, `dr-month` (20 days), `dr-registry` (locked by the registry), `dr-nodate` and `dr-unknown` (404) are negatives | `domain_registration` (truth: `oracles/registry`, whoisit) |
| `tp-*` | `clean`'s headers and TLS (nginx `tp.conf`), pages in `tp/` that load scripts from unregistered domains (directly and through a CNAME) and from domains about to be deleted; `tp-live`, `tp-oldname`, `tp-nodns` (registered, no DNS), `tp-sri`, `tp-inert` and `tp-own` are negatives | `third_party_scripts` (truth: `oracles/registry`, html5lib + dig + whoisit) |
| `leaky` | a careless static deployment (.env, .git, .aws, autoindex) | `exposed_files`, `info_leak` |
| `juice-shop` | OWASP Juice Shop (SPA: 200 for every path) | soft-404 trap, `info_leak`, `open_admin` |
| `dvwa` | DVWA + MariaDB | headers, versions, cookies |
| `webgoat` | OWASP WebGoat (empty 404 at `/`) | non-document trap |
| `phpmyadmin`, `grafana`, `wordpress`, `drupal` | real products in default setups | `open_admin`, `default_creds` |
| `rp-*` | GitHub repositories served by the GitHub/OSV stand-in (`labrepo`, `github.lab.test` + `osv.lab.test`) from `repos/<target>/`; OSV answers replayed from `osv/` | `dependency_vulns` (npm lockfile v1/v3, requirements, Pipfile.lock, poetry.lock, uv.lock; runtime and dev; a package with no fix; traps: ranges, committed node_modules, vendored and yarn.lock as "outside") and `repo_secrets` (18 planted secrets in `rp-secrets-app`/`-infra`, fakes in `rp-secrets-traps`, `rp-clean`) |
| `st-*` | names in `dns/st.lab.test.db` whose subdomains point into stand-in provider zones (`dns/provider-*.db`), with the providers' web answers (`nginx/providers.conf`) and a crt.sh-format CT stand-in (`ct.lab.test`, `ct/`) | `subdomain_takeover`: 6 positives (S3 REST and website, Azure NXDOMAIN, Bitbucket, Surge, unlisted dangling) and 4 negatives (claimed resources, edge-case/unlisted providers with fingerprints, plain records, out-of-scope CT names) |

## Gate

`internal/accuracy/score.go`: precision >= 95%, recall >= 80%, at least 3 ground-truth findings,
at least one clean target, no check errors. The API refuses to enable a module whose check
does not meet it (`packages/shared/accuracy.json`).

## Repository targets (ADR-0006 §10)

- **Planted secrets are never committed.**
  - Files in `repos/` carry templates such as `{{secret:github_pat:app4}}`.
  - `labrepo` fills them from `internal/labfixture` (deterministic, seed-based, not real
    credentials) when it serves the tarball.
  - So GuardHub's own CI secret scan and GitHub's push protection stay meaningful.
  - `rp-secrets-traps` holds look-alikes only and is allowlisted by path in `.gitleaks.toml`.
- **OSV is replayed, not imitated.**
  - `osv/index.json` maps every `ecosystem|name|version` the lab asks to the advisory ids the
    real OSV API returned. `osv/vulns/<id>.json` are the records, byte for byte.
  - A query that was never recorded is an HTTP 500 and shows up as a lab error, never as
    "clean".
  - Re-record after changing a lockfile:
    `go run ./cmd/labrepo record --repos ../../test_corpus/repos --osv ../../test_corpus/osv`
    (from `apps/scanner`; asks the real api.osv.dev once).
- **Ground truth comes from independent tools**, on the materialized repositories
  (`go run ./cmd/labrepo materialize --repos … --out DIR`):
  - **Dependencies:** `ghcr.io/google/osv-scanner:v2.2.4 scan source -r DIR`. Its output is
    rated per docs/checks/dependency_vulns.md by a separate script using `packaging` (PEP 440)
    and `semver`: `rp-*.yaml` lists the key and the `fixed_version` (`params`) it gives.
    osv-scanner also reads `yarn.lock` and vendored directories; those are `outside: true`.
  - **Secrets:** each `rp-secrets-*` expectation names the planted secret, plus the gitleaks
    v8.21.2 rule that also finds it (14 of 18; the other 4 are formats gitleaks has no rule
    for).
- **Recorded on 2026-11-21.** The recording freezes the advisory data, so the measurement is
  stable. Re-recording (new advisories) means re-running osv-scanner and updating the
  manifests in the same change.
