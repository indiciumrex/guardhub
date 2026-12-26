// Ground truth for header_quality (ADR-0007), independent of GuardHub's Go code:
//  - csp_unsafe_eval, csp_object_src_unrestricted: Mozilla's HTTP Observatory scanner
//    (@mdn/mdn-http-observatory, policy.unsafeEval / policy.unsafeObjects)
//  - csp_base_uri_missing: Google's CSP Evaluator (checkMultipleMissingBaseUriDirective)
//  - csp_nonce_short: CSP Evaluator checkNonceLength (NONCE_LENGTH findings only, not the charset note)
//  - csp_strict_dynamic_without_nonce: CSP Evaluator checkStrictDynamicNotStandalone
//  - csp_nonce_reused: this oracle fetches the page a second time itself and compares the nonces
//    CSP Evaluator's parser finds in each answer's effective script-src (NONCE_PATTERN)
//  - corp_invalid: Observatory's cross-origin-resource-policy test (corp-header-invalid)
//  - coop_invalid: the fetched COOP header's value (before any ;param) is not one of the HTML
//    standard's four (unsafe-none, same-origin-allow-popups, same-origin, noopener-allow-popups)
//  - permissions_policy_missing, coop_missing, cookie_response_cacheable: the response headers
//    as fetched here (presence; RFC 9111 shared-cache directives)
// Ground truth for cookie_depth (cookie_keys), from tough-cookie (the RFC 6265bis cookie jar
// Observatory uses): cookie_prefix_invalid = the jar refuses the cookie for its __Secure-/__Host-
// prefix (prefixSecurity "strict"); cookie_domain_too_broad = a session-named cookie the jar
// stores as NOT host-only (a Domain attribute it accepted). Session names: sess, sid, auth,
// token, login, never csrf/xsrf (docs/checks/cookie_depth.md).
// cookie_samesite_none_insecure = SameSite=None without Secure (browsers reject it, so it is
// never stored); cookie_samesite_invalid = a SameSite value that is not Strict/Lax/None (browsers
// fall back to Lax). Both are read straight from the attributes (rawSameSiteSecure), independent
// of the scanner.
// Ground truth for content_signals' sri_missing (content_keys): Observatory's
// subresource-integrity test lists the scripts it counts as foreign with their integrity
// attribute; a listed script without integrity that loads over https (resolved against the page)
// is sri_missing. Observatory runs for it only when the page names a script on another host at all.
// Scripts that exist only inside <noscript> are left out: no browser runs them (noscript.mjs).
// usage (lab network): node oracle_headers.mjs origin [origin ...]  -> JSON on stdout
// Observatory's own steps (scanner/index.js scan()), called directly: scan() in 1.4.8 drops its
// options (it calls retrieve(hostname) without them), so httpPort/httpsPort were ignored and a
// target on a non-default port (the heavy apps: :3000, :8080, :8888, :9000, :15672) was read at
// :80/:443 instead, failing with "The site seems to be down." and leaving its CSP verdicts unmeasured.
import { retrieve } from "@mdn/mdn-http-observatory/src/retriever/retriever.js";
import { ALL_TESTS } from "@mdn/mdn-http-observatory/src/constants.js";
import { CspParser } from "csp_evaluator/dist/parser.js";
import { checkMultipleMissingBaseUriDirective, checkNonceLength } from "csp_evaluator/dist/checks/security_checks.js";
import { checkStrictDynamicNotStandalone } from "csp_evaluator/dist/checks/strictcsp_checks.js";
import { Type as CspFindingType } from "csp_evaluator/dist/finding.js";
import { NONCE_PATTERN } from "csp_evaluator/dist/csp.js";
import { CookieJar, Cookie } from "tough-cookie";
import { noscriptOnly } from "./noscript.mjs";

async function scan(hostname, options) {
  const r = await retrieve(hostname, options);
  if (!r.responses.auto) throw new Error("The site seems to be down.");
  const { status } = r.responses.auto;
  if (status < 200 || (status >= 400 && ![401, 403].includes(status))) {
    throw new Error(`Site did respond with an unexpected HTTP status code ${status}.`);
  }
  const tests = {};
  for (const test of ALL_TESTS) {
    const result = test(r);
    tests[result.constructor.name] = result;
  }
  return { tests };
}

function sessionName(name) {
  const n = name.toLowerCase();
  if (n.includes("csrf") || n.includes("xsrf")) return false;
  return ["sess", "sid", "auth", "token", "login"].some((h) => n.includes(h));
}

// rawSameSiteSecure reads the Secure flag and the (last) SameSite value straight
// from the Set-Cookie attributes, independently of tough-cookie's own SameSite
// normalisation (which collapses unknown values), so the oracle can tell an
// invalid SameSite value apart from None and from a missing attribute.
function rawSameSiteSecure(raw) {
  let secure = false;
  let sameSite = null; // null = attribute absent, "" = present but empty
  for (const part of raw.split(";").slice(1)) {
    const i = part.indexOf("=");
    const k = (i < 0 ? part : part.slice(0, i)).trim().toLowerCase();
    const v = (i < 0 ? "" : part.slice(i + 1)).trim();
    if (k === "secure") secure = true;
    else if (k === "samesite") sameSite = v; // last one wins (RFC 6265bis)
  }
  return { secure, sameSite };
}

function cookieTruth(h, url, notes) {
  const keys = [];
  const seen = new Set();
  for (const raw of h.getSetCookie ? h.getSetCookie() : []) {
    const c = Cookie.parse(raw);
    if (!c || seen.has(c.key)) continue;
    seen.add(c.key);
    const jar = new CookieJar(undefined, { prefixSecurity: "strict" });
    try {
      jar.setCookieSync(raw, url.toString());
    } catch (e) {
      notes.push(`tough-cookie refused ${c.key}: ${e.message}`);
      if (/prefix/i.test(e.message)) keys.push(`cookie_prefix_invalid:${c.key}`);
      continue;
    }
    // SameSite edge cases (attributes only, same precedence as the scanner: a
    // cookie the browser rejects for SameSite=None-without-Secure is not scoped).
    const { secure, sameSite } = rawSameSiteSecure(raw);
    const ssl = sameSite === null ? null : sameSite.toLowerCase();
    if (ssl === "none" && !secure) {
      notes.push(`SameSite=None without Secure on ${c.key}: browser rejects the cookie`);
      keys.push(`cookie_samesite_none_insecure:${c.key}`);
      continue;
    }
    if (sameSite && !["strict", "lax", "none"].includes(ssl)) {
      notes.push(`unrecognised SameSite=${sameSite} on ${c.key}: browser falls back to Lax`);
      keys.push(`cookie_samesite_invalid:${c.key}`);
    }
    const stored = jar.getCookiesSync(url.toString(), { allPaths: true }).find((x) => x.key === c.key);
    notes.push(`tough-cookie stored ${c.key}: domain=${stored?.domain} hostOnly=${stored?.hostOnly}`);
    if (stored && stored.hostOnly === false && sessionName(c.key)) keys.push(`cookie_domain_too_broad:${c.key}`);
  }
  return keys;
}

async function fetchRoot(origin) {
  let url = new URL("/", origin);
  for (let i = 0; i < 10; i++) {
    const r = await fetch(url, { redirect: "manual", headers: { "User-Agent": "guardhub-lab-oracle" } });
    if (r.status >= 300 && r.status < 400 && r.headers.get("location")) {
      const next = new URL(r.headers.get("location"), url);
      if (next.hostname !== url.hostname) return { r, body: "", url, refused: true };
      url = next;
      continue;
    }
    return { r, body: await r.text(), url, refused: false };
  }
  throw new Error("too many redirects");
}

function isDocument(r, body) {
  const ct = (r.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("html")) return true;
  return ct === "" && /<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]/i.test(body.slice(0, 2048));
}

function metaCsps(body) {
  const out = [];
  const head = body.slice(0, 64 * 1024);
  for (const tag of head.match(/<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gis) || []) {
    const m = tag.match(/\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/is);
    if (m && (m[1] || m[2] || "").trim()) out.push((m[1] || m[2]).replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&"));
  }
  return out;
}

function cacheableCookie(h) {
  const sc = h.getSetCookie ? h.getSetCookie() : [];
  if (!sc.length) return null;
  const cc = (h.get("cache-control") || "").toLowerCase();
  const dirs = cc.split(",").map((d) => d.trim()).filter(Boolean);
  let pub = false, shared = false, priv = false;
  for (const d of dirs) {
    const [k, v] = d.split("=").map((x) => x.trim().replace(/"/g, ""));
    if (k === "public") pub = true;
    if ((k === "max-age" || k === "s-maxage") && Number(v) > 0) shared = true;
    if (["private", "no-store", "no-cache"].includes(k)) priv = true;
  }
  if (priv || !(pub || shared)) return null;
  return sc[0].split("=")[0].trim();
}

// nonces in the effective script-src of each policy, as CSP Evaluator parses them
function scriptNonces(policies) {
  const out = new Set();
  for (const raw of policies) {
    const csp = new CspParser(raw).csp;
    for (const v of csp.directives[csp.getEffectiveDirective("script-src")] || []) {
      const m = v.match(NONCE_PATTERN);
      if (m) out.add(m[1]);
    }
  }
  return out;
}

function enforcedOf(r, body) {
  return [...(r.headers.get("content-security-policy") || "").split(",").map((s) => s.trim()).filter(Boolean), ...metaCsps(body)];
}

const COOP_VALUES = ["unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups"];

const SHOWN_HEADERS = [
  "server", "x-powered-by", "x-aspnet-version", "x-generator",
  "content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security",
];

const result = {};
for (const origin of process.argv.slice(2)) {
  const target = { keys: [], cookie_keys: [], content_keys: [], notes: [] };
  result[origin] = target;
  try {
    const { r, body, url, refused } = await fetchRoot(origin);
    const doc = !refused && isDocument(r, body);
    target.notes.push(`fetched ${url} -> ${r.status} ${r.headers.get("content-type") || "-"} document=${doc}`);
    // evidence only (no key depends on it): the raw headers security_headers, info_leak and
    // http_hardening read, so a lab triage can check a scanner finding against this fetch
    const shown = SHOWN_HEADERS.map((n) => [n, r.headers.get(n)]).filter(([, v]) => v !== null);
    target.notes.push(`headers: ${shown.map(([n, v]) => `${n}=${v}`).join(" | ") || "-"}`);
    for (const c of r.headers.getSetCookie ? r.headers.getSetCookie() : []) target.notes.push(`set-cookie: ${c.replace(/=[^;]*/, "=…")}`);
    if (!refused) {
      const o = await fetch(url, { redirect: "manual", headers: { "User-Agent": "guardhub-lab-oracle", Origin: "https://guardhub-oracle-origin.example" } });
      await o.arrayBuffer();
      target.notes.push(
        `cors with Origin https://guardhub-oracle-origin.example: allow-origin=${o.headers.get("access-control-allow-origin") ?? "-"} allow-credentials=${o.headers.get("access-control-allow-credentials") ?? "-"}`,
      );
    }
    if (doc) {
      const headerCsps = (r.headers.get("content-security-policy") || "").split(",").map((s) => s.trim()).filter(Boolean);
      const metas = metaCsps(body);
      const all = [...headerCsps, ...metas];
      // a superset pre-filter (any absolute or protocol-relative script src); Observatory decides
      const foreignScript = /<script\b[^>]*\bsrc\s*=\s*["']?(?:https?:)?\/\//i.test(body);
      let obs = null;
      const corpHeader = (r.headers.get("cross-origin-resource-policy") || "").trim();
      if (all.length || foreignScript || corpHeader) {
        const u = new URL(origin);
        const opts = u.protocol === "https:" ? { httpsPort: u.port || undefined } : { httpPort: u.port || undefined };
        try {
          obs = await scan(u.hostname, opts);
        } catch (e) {
          target.notes.push(`observatory failed: ${e.message}`);
        }
      }
      if (obs && foreignScript) {
        const sri = obs.tests["subresource-integrity"];
        target.notes.push(`observatory sri: ${sri.result}`);
        const inert = noscriptOnly(body, url);
        for (const [src, d] of Object.entries(sri.data || {})) {
          let resolved = null;
          try {
            resolved = new URL(src, url);
          } catch {}
          target.notes.push(`observatory sri script ${src}: integrity=${d.integrity ? "yes" : "no"}`);
          if (inert.has(resolved?.href)) {
            target.notes.push(`${src} is only inside <noscript>: no browser runs it`);
            continue;
          }
          if (!d.integrity && resolved?.protocol === "https:") target.content_keys = ["sri_missing"];
        }
      }
      if (all.length && obs) {
        const csp = obs.tests["content-security-policy"];
        target.notes.push(`observatory csp: ${csp.result} unsafeEval=${csp.policy?.unsafeEval} unsafeObjects=${csp.policy?.unsafeObjects}`);
        if (csp.policy?.unsafeEval) target.keys.push("csp_unsafe_eval");
        if (csp.policy?.unsafeObjects) target.keys.push("csp_object_src_unrestricted");
      }
      if (all.length) {
        const parsed = all.map((p) => new CspParser(p).csp);
        if (checkMultipleMissingBaseUriDirective(parsed).length) target.keys.push("csp_base_uri_missing");
        if (parsed.some((c) => checkNonceLength(c).some((f) => f.type === CspFindingType.NONCE_LENGTH))) target.keys.push("csp_nonce_short");
        if (parsed.some((c) => checkStrictDynamicNotStandalone(c).length)) target.keys.push("csp_strict_dynamic_without_nonce");
        const first = scriptNonces(all);
        if (first.size) {
          // the oracle's own second fetch of the page
          const again = await fetchRoot(origin);
          const same = !again.refused && isDocument(again.r, again.body) && again.url.href === url.href;
          const second = same ? scriptNonces(enforcedOf(again.r, again.body)) : new Set();
          const shared = [...first].filter((n) => second.has(n));
          target.notes.push(`script nonces: first ${first.size}, second ${same ? second.size : "not comparable"}, shared ${shared.length}`);
          if (shared.length) target.keys.push("csp_nonce_reused");
        }
        // Trusted Types: strict (nonce, or hash+strict-dynamic) script policy without
        // require-trusted-types-for 'script'; raw CSP3 first-wins parse, independent of
        // csp_evaluator, mirroring the scanner's parseCSP.
        const dirs = (policy) => {
          const d = {};
          for (const part of policy.split(";")) {
            const f = part.trim().split(/\s+/).filter(Boolean);
            if (!f.length) continue;
            const name = f[0].toLowerCase();
            if (!(name in d)) d[name] = f.slice(1);
          }
          return d;
        };
        const enf = all.map(dirs);
        const strict = enf.some((d) => {
          const s = d["script-src"] || d["default-src"] || [];
          const nonce = s.some((v) => /^'nonce-/i.test(v));
          const hash = s.some((v) => /^'(sha256|sha384|sha512)-/i.test(v));
          const sd = s.some((v) => v.toLowerCase() === "'strict-dynamic'");
          return nonce || (hash && sd);
        });
        const hasTT = enf.some((d) => (d["require-trusted-types-for"] || []).some((v) => v.toLowerCase() === "'script'"));
        if (strict && !hasTT) target.keys.push("csp_trusted_types_missing");
      }
      if (!(r.headers.get("permissions-policy") || "").trim()) target.keys.push("permissions_policy_missing");
      const coop = (r.headers.get("cross-origin-opener-policy") || "").trim();
      if (!coop) target.keys.push("coop_missing");
      else if (!COOP_VALUES.includes(coop.split(";")[0].trim().toLowerCase())) target.keys.push("coop_invalid");
      // CORP present but Observatory could not read the page: unmeasured, never silently "valid"
      if (corpHeader && !obs) target.notes.push("fetch failed: observatory did not answer for the CORP verdict");
      if (corpHeader && obs) {
        const corp = obs.tests["cross-origin-resource-policy"];
        target.notes.push(`observatory corp: ${corp.result} (${corp.data})`);
        if (corp.result === "corp-header-invalid") target.keys.push("corp_invalid");
      }
    }
    target.cookie_keys = cookieTruth(r.headers, url, target.notes);
    const ck = cacheableCookie(r.headers);
    if (ck) target.keys.push(`cookie_response_cacheable:${ck}`);
  } catch (e) {
    target.notes.push(`fetch failed: ${e.message}`);
  }
}
console.log(JSON.stringify(result, null, 1));
