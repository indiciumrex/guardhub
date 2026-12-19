// Independent ground truth for form_security (Gate L, CI header-truth). Lab origins only.
//
//   node oracle_forms.mjs ORIGIN [ORIGIN ...]   -> JSON on stdout: {origin: {form_keys, notes}}
//
// The scanner reads the HTML and reasons; this watches a browser. Chromium opens the home page and the
// login page it links to, a marker is typed into every form of the page's own HTML, the form is
// submitted, and the address the browser itself asks for is read (Page.frameRequestedNavigation, sent
// after upgrade-insecure-requests had its say). Every request is aborted: nothing arrives. Chromium checks
// the CSP form-action after announcing the navigation, so a refusal is read from its own violation report.
//
//   password marker in the submitted data, address http://          -> password_sent_unencrypted
//   password marker in the address                                  -> password_in_url
//   HTTPS page, no password marker, address http://                 -> form_action_insecure
//
// A form that only exists once a script has run is not in the page's own HTML: it is not judged, as the
// check declares. Output keys are "<key>:<path of the page>", one per key and site.
import { chromium } from 'playwright';

const MARK = 'ghlabpw7f3a';
const LOGIN = new Set(['login', 'log-in', 'signin', 'sign-in']);
const loopback = (h) => h === 'localhost' || h.endsWith('.localhost') || /^127\./.test(h) || h === '[::1]';
const browser = await chromium.launch({ args: ['--disable-features=HttpsUpgrades'] });

async function open(url, javaScriptEnabled) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled });
  const page = await context.newPage();
  const resp = await page.goto(url, { waitUntil: 'load', timeout: 30000 });
  return { context, page, status: resp ? resp.status() : 0 };
}

// What the page's own HTML holds, without its scripts: how many forms, and the login link.
async function read(url) {
  const { context, page, status } = await open(url, false);
  const facts = await page.evaluate(() => ({
    forms: document.forms.length,
    links: [...document.querySelectorAll('a[href]')].map((a) => a.href),
  }));
  const final = page.url();
  await context.close();
  return { ...facts, status, final };
}

async function submit(url, index, expected) {
  const { context, page } = await open(url, true);
  await page.waitForTimeout(500);
  const cdp = await context.newCDPSession(page);
  const asked = [];
  cdp.on('Page.frameRequestedNavigation', (e) => asked.push(e));
  await cdp.send('Page.enable');
  let refused = false;
  cdp.on('Audits.issueAdded', (e) => {
    const d = e.issue.details.contentSecurityPolicyIssueDetails;
    if (d && d.violatedDirective === 'form-action' && !d.isReportOnly) refused = true;
  });
  await cdp.send('Audits.enable');
  await context.route('**/*', (route) => route.abort());
  const filled = await page.evaluate(
    ([i, n, mark]) => {
      if (document.forms.length !== n) return null; // scripts rebuilt the page
      const form = document.forms[i];
      for (const el of form.elements) {
        if (el.tagName === 'INPUT' && el.type === 'password') el.value = mark;
        else if (el.tagName === 'INPUT' && ['text', 'email', 'search'].includes(el.type)) el.value = 'x';
      }
      const password = [...new FormData(form).values()].includes(mark);
      form.noValidate = true;
      setTimeout(() => form.requestSubmit(), 50);
      return { password };
    },
    [index, expected, MARK],
  );
  await page.waitForTimeout(1200);
  await context.close().catch(() => {});
  return { filled, refused, nav: asked.find((e) => /^formSubmission/.test(e.reason)) };
}

async function judge(origin) {
  const keys = new Map(), notes = [];
  const home = await read(origin + '/');
  if (new URL(home.final).hostname !== new URL(origin).hostname) return { form_keys: [], notes: ['forms: ended on another host'] };
  const pages = [home];
  const link = home.status === 200 && home.links.find((h) => {
    const u = new URL(h);
    return u.origin === new URL(home.final).origin && u.pathname !== new URL(home.final).pathname &&
      u.pathname.toLowerCase().split(/[/_.]/).some((w) => LOGIN.has(w));
  });
  if (link) pages.push(await read(link));
  for (const p of pages) {
    if (p.status !== 200) continue;
    const here = new URL(p.final);
    for (let i = 0; i < p.forms; i++) {
      const { filled, refused, nav } = await submit(p.final, i, p.forms);
      const add = (k) => keys.has(k) || keys.set(k, here.pathname);
      notes.push(`forms: ${here.pathname}#${i} password=${filled && filled.password} -> ${nav ? `${nav.reason} ${nav.url.slice(0, 160)}` : 'no submission'}${refused ? ' (refused by the CSP form-action)' : ''}`);
      if (!filled || !nav || refused) continue;
      const to = new URL(nav.url);
      const open = to.protocol === 'http:' && !loopback(to.hostname);
      if (filled.password && open) add('password_sent_unencrypted');
      if (filled.password && to.search.includes(MARK)) add('password_in_url');
      if (!filled.password && open && here.protocol === 'https:') add('form_action_insecure');
    }
  }
  return { form_keys: [...keys].map(([k, path]) => `${k}:${path}`).sort(), notes };
}

const out = {};
const queue = process.argv.slice(2);
await Promise.all(Array.from({ length: 4 }, async () => {
  for (let raw = queue.shift(); raw; raw = queue.shift()) {
    try {
      out[raw] = await judge(raw.replace(/\/$/, ''));
    } catch (e) {
      out[raw] = { form_keys: [], notes: [`fetch failed (forms oracle): ${e.message.split('\n')[0]}`] };
    }
  }
}));
await browser.close();
console.log(JSON.stringify(out, null, 1));
