// Scripts that a page carries only inside <noscript>. Observatory parses pages with scripting off (jsdom's
// default), where <noscript> contents are elements, so it lists them. No browser runs them: with scripting on the
// contents are text, with scripting off nothing runs (HTML standard, 4.12.2). parse5 reads the page both ways. The
// scripting flag changes only how <noscript> is read, so a script that exists only with scripting off came from one.
// (Not "inside a noscript element": in <head> the parser closes it at the script, 13.2.6.4.5.)
// A live copy of the same script still counts.
import { parse } from "parse5";

function scripts(html, scriptingEnabled, url) {
  const out = new Set(); // src, resolved against the page
  const walk = (node) => {
    if (node.tagName === "script") {
      const src = node.attrs.find((a) => a.name === "src")?.value.trim();
      if (src && URL.canParse(src, url)) out.add(new URL(src, url).href);
    }
    // a <template>'s contents are in node.content, not childNodes: never listed, as in Observatory
    for (const child of node.childNodes || []) walk(child);
  };
  walk(parse(html, { scriptingEnabled }));
  return out;
}

export function noscriptOnly(html, url) {
  const live = scripts(html, true, url);
  return new Set([...scripts(html, false, url)].filter((src) => !live.has(src)));
}

// `node noscript.mjs` checks the rule; the image build runs it.
if (process.argv[1]?.endsWith("noscript.mjs")) {
  const s = '<script src="https://cdn.example/w.js"></script>';
  const cases = [
    ["noscript in head", `<head><noscript>${s}</noscript></head>`, 1],
    ["noscript in body", `<body><noscript><p>x</p>${s}</noscript></body>`, 1],
    ["live script", `<head>${s}</head>`, 0],
    ["live and noscript", `<head>${s}<noscript>${s}</noscript></head>`, 0],
    ["noscript first, then live", `<head><noscript>${s}</noscript></head><body>${s}</body>`, 0],
    ["after a closed noscript", `<body><noscript>x</noscript>${s}</body>`, 0],
    ["template", `<head><template>${s}</template></head>`, 0],
    ["comment", `<head><!-- ${s} --></head>`, 0],
  ];
  const bad = cases.filter(([, html, want]) => noscriptOnly(`<!doctype html><html>${html}</html>`, "https://a.example/").size !== want);
  for (const [name] of bad) console.error(`noscript rule: ${name}: wrong`);
  console.log(`noscript rule: ${cases.length - bad.length}/${cases.length} cases ok`);
  process.exit(bad.length ? 1 : 0);
}
