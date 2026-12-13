#!/bin/sh
# bundles.sh PKGDIR OUT ESBUILD: frontend_sca targets, libraries a build tool merged into the
# site's own bundle and stripped of their banner comments (esbuild --legal-comments=none), the
# way webpack/Vite/esbuild production builds ship them.
set -eu
x=$1; d=$2; esb=$3
page() { # page DIR SCRIPT-TAGS
  mkdir -p "$1"
  printf '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>Lab site</title></head>\n<body><h1>GuardHub validation lab</h1><p>A static page.</p>%s</body></html>\n' "$2" > "$1/index.html"
}
proj() { # proj DIR PKG...: a project whose node_modules holds the packages
  mkdir -p "$1/node_modules"; p=$1; shift
  for pkg in "$@"; do cp -r "$x/$pkg/package" "$p/node_modules/${pkg%-*}"; done
}
for t in bundle late bundleclean; do mkdir -p "$d/$t/static"; done

# js-bundle: moment 2.18.1 and lodash 4.17.15 bundled after 300 KB of application code (past a
# 256 KiB page read), plus Bootstrap 3.3.7 minified without its banner.
b=/tmp/b-bundle; proj $b moment-2.18.1 lodash-4.17.15
awk 'BEGIN { printf "export const messages = ["; for (i = 0; i < 6000; i++) printf "\"lab message number %05d of the shop front end\",", i; print "];" }' > $b/messages.js
cat > $b/entry.js <<'JS'
import { messages } from './messages.js';
import moment from 'moment';
import _ from 'lodash';
window.shop = { when: moment(), pages: _.chunk(messages, 20) };
JS
(cd $b && "$esb" entry.js --bundle --minify --legal-comments=none --outfile="$d/bundle/static/app.8c41e2.js" --log-level=warning)
"$esb" "$x/bootstrap-3.3.7/package/dist/js/bootstrap.js" --minify --legal-comments=none --outfile="$d/bundle/static/vendor.5d07aa.js" --log-level=warning
page "$d/bundle" '<script src="/static/vendor.5d07aa.js"></script><script src="/static/app.8c41e2.js"></script>'

# js-late: jQuery 1.12.4 (its npm dist file, banner kept) as the ninth script of the page
tags=''
for i in 1 2 3 4 5 6 7 8; do
  printf 'window.part%s = true;\n' "$i" > "$d/late/static/part$i.js"
  tags="$tags<script src=\"/static/part$i.js\"></script>"
done
cp "$x/jquery-1.12.4/package/dist/jquery.min.js" "$d/late/static/jquery.min.js"
page "$d/late" "$tags<script src=\"/static/jquery.min.js\"></script>"

# js-bundleclean: current libraries without advisories, bundled the same way, and application code
# that only looks like the libraries' version assignments
b=/tmp/b-clean; proj $b jquery-3.7.1 dayjs-1.11.13
cat > $b/lookalike.js <<'JS'
// shop widgets: we test against moment 2.18.1 and lodash 4.17.15; DOMPurify.version = 3.2.4
export const widget = { version: '2.18.1', fn: {}, isReady: true };
export function boot(e) { e.version = '2.18.1'; init(); e.fn = {}; e.isReady = true; return e; }
export function purify(a, b) { a.version = '3.2.4'; b.removed = []; return [a, b]; }
export const LIMITS = { VERSION: '4.17.15', SIZE: 200, NOTE: 'Unsupported operation' };
function init() {}
JS
cat > $b/entry.js <<'JS'
import $ from 'jquery';
import dayjs from 'dayjs';
import { widget, boot, purify, LIMITS } from './lookalike.js';
window.shop = { $, today: dayjs(), widget, boot, purify, LIMITS };
JS
(cd $b && "$esb" entry.js --bundle --minify --legal-comments=none --outfile="$d/bundleclean/static/app.1b7f90.js" --log-level=warning)
page "$d/bundleclean" '<script src="/static/app.1b7f90.js"></script>'
chmod -R a+rX "$d"
