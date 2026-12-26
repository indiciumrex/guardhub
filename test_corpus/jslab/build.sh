#!/bin/sh
# build.sh PKGDIR OUT: one site per js-* target; each gets clean's page plus its scripts.
set -eu
x=$1; d=$2
page() { # page DIR SCRIPT-TAGS
  mkdir -p "$1"
  printf '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>Lab site</title></head>\n<body><h1>GuardHub validation lab</h1><p>A static page.</p>%s</body></html>\n' "$2" > "$1/index.html"
}
for t in jquery bootstrap moment cdn current renamed mention; do mkdir -p "$d/$t/static"; done
cp "$x/jquery-1.12.4/package/dist/jquery.min.js" "$d/jquery/static/jquery.min.js"
page "$d/jquery" '<script src="/static/jquery.min.js"></script>'
cp "$x/bootstrap-3.3.7/package/dist/js/bootstrap.min.js" "$d/bootstrap/static/bootstrap.min.js"
page "$d/bootstrap" '<script src="/static/bootstrap.min.js"></script>'
cp "$x/moment-2.18.1/package/moment.js" "$d/moment/static/moment.js"
page "$d/moment" '<script src="/static/moment.js"></script>'
# cross-origin: never fetched (no internet in the lab); the version is the CDN path's
page "$d/cdn" '<script src="https://code.jquery.com/ui/1.12.1/jquery-ui.min.js"></script>'
cp "$x/jquery-3.7.1/package/dist/jquery.min.js" "$d/current/static/jquery.min.js"
page "$d/current" '<script src="/static/jquery.min.js"></script>'
# the file name says 1.8.3; the file is jQuery 3.7.1
cp "$x/jquery-3.7.1/package/dist/jquery.min.js" "$d/renamed/static/jquery-1.8.3.min.js"
page "$d/renamed" '<script src="/static/jquery-1.8.3.min.js"></script>'
printf '/* Shop widgets. This file needs jQuery v1.12.4 or later on the page. */\nwindow.shop = { ready: true };\n' > "$d/mention/static/app.js"
page "$d/mention" '<script src="/static/app.js"></script>'
# second set (2026-12): one site per group, each script a real dist file (js_libraries_more.go)
for t in more1 more2 more3 bundle morecurrent morecdn moremention; do mkdir -p "$d/$t/static"; done
tags() { # tags DIR FILE... : copy each FILE (relative to $x) into DIR/static, print its script tag
  dir=$1; shift
  for f in "$@"; do b=$(basename "$f"); cp "$x/$f" "$dir/static/$b"; printf '<script src="/static/%s"></script>' "$b"; done
}
page "$d/more1" "$(tags "$d/more1" jquery-validation-1.19.2/package/dist/jquery.validate.min.js axios-0.21.0/package/dist/axios.min.js chart.js-2.9.3/package/dist/Chart.min.js select2-4.0.5/package/dist/js/select2.min.js markdown-it-12.3.0/package/dist/markdown-it.min.js ua-parser-js-0.7.21/package/dist/ua-parser.min.js)"
page "$d/more2" "$(tags "$d/more2" jszip-3.1.5/package/dist/jszip.min.js datatables.net-1.10.20/package/js/jquery.dataTables.min.js video.js-7.13.3/package/dist/video.min.js quill-1.3.7/package/dist/quill.min.js swiper-6.4.0/package/swiper-bundle.min.js react-dom-16.4.0/package/umd/react-dom.production.min.js)"
page "$d/more3" "$(tags "$d/more3" highcharts-7.1.0/package/highcharts.js)"
# a vendor bundle that keeps each library's license banner: two vulnerable, one current
{ cat "$x/underscore-1.12.0/package/underscore-min.js"; echo; cat "$x/bootstrap-select-1.13.5/package/dist/js/bootstrap-select.min.js"; echo; cat "$x/jszip-3.10.2/package/dist/jszip.min.js"; echo; } > "$d/bundle/static/vendor.js"
page "$d/bundle" '<script src="/static/vendor.js"></script>'
# current releases: banner read, version certain, no advisory (negative)
page "$d/morecurrent" "$(tags "$d/morecurrent" underscore-1.13.9/package/underscore-min.js jquery-validation-1.23.0/package/dist/jquery.validate.min.js axios-1.23.0/package/dist/axios.min.js chart.js-4.6.4/package/dist/chart.umd.min.js select2-4.2.0/package/dist/js/select2.min.js jszip-3.10.2/package/dist/jszip.min.js)"
# cross-origin, never fetched: the version is the CDN path's
page "$d/morecdn" '<script src="https://cdnjs.cloudflare.com/ajax/libs/underscore.js/1.12.0/underscore-min.js"></script><script src="https://cdnjs.cloudflare.com/ajax/libs/UAParser.js/0.7.21/ua-parser.min.js"></script><script src="https://cdnjs.cloudflare.com/ajax/libs/react-dom/16.4.0/umd/react-dom.production.min.js"></script><script src="https://cdnjs.cloudflare.com/ajax/libs/quill/1.3.7/quill.min.js"></script><script src="https://cdnjs.cloudflare.com/ajax/libs/jquery-validate/1.19.2/jquery.validate.min.js"></script><script src="https://cdnjs.cloudflare.com/ajax/libs/Swiper/6.4.0/swiper-bundle.min.js"></script>'
# application code that names vulnerable versions in a comment (negative: no banner)
cat > "$d/moremention/static/app.js" <<'JS'
/* Dashboard widgets. Tested with Chart.js v2.9.3, Select2 4.0.5, axios v0.21.0,
   UAParser.js v0.7.21, Swiper 6.4.0 and DataTables 1.10.20.
   Underscore.js 1.12.0 and JSZip v3.1.5 are loaded by the host page.
   See the Highcharts JS v7.1.0 (2019-04-01) docs and Video.js 7.13.3 release notes.
   React v16.4.0 (react-dom) and Bootstrap-select v1.13.5 are pinned in package.json;
   markdown-it 12.3.0 renders the help pages; jQuery Validation Plugin v1.19.2 checks forms. */
window.dash = { ready: true };
JS
page "$d/moremention" '<script src="/static/app.js"></script>'
chmod -R a+rX "$d"
