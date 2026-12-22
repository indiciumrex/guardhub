# `source_maps` accuracy

Lab source revision `b9ebad1e6992`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 28 | 0 | 0 | 0 | 0 | 275 | 258 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `source_map_exposed` | 28 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (28)

- `airflow` / `source_map_exposed` at `http://airflow.lab.test:8080/static/appbuilder/css/bootstrap.min.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the login page stylesheet bootstrap.min.css -> this map: HTTP 200, version 3, 67 sources, 67 embedded (Bootstrap's own source, as Airflow ships it). In reach since source_maps reads 5 scripts and 2 stylesheets.
- `ef-mapbig` / `source_map_exposed` at `https://ef-mapbig.lab.test/static/app.js.map`: Files oracle (curl + Python json, whole map read): /static/app.js -> /static/app.js.map: HTTP 200, version 3, 2 sources, 2 embedded; the map (~400 KiB) is larger than a page (256 KiB) and is read whole (up to 16 MiB).
- `ef-mapcss` / `source_map_exposed` at `https://ef-mapcss.lab.test/static/app.css.map`: Files oracle (curl + Python html.parser + json): home page stylesheet /static/app.css -> /static/app.css.map: HTTP 200, version 3, 1 source, 1 embedded.
- `ef-mapguess` / `source_map_exposed` at `https://ef-mapguess.lab.test/static/app.js.map`: Files oracle: /static/app.js has no sourceMappingURL; /static/app.js.map: HTTP 200, version 3, 1 source, 1 embedded.
- `ef-mapinline` / `source_map_exposed` at `https://ef-mapinline.lab.test/static/app.js`: Files oracle (curl + Python html.parser + base64 + json): /static/app.js ends with an inline data: map, version 3, 1 source, 1 embedded (sourcesContent).
- `ef-mapmany` / `source_map_exposed` at `https://ef-mapmany.lab.test/static/5.js.map`: Files oracle (curl + Python html.parser + json): fifth home page script /static/5.js -> /static/5.js.map: HTTP 200, version 3, 1 source, 1 embedded. The sixth script's map is beyond the documented 5-script reach.
- `ef-sourcemap` / `source_map_exposed` at `https://ef-sourcemap.lab.test/static/app.js.map`: Files oracle (curl + Python html.parser, lab run 2026-11-23): home page script /static/app.js -> /static/app.js.map: HTTP 200, version 3, 2 sources, 2 embedded (sourcesContent).
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/4315.04038860e30ccfb6f1fb.js.map`: Files oracle (CI header-truth, full-lab run 49061164407, 2026-12-13, map read up to 16 MiB): a script of /login maps to this file: HTTP 200, version 3, 382 sources, 382 embedded (sourcesContent), served without authentication. Missed while the scanner read maps only to 256 KiB; found once maps are read to 16 MiB.
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/6029.0549a3fcb50e73c4b256.js.map`: Files oracle (CI header-truth, full-lab run 49061164407, 2026-12-13, map read up to 16 MiB): a script of /login maps to this file: HTTP 200, version 3, 138 sources, 138 embedded (sourcesContent), served without authentication. Missed while the scanner read maps only to 256 KiB (webpack writes "mappings" before "sources"); found once maps are read to 16 MiB.
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/78.e23f5de6c80448422166.js.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the login page's fourth script 78.e23f5de6c80448422166.js -> this map: HTTP 200, version 3, 1204 sources, 1204 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/7836.7e2f7180984229d69bc9.js.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the login page's fifth script 7836.7e2f7180984229d69bc9.js -> this map: HTTP 200, version 3, 141 sources, 141 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/runtime.a83631aa5c22ce7c0887.js.map`: Files oracle (curl + Python html.parser, local run of the pinned image, 2026-11-23): / -> same-host redirect -> /login (200), whose script runtime.a83631aa5c22ce7c0887.js maps to this file: HTTP 200, version 3, 21 sources, 21 embedded (sourcesContent), served without authentication as Grafana ships. Missing from this manifest at first; CI's accuracy run 45116314006 surfaced it as a false positive.
- `jupyter-pw` / `source_map_exposed` at `http://jupyter-pw.lab.test:8888/static/style/bootstrap-theme.min.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the login page stylesheet bootstrap-theme.min.css -> this map: HTTP 200, version 3, 6 sources, 6 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `jupyter-pw` / `source_map_exposed` at `http://jupyter-pw.lab.test:8888/static/style/bootstrap.min.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the login page stylesheet bootstrap.min.css -> this map: HTTP 200, version 3, 67 sources, 67 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `jupyter-token` / `source_map_exposed` at `http://jupyter-token.lab.test:8888/static/style/bootstrap-theme.min.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the login page stylesheet bootstrap-theme.min.css -> this map: HTTP 200, version 3, 6 sources, 6 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `jupyter-token` / `source_map_exposed` at `http://jupyter-token.lab.test:8888/static/style/bootstrap.min.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the login page stylesheet bootstrap.min.css -> this map: HTTP 200, version 3, 67 sources, 67 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `ks-baas-smap` / `source_map_exposed` at `https://ks-baas-smap.lab.test/static/app.min.js.map`: /static/app.min.js names its map, which is version 3 and embeds 2 sources.
- `ks-smap-clean` / `source_map_exposed` at `https://ks-smap-clean.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent); gitleaks finds no credential in the reconstructed source.
- `ks-smap-gh` / `source_map_exposed` at `https://ks-smap-gh.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent).
- `ks-smap-live` / `source_map_exposed` at `https://ks-smap-live.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent).
- `ks-smap-test` / `source_map_exposed` at `https://ks-smap-test.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 1 embedded source (sourcesContent).
- `mongo-express` / `source_map_exposed` at `http://mongo-express.lab.test:8081/public/css/bootstrap-theme.min.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the home page stylesheet bootstrap-theme.min.css -> this map: HTTP 200, version 3, 6 sources, 6 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `mongo-express` / `source_map_exposed` at `http://mongo-express.lab.test:8081/public/css/bootstrap.min.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the home page stylesheet bootstrap.min.css -> this map: HTTP 200, version 3, 67 sources, 67 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/main.150bb0f2229ac5d2fbbe.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the home page stylesheet main.150bb0f2229ac5d2fbbe.css -> this map: HTTP 200, version 3, 63 sources, 63 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/main.8723740b28f9085709b1.js.map`: Files oracle (CI header-truth, full-lab run 49061164407, 2026-12-13, map read up to 16 MiB): /main.8723740b28f9085709b1.js.map -> HTTP 200, version 3, 3001 sources, 3001 embedded (sourcesContent), served without authentication as Portainer ships it. Missed while the scanner read maps only to 256 KiB (webpack writes "mappings" before "sources"); found once maps are read to 16 MiB.
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/runtime.50ce8deb4b101ed5ed67.js.map`: Files oracle (CI header-truth, 2026-12): /runtime.50ce8deb4b101ed5ed67.js.map -> HTTP 200, version 3, 18 sources, 18 embedded (sourcesContent), served without authentication as Portainer ships it (the 2.45.4 release tarball contains public/runtime.50ce8deb4b101ed5ed67.js.map, 20651 bytes).
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/vendor.21cefab7228e04e3f0a8.js.map`: Larger than the scanner's 16 MiB map read: the scanner reports it from what it read (version 3, sources, an embedded source within the first 16 MiB; source_count ends in "+"). Full-lab run 49067328318 (2026-12-13) surfaced it as a false positive because the files oracle then stopped at 16 MiB too ("not JSON"); the oracle now reads maps whole (up to 256 MiB) and header-truth checks this expectation against it.
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/vendor.e1ef2dedb0960c0baf98.css.map`: Files oracle (curl + Python html.parser + json, CI header-truth run 50845104779, 2026-12-21): the home page stylesheet vendor.e1ef2dedb0960c0baf98.css -> this map: HTTP 200, version 3, 81 sources, 81 embedded. In reach since source_maps reads 5 scripts and 2 stylesheets.

