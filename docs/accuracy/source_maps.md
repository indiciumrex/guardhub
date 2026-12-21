# `source_maps` accuracy

Lab source revision `62d014acd859`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 14 | 0 | 0 | 0 | 0 | 264 | 254 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `source_map_exposed` | 14 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (14)

- `ef-mapbig` / `source_map_exposed` at `https://ef-mapbig.lab.test/static/app.js.map`: Files oracle (curl + Python json, whole map read): /static/app.js -> /static/app.js.map: HTTP 200, version 3, 2 sources, 2 embedded; the map (~400 KiB) is larger than a page (256 KiB) and is read whole (up to 16 MiB).
- `ef-mapguess` / `source_map_exposed` at `https://ef-mapguess.lab.test/static/app.js.map`: Files oracle: /static/app.js has no sourceMappingURL; /static/app.js.map: HTTP 200, version 3, 1 source, 1 embedded.
- `ef-sourcemap` / `source_map_exposed` at `https://ef-sourcemap.lab.test/static/app.js.map`: Files oracle (curl + Python html.parser, lab run 2026-11-23): home page script /static/app.js -> /static/app.js.map: HTTP 200, version 3, 2 sources, 2 embedded (sourcesContent).
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/4315.04038860e30ccfb6f1fb.js.map`: Files oracle (CI header-truth, full-lab run 49061164407, 2026-12-13, map read up to 16 MiB): a script of /login maps to this file: HTTP 200, version 3, 382 sources, 382 embedded (sourcesContent), served without authentication. Missed while the scanner read maps only to 256 KiB; found once maps are read to 16 MiB.
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/6029.0549a3fcb50e73c4b256.js.map`: Files oracle (CI header-truth, full-lab run 49061164407, 2026-12-13, map read up to 16 MiB): a script of /login maps to this file: HTTP 200, version 3, 138 sources, 138 embedded (sourcesContent), served without authentication. Missed while the scanner read maps only to 256 KiB (webpack writes "mappings" before "sources"); found once maps are read to 16 MiB.
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/runtime.a83631aa5c22ce7c0887.js.map`: Files oracle (curl + Python html.parser, local run of the pinned image, 2026-11-23): / -> same-host redirect -> /login (200), whose script runtime.a83631aa5c22ce7c0887.js maps to this file: HTTP 200, version 3, 21 sources, 21 embedded (sourcesContent), served without authentication as Grafana ships. Missing from this manifest at first; CI's accuracy run 45116314006 surfaced it as a false positive.
- `ks-baas-smap` / `source_map_exposed` at `https://ks-baas-smap.lab.test/static/app.min.js.map`: /static/app.min.js names its map, which is version 3 and embeds 2 sources.
- `ks-smap-clean` / `source_map_exposed` at `https://ks-smap-clean.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent); gitleaks finds no credential in the reconstructed source.
- `ks-smap-gh` / `source_map_exposed` at `https://ks-smap-gh.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent).
- `ks-smap-live` / `source_map_exposed` at `https://ks-smap-live.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent).
- `ks-smap-test` / `source_map_exposed` at `https://ks-smap-test.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 1 embedded source (sourcesContent).
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/main.8723740b28f9085709b1.js.map`: Files oracle (CI header-truth, full-lab run 49061164407, 2026-12-13, map read up to 16 MiB): /main.8723740b28f9085709b1.js.map -> HTTP 200, version 3, 3001 sources, 3001 embedded (sourcesContent), served without authentication as Portainer ships it. Missed while the scanner read maps only to 256 KiB (webpack writes "mappings" before "sources"); found once maps are read to 16 MiB.
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/runtime.50ce8deb4b101ed5ed67.js.map`: Files oracle (CI header-truth, 2026-12): /runtime.50ce8deb4b101ed5ed67.js.map -> HTTP 200, version 3, 18 sources, 18 embedded (sourcesContent), served without authentication as Portainer ships it (the 2.45.4 release tarball contains public/runtime.50ce8deb4b101ed5ed67.js.map, 20651 bytes).
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/vendor.21cefab7228e04e3f0a8.js.map`: Larger than the scanner's 16 MiB map read: the scanner reports it from what it read (version 3, sources, an embedded source within the first 16 MiB; source_count ends in "+"). Full-lab run 49067328318 (2026-12-13) surfaced it as a false positive because the files oracle then stopped at 16 MiB too ("not JSON"); the oracle now reads maps whole (up to 256 MiB) and header-truth checks this expectation against it.

