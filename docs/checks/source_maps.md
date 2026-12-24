# Check `source_maps` — exposed JavaScript source maps

- **Code:** `apps/scanner/internal/checks/source_maps.go` · tests: `source_maps_test.go`
- **i18n:** `checks.json` → `source_maps` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** its own module, ships disabled (migration 0047) until its scorecard meets the gate.
  Plan: **free**, because source maps were part of the free passive core through `exposed_files`.
- **Finding key:** `source_map_exposed (low)`, params `path`, `source_count`
- **Ownership:** this module owns `source_map_exposed`. `exposed_files` reported it before and keeps
  doing so only while `source_maps` does not run in the same scan. When both complete in a scan, the
  scanner keeps this module's finding and drops the other (`apps/scanner/internal/checks/ownership.go`),
  so the surface is never unscanned while this module is off, and never reported twice.

## What it detects

A JavaScript source map that the site serves publicly and that embeds the original front-end source
(`sourcesContent`). Anyone can then read the unminified code with its comments, internal API routes and
feature flags, and sometimes credentials that were never meant to ship (`js_secrets` scans those).

## How it works (GET only)

- The home page's first **5** same-origin scripts and first **2** same-origin stylesheets
  (`<link rel="stylesheet">`) are fetched. With their maps, the home page and the soft-404
  baseline this stays within the 16 requests the scan holds for each check. (`exposed_files`,
  which reports maps only while this module is off, keeps its original reach: 3 scripts,
  external maps only.)
- For each asset, the map is found by its `SourceMap` / `X-SourceMap` header or its trailing
  `sourceMappingURL` comment (`//# …` in scripts, `/*# … */` in stylesheets). An asset with
  neither is tried at its own address + `.map`, because builds often drop the comment and keep
  the file.
- A script that ends with an **inline** `data:application/json;base64,…` map is judged on that
  map, decoded in place (no request). It is reported at the script's own address. A script cut
  off by the page read (256 KiB) inside its inline map is judged like a capped map file (below).
- The map must be on the same origin, answer `200`, not be a refused redirect, and differ from the
  site's soft-404 answer.
- The map must decode as a **version 3** source map with at least one source and at least one
  **embedded** source.
- **Stylesheets are read up to 4 MiB** (scripts get the 256 KiB page read). A stylesheet's map
  reference is its last line, and one bundled stylesheet is often bigger than a page read (lab:
  pgAdmin 9.20's 360 KB `style.css` ends with `sourceMappingURL=style.js.map`).
- **Maps are read up to 16 MiB**, not the 256 KiB a page gets. Real bundles' maps are megabytes,
  and webpack writes the long `mappings` string before `sources`, so a page-sized read sees no
  source at all. A map larger than 16 MiB is judged on what was read, token by token, and it
  counts only when all of the following hold:
  - `version: 3` was read in full;
  - a non-empty `sources` was read in full;
  - a `sourcesContent` entry holds text (complete, or cut off by the read after at least 16 bytes).

  `source_count` then ends in `+` (at least that many).

Evidence holds the source file names only, never the source.

## Not reported (false-positive discipline)

- Maps with file names only (no `sourcesContent`), inline or not, and maps on another origin.
- Scripts past the fifth and stylesheets past the second (the documented reach).
- A `<script>.map` guess answered by a single-page app's catch-all page: it equals the soft-404
  baseline and is not JSON.
- **A map over 16 MiB whose `sourcesContent` lies beyond the first 16 MiB**, or a map over 16 MiB
  that is not JSON within it (Portainer's `vendor` map), or when an embedded source is cut off by the read after fewer than 16
  characters. What was read does not prove embedded source, so nothing is claimed. This is a known
  gap, not a false positive: webpack, esbuild and Vite write `sourcesContent` before `names`.

## Validation (Gate L)

- **Oracle:** `test_corpus/oracles/files/oracle_files.py` (CI `header-truth`). It is independent of
  the scanner and works as follows:
  - curl fetches each file;
  - Python's `html.parser` reads the home page (first 5 scripts, first 2 stylesheets);
  - an inline map is decoded with Python's `base64` from the whole script, never capped;
  - the map is read **whole** (up to 16 MiB) and decoded with Python's `json`;
  - it applies the same documented `.map` fallback.

  `compare.py` checks the oracle's `source_map_exposed` keys against the manifests' `source_maps`
  expectations.
- **Positives:**
  - `ef-sourcemap`;
  - `ef-mapbig`: the first embedded source alone exceeds the read;
  - `ef-mapguess`: no reference;
  - `ef-mapmany`: the map is on the fifth of six scripts (the sixth's map is out of reach and not expected);
  - `ef-mapinline`: an inline base64 `data:` map with embedded source;
  - `ef-mapcss`: a stylesheet's `/*# sourceMappingURL */` map;
  - `ks-smap-clean`, `ks-smap-gh`, `ks-smap-live`, `ks-smap-test`;
  - the heavy apps `grafana` and `portainer`, which serve maps as they ship.
- **Look-alike negatives:**
  - `ef-mapnames` and `ef-mapguessnames`: file names only;
  - `ef-mapspa`: a catch-all single-page app;
  - `ef-mapneg`: an inline map and a stylesheet map, both with file names only.

  Every other web lab target is a false-positive control.
