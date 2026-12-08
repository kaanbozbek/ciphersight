# Third-party notices

CipherSight is licensed under Apache-2.0. The release binary and container image include the components below.
Versions are those pinned in `go.mod` / `web/package-lock.json` at the time of writing; regenerate this file
when dependencies change (`go list -deps ./cmd/ciphersight`, `npm ls --omit=dev --all` in `web/`).

## Go modules compiled into the binary

| Module | Version | License |
|---|---|---|
| modernc.org/sqlite (pure-Go SQLite; SQLite itself is public domain) | v1.40.1 | BSD-3-Clause |
| modernc.org/libc | v1.66.10 | BSD-3-Clause |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause |
| modernc.org/memory | v1.11.0 | BSD-3-Clause |
| gopkg.in/yaml.v3 | v3.0.1 | MIT and Apache-2.0 (see NOTICE) |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/dustin/go-humanize | v1.0.1 | MIT |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748 | BSD-3-Clause |
| golang.org/x/sys | v0.44.0 | BSD-3-Clause |
| golang.org/x/exp | v0.0.0-20250620022241 | BSD-3-Clause |
| Go standard library | 1.27.4 | BSD-3-Clause |

Test-only (not shipped): `github.com/santhosh-tekuri/jsonschema/v6` (Apache-2.0).

## Web UI (bundled into `web/dist`, embedded into the binary)

| Package | License |
|---|---|
| react, react-dom, scheduler, react-is | MIT |
| react-router, react-router-dom, cookie, set-cookie-parser | MIT |
| recharts, redux, @reduxjs/toolkit, react-redux, redux-thunk, reselect, immer, es-toolkit, eventemitter3, decimal.js-light, tiny-invariant, use-sync-external-store | MIT |
| victory-vendor | MIT AND ISC AND BSD-3-Clause |
| d3-array, d3-color, d3-format, d3-interpolate, d3-path, d3-scale, d3-shape, d3-time, d3-time-format, d3-timer, internmap | ISC |
| d3-ease | BSD-3-Clause |
| @radix-ui/react-dialog and its @radix-ui/* dependencies, react-remove-scroll, react-remove-scroll-bar, react-style-singleton, use-callback-ref, use-sidecar, get-nonce, detect-node-es | MIT |
| tslib | 0BSD |
| @fontsource-variable/dm-sans, @fontsource-variable/space-grotesk | SIL Open Font License 1.1 |
| lucide-react (including Feather icons) | ISC and MIT |

Build-time tooling (Vite, Tailwind CSS, TypeScript, ESLint, Playwright) is not shipped.

## Container base image

`alpine:3.24` with `git`, `ca-certificates` and `tzdata` from Alpine packages (GPL-2.0-only for git, MPL-2.0 for the
CA bundle, public domain for tzdata). Source is available from the Alpine Linux package repositories.

## Data files in the repository

| File | Source | License |
|---|---|---|
| `testdata/schemas/sarif-schema-2.1.0.json` | OASIS SARIF TC | OASIS IPR policy (published schema, unmodified) |
| `testdata/schemas/bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json` | CycloneDX (OWASP) | Apache-2.0 |

Rule metadata references public standards (NIST, IETF RFCs, OWASP); only titles and URLs are included.
