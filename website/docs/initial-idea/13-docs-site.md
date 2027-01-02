# 13 — Docs site + Pages contract

> Status: spec. Locks the published-site shape.

## Why this is a spec-level decision

The published site is user-visible surface. The URL layout, the artifact
contents, and the guarantees about what will *never* appear in that artifact
are as much a contract as the MCP tool schema. Follows the same rule as the
gateway itself: nothing sensitive leaves the boundary. Here the boundary is
GitHub Pages instead of an HTTP response.

## Distribution shape

`https://developerz-ai.github.io/db-mcp-gateway/` ships two co-located things
from a single Pages artifact:

- **Landing page** at `/` — React component at `website/src/pages/index.tsx`.
- **Handbook** at `/docs/` — Docusaurus-rendered from Markdown under
  `website/docs/`, structured by `website/sidebars.ts`.

The uploaded artifact is the whole `website/build/` directory produced by
`docusaurus build`, which uses SWC for HTML minification. Docusaurus emits
landing and docs together; no separate merge step.

## Landing shape

The landing at `/` is one page with its own nav and footer: it does not render
the Docusaurus navbar and footer the docs pages have. `src/pages/index.tsx`
puts the sections in order, one file each under
`website/src/components/landing/`:

1. **Nav** (`SiteNav`): Docs, Security, GitHub, developerz.ai.
2. **Hero** (`Hero`): what it is in two lines, then "Try the demo" (→ the
   demo section) and "View on GitHub".
3. **Stage** (`Stage`): three sample questions, one allowed, one refused, one
   asked for a reason first. Shows what the gateway does to each.
4. **Where does the database password live?** (`PasswordHomes`): MUST #1.
5. **Every query leaves a receipt** (`Receipts`): MUST #4, one refused and one
   allowed audit row.
6. **You set the limits** (`Limits`): `row_limit`, `statement_timeout_ms`,
   `require_reason`. Config-as-code, MUST #5.
7. **Fits what you already run** (`WorksWith`): agents, logins, databases.
8. **Try to break in** (`TryIt`): the demo's commands with a Copy button, what
   to ask next, and the quickstart (→ `/docs/deployment/quickstart`).
9. **Fair questions** (`Questions`): what the gateway does not do.
10. **Maintained by AI** (`Maintainer`): who looks after the repo.
11. **Footer** (`SiteFooter`): links and the legal line, which comes from
    `themeConfig.footer.copyright`.

What must stay true:

- **Facts match the docs.** A database, login, command, limit or error code
  shown here is one the README and the handbook also state.
- **Links are site-relative** (`/docs/...`) and assets go through `baseUrl`, so
  the page works under `/db-mcp-gateway/` and at `/`. The repo URL comes from
  `customFields.ghUrl`.
- **Theme**: dark and light follow `[data-theme]`. The colours are custom
  properties at the top of `landing.module.css`; both canvases read the same
  properties and redraw when the theme changes. The page has no theme switch.
- **Motion** is transform, opacity, clip-path and canvas only. A canvas runs no
  frame loop while it is off screen, paused or in a hidden tab. Under
  `prefers-reduced-motion` nothing plays, every result is already visible and
  Pause is not shown. Pause stops everything that moves on the page, not only
  the stage; Play, or asking a sample question, starts it again. Without
  JavaScript the page is complete, with all three questions and their results
  written out.
- **Fonts**: Chivo and Geist Mono, latin, self-hosted in `website/static/fonts/`
  beside their OFL texts, and loaded on this page only.
- **No third-party requests**: no font host, no analytics, no remote image.

The docs navbar shows the logo as `logo.webp` (30 KB); `logo.png` (41 KB, 256
colours) is for the README and link previews, which do not all read WebP.

Adding, removing or reordering a section requires an update here in the same
PR — landing shape is a public surface and drifts silently otherwise.

## Source → output

| Source | Output URL | Owner |
|---|---|---|
| `website/src/pages/index.tsx` | `/` | hand-authored React |
| `website/static/llms.txt` | `/llms.txt` | hand-authored |
| `website/static/img/**` | `/img/**` | logo + favicon assets |
| `website/static/fonts/**` | `/fonts/**` | landing fonts + their OFL texts |
| `website/sidebars.ts` | sidebar structure | Docusaurus |
| `website/docs/**/*.md` reachable from `sidebars.ts` | `/docs/**` | Docusaurus |
| files under `website/static/**` | copied to site root verbatim | Docusaurus |

Docusaurus does not perform mdBook-style recursive copies of the source docs
directory. Only `sidebars.ts`-referenced markdown gets rendered, and only
files under `website/static/` get copied verbatim.

## Guardrails

`.github/workflows/pages.yml` enforces the contract in a post-build step inside
the `build` job, before `actions/upload-pages-artifact`:

**Fail on unexpected sensitive/config assets** — scan `website/build/` for
files with extensions in a denylist (`.yaml`, `.yml`, `.env`, `.env.*`,
`.pem`, `.key`, `.toml`, `.sql`) and fail the workflow if any are found.
The gateway never leaks credentials via the docs artifact either.

Adding a new asset type that legitimately needs to ship (an SVG diagram, a
JS snippet, a CSS file) is fine — those extensions aren't in the denylist.
Adding a config-like asset is not; either move it out of `website/static/`
or extend the guard step with an explicit reason.

## Local validation parity

`bin/check` delegates to `bin/ci` and runs, in `website/`:

1. `npm run typecheck` (the Pages PR build's TypeScript check).
2. `npm run build` (the production Docusaurus build).
3. The same post-build sensitive/config-asset denylist used before Pages upload:
   case-insensitive `*.yaml`, `*.yml`, `*.env`, `.env.*`, `*.pem`, `*.key`,
   `*.toml`, and `*.sql` files under `website/build/`.

A failed typecheck, build, missing build directory, denylisted asset or scanner
error blocks local success: a job that runs and fails keeps its own non-zero
exit code and is never turned into a skip. Local diagnostics must not print
sensitive asset contents.

The Pages job requires Node 24.21.0 or later, npm and the installed website
dependencies. When that toolchain is absent the gate does not treat it as an
environment blocker: it reports a `NOT RUN:` notice naming the job, the reason
and the command that enables it, and every other job is still graded, so the
gate reaches a verdict on a box without Node dependencies:

```bash
NOT RUN: pages typecheck/build/artifact guard - website dependencies are absent (prepare: cd website && npm ci)
```

The skip is printed and repeated in the final summary; it is never silent.

Only a REQUIRED resource returns exit 75 — the Rust toolchain (cargo, rustc,
rustfmt, clippy), a C compiler (`cc`), `make`, GNU grep, the Docker CLI, the
Docker daemon, Docker Compose, or a dev stack that never became healthy. Those
make the gate unable to grade anything at all, so it refuses to grade instead
of returning a verdict.
A malformed compose file or any other compose command failure keeps its own
exit status instead: 75 is reserved for an unreachable resource or a confirmed
health failure, so the platform blames the change and not the box.

The gate performs no installation: `bin/setup` does not install website
dependencies or cargo-audit; prepare both separately. The artifact scanner must
fail on its own error rather than hiding it behind process substitution or
treating errors as an empty result. The guard runs with `website/` as its
working directory, so its `build` path is always `website/build/`. Diagnostics
must not disclose sensitive file contents or token-scanner output.

The SHA-pin scan checks each grep's status on its own, so its stages are not
one pipeline: as a pipeline, a read error (grep exits 2) in the first stage
was masked by the downstream filters (exit 1) and the scan read as clean. A
scan that cannot read `.github/workflows` now fails closed — a read error is
never an empty result.

A secret-scan hit is reported by LOCATION only (`path:line`, or the masked
path for a file-name or symlink-target hit), never by its
matched line: the hit is the credential, and the gate's output is copied into
PRs. A path that carries tokens itself has every one of them masked — a
filename holding two different tokens prints two `<redacted>` markers, never
either token.

Local website validation runs whenever the site toolchain is present, even for
Rust-only changes. The independently configured Pages workflow keeps its existing
path filters and job conditions: its PR job typechecks/builds, while the
publishing job builds and checks the artifact before upload. Local validation
combines these checks; it never uploads or deploys. Publishing remains CI-only
and credentialed; passing local checks does not guarantee deployment success.

### Build and deploy are two jobs

`pages.yml` runs a `build` job on every event (typecheck, build, the guard
above, upload of `website/build` as the artifact `github-pages`) and a `deploy`
job that `needs: build`, skips pull requests and names the same artifact.
`deploy-pages` lists a run's artifacts once, without a retry, so in one job it
could look before the upload was visible and lose the deploy.
`tests/bin/pages-workflow.test.sh` pins the split and exercises the guard against
clean, denylisted and scanner-error artifacts; `bin/ci` runs it.

## Broken links fail

`docusaurus.config.ts` sets `onBrokenLinks`, `onBrokenMarkdownLinks` and
`onBrokenAnchors` to `'throw'`, so a rename that breaks a link or a heading
fragment (`#some-heading`, which Docusaurus only warns about by default) fails
the build instead of shipping it.

`tests/bin/doc-anchors.test.sh` checks the fragments again without Node, so a
broken one also fails `bin/ci` on a box where the site is not built. It resolves
every heading fragment in `website/docs` against the heading IDs the build
renders (github-slugger rules: lowercased, the punctuation set and the control
characters deleted, each space (U+0020) replaced by one hyphen, so a run of N
spaces becomes N hyphens).

Links in the Markdown outside the site (both READMEs, `SECURITY.md`,
`examples/`) and the pages `llms.txt` lists are checked by `tests/doc_drift.rs`.

## Build-dir gitignore

`website/build/` and `website/.docusaurus/` are gitignored — Docusaurus
writes them during the build, and they must never land in the repo.
Committing a stale build would confuse readers about which version of a
page is authoritative.

## Rebuild triggers

The workflow rebuilds and republishes on push to `main` when any of these
change:

- `website/**`
- `README.md`
- `.github/workflows/pages.yml`

No other trigger publishes to Pages. Manual runs are gated behind
`workflow_dispatch`.

## Editing docs

The navbar "Edit this page" link points at the current file in `main`.
Contract: `editUrl: https://github.com/developerz-ai/db-mcp-gateway/edit/main/website/`.
Rename a markdown file → the edit link automatically follows the new path
next build.

## Theme

The docs pages use the Docusaurus classic theme (stock Infima) with a small,
enumerated set of overrides in `website/src/css/custom.css`. The landing has its
own look (see "Landing shape").

1. **Brand color scale** — `--ifm-color-primary` and its six
   dark/light shades set to emerald-500 (`#10b981`) on dark and
   emerald-700 (`#047857`) on light, where emerald-500 fails the 4.5:1
   contrast text needs, plus
   `--docusaurus-highlighted-code-line-bg` tinted to match (light + dark
   variants). Drives buttons, links, sidebar-active, and code-line
   highlights without touching any other Infima surface.
2. **Typography** — `--ifm-font-family-base` set to Inter (with a
   system-font fallback stack) and `--ifm-font-family-monospace` set to
   JetBrains Mono (with `ui-monospace` fallback).
3. **GitHub navbar icon** — `.header-github-link` replaces the "GitHub"
   text label with the mark, via a `mask-image` data-URL SVG that
   inherits `--ifm-navbar-link-color` so it themes cleanly in light and
   dark modes.

Everything else, the dark-mode palette included, inherits from Docusaurus's
default theme. Both light and dark
modes ship; dark is the default so the initial render matches the
brand. Same visual model as `react-redux.js.org`: stock Docusaurus,
brand-color swap, nothing invasive on top.
