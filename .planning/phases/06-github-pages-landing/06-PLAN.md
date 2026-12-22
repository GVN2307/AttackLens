# Phase 6 Plan: GitHub Pages Landing & Download Page

**Goal**: Provide a clean, Chitauri-style public landing and download page for AttackLens hosted for free on GitHub Pages (`https://gvn2307.github.io/AttackLens/`), matching AttackLens's light bone (`#F5F4EE`) and emerald (`#04DB7F`) design system.

## Tasks

### Task 1 — Design Landing Page in Google Stitch
- Generate desktop landing page screen inside Stitch project `10292510367880456715` using design system `assets/2649c7912cb8412b9a02e84628059352`.

### Task 2 — Build Static Site (`site/index.html`)
- Zero-dependency, fast, mobile-responsive HTML/CSS matching the Stitch layout and AttackLens tokens.
- Download cards pointing to GitHub Releases (`https://github.com/GVN2307/AttackLens/releases/latest`) for:
  - Windows Installer (`AttackLens-v0.4.0-Setup.exe`)
  - Enterprise MSI (`AttackLens-v0.4.0-x64.msi`)
  - Portable ZIP (`AttackLens-v0.4.0-win64-portable.zip`)
- One-command Docker quick start with copy button (`docker compose up -d`).
- Features overview (9-stage DuckDB pipeline, SigmaHQ rules, local Wi-Fi sharing, log tamper detection, SIEM/cloud connectors).
- Security & privacy trust strip (local-first, zero cloud lock-in, optional Bearer token, DNS-rebinding protection).

### Task 3 — GitHub Pages Workflow & README Link
- Add `.github/workflows/pages.yml` to deploy `site/` automatically on push to `main`.
- Add a clean "Website & Downloads" link badge at the top of `README.md`.

### Task 4 — Verify & Push
- Update `.planning/ROADMAP.md` and `.planning/STATE.md`, commit, and push to `origin main`.
