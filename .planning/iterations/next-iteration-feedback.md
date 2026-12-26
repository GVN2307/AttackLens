# Next Iteration Feedback — Client Critic Evaluation

## Revision Log

| Round | Date | Source Agent | Conversation ID | Summary |
|---|---|---|---|---|
| **Round 1** | 2026-12-26 | Client Critic User Agent | `dd9b9f7f-ac61-4a58-8bc2-521f7a508e8a` | Initial skeptical buyer/user evaluation vs. Hayabusa+Takajō, Chainsaw, Wazuh, Graylog Open, BloodHound CE, Velociraptor, Security Onion, Elastic/OpenSearch, and Splunk Free. Logged 12 objections (`U-01`–`U-12`), honest competitive wedge, verified root causes, and prioritized patch/remediation plan (Phases 7–9). |

---

## Round 1 — Faithful Client-Critic Record (2026-12-26)

> **Source:** Client Critic User Agent (`dd9b9f7f-ac61-4a58-8bc2-521f7a508e8a`)  
> Recorded verbatim without softening or spin.

### Bottom-Line Verdict

Right now, AttackLens reads like an impressive hackathon prototype (Mitigata CyberForge finals, team of 2) with a genuinely smart DuckDB-on-a-laptop core—**not** a tool I can justify deploying over mature free alternatives yet. If I am doing offline Windows DFIR, I reach for **Hayabusa + Takajō** or **Chainsaw**. If I need continuous monitoring/SIEM/compliance for a small team, I install **Wazuh** or **Graylog Open**. If I want real attack-path graphs in Active Directory/Entra ID, I use **BloodHound CE**. AttackLens only wins in a narrow wedge today: **single-analyst, offline, multi-GB log triage where you want automated cross-alert kill-chain reconstruction + plain-English reporting on a laptop without standing up a cluster.**

### 1. Repo Reality Check

- **Origin & maturity:** Built by a team of 2 for Mitigata CyberForge finals (`README.md`). Even repo URLs conflict: `README.md` Docker instructions clone `kandiharish/AttackLens`, while `site/index.html` and the Pages link point to `GVN2307/AttackLens`.
- **Architecture:** 9-stage Python 3.12 + DuckDB (`memory_limit='5GB'`) + FastAPI + React/Cytoscape.js pipeline + vendored SigmaHQ (3,779 rules via pySigma).
- **Windows installer trust:** `site/index.html` offers `AttackLens-v0.4.0-Setup.exe`, `.msi`, and portable `.zip`, with no mention of code signing / Authenticode anywhere in the repo docs.
- **Measured reality:** Synthetic benchmarks cover only 5 planted attacks / 21 steps; at 32.2 GB (`g30`), attack reconstruction dropped to 80% (4/5). Real-world organiser FortiGate `firex-10G.log` (6.54 GB) dropped 13,327,641 rows (`decode_error`). Synthetic FortiGate `f1` scored 23.08% detection and 0 attacks rebuilt.
- **SigmaHQ reality:** Out of 3,779 rules, 1,672 compiled, 1,657 ran, and only 11 fired (1,314 of 1,414 alerts came from one rule). Turning Sigma ON raised strict false alarms from `0.0% -> 28.57%` and dropped label accuracy from `100.0% -> 95.24%`.
- **SIEM/Cloud status:** Zero connectors tested against real Elastic, Splunk, Sentinel, AWS, Azure, or GCP tenants—mock-tested only (`tools/mock_siem.py`), with documented cursor/stall/overlap caveats.

### 2. Objections (`U-01` – `U-12`)

- **U-01 (Blocker) — Native Windows EVTX & Offline Triage:**  
  Hayabusa + Takajō ([link 1](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE7DBASNo56B0BOi1K98BkGO3AqeY7S614TWt43tIKkzXfV4GN0JrOmRI2VYhj-o2I9hYAU9X8HLUlXJPysGc3JtC0Uxh31SxSOyQM1GrcvIrsfqNnJc1kZaRZfCEHQx_JS), [link 2](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGV2QkSWQlrZZXnYiVZrNGCIcR5Vp1El8xdBePulDVR5x3psSr7GktM6y3yHdFNJv5c3XIYbdOTYkf9BMVRM0EkMaU21YpVRUIFcZY7t8tBGvpNvx_-ROt2CQCGJ6sRbw==)) and Chainsaw ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHeNvBT9VTFwbjhcB4Qi_geVGZVt4OXFyD0CtJZ5ZEWTYSuBsTGvOgtymHZoNzWdpkzw2Kea9v9W5Y3oKvBeX_NyEwV1cmGbKw0C-7Vhv1Lx5-O0oiiLLbEpw_UHbpZNX4OENTWySoDRt38sfsBCJT8wLfpVCjG)) parse binary `.evtx` (+ MFT in Chainsaw) natively; AttackLens only accepts text/JSON exports.
- **U-02 (Blocker) — Detection Quality & Sigma Signal-to-Noise:**  
  Hayabusa curated low-FP rules ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF6Z9V-bkRYkTbCR77gRw9A6TryQ9A6TryQ9A6TryQ9-uEv4LfBdgOEWkb2RZR1wPecCm9u1OzQBmjvC-ubVv-vjUNb3LE0aa7x2VbpKZYVUYei_hxtNQ_qlnD_ec7HBAAA==)), Elastic Security rule repo ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQESNZ4RKNoRNlq2Zn1UsDU8MMO0mgeGzlvSdNDxqwHK8IXly9XYGgbJfsVgy_JlY8eDy2DS1RkPVvWo7pXSAs6BcUNtGP37ou43gQkmZsL4hAiHPo9RVAH5_6sNLg==)), OpenSearch Security Analytics ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFF10BCOb2M_QmWQivLJVGp4-0lAoKm5IXAmBC0mTZWVN3ZGUnafj9Wr9udM_TsKXFwKG_0HcXgsOE4rlcOIkuQ8cXgH7huA6-8pD99GCwa9dUNqZeXssh0VQ3t5i3pGC3qX8PXuz16r50=)). Enabling Sigma in AttackLens jumped FP `0.0% -> 28.57%`; FortiGate `f1` hit 23.08% detection / 0 rebuilt.
- **U-03 (High) — Time to First Value (Docker on Windows):**  
  `docker_demo` 210 MB took `650.7 s` (~11 min) via Windows bind mount vs `64.3 s` natively; Hayabusa/Chainsaw run in seconds.
- **U-04 (High) — Continuous Monitoring, Endpoint Telemetry & Active Response:**  
  Wazuh ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGwNg9i6zUftw9fUeKJojHNrFjezBtODMIX4yXrRr380RafqAiYRiTNd3tZ7TOzz4Rtgx1igBPeUT2KC1pe6sxZNrUD3omNQ0tLM8qMjLAvkWV6mj_Cda86ry89kjEc73I--e7e6vr7HRQethzvYaPEqmlG_X-f_pNeJG4XZWWHQzxCVKJV4SVpZD8ZqVFuL0TBi_HemYCfTsimqJj)), Velociraptor ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHPUPZ2V3OBtBLSS_uzXa8w5tCwwCh2HtSRTjWObHN3U6j1kAQVTqTJdHdPhIpC9LTyNXiKdbT_tYeIayjTTLm9bTX8rBohTrXaKkcZzKJFz_LMDXdGJjnC0PLqWcuk97GQ=)), Security Onion ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQH-ZYqmKfpdsh-ri_8Y7jeJ8lsRZPOox4VsI2haO0HZK1eZV2Z6blmfTnhJ9GywABjXZSl2VbIoJZMqBjY7_QnR0EygieGt1Y5TAoLjLXk41YEO--AD0dvo09CAwqxj6Ju0Ug=)).
- **U-05 (Medium) — Attack-Path Visualization ("Reach Next"):**  
  BloodHound CE ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHY_7QpJ-9dVxafPgVFnkWe85PqIPH2kEmWvh3iGR054xHbIS1hRSloE5hG_TpOdyeosForp_ECHIzJ1csthRBD4yoN4pS5Rfxjo7H1dfgfLA0mGkQedfWp5sBwEmBioyeIzvPOzs9iwkRE0FeByCgtMZHgEgTgBPKbB4=)) maps real AD/Entra privileges; AttackLens only infers 3 hops from observed logs.
- **U-06 (High for teams / Low solo) — Team Collaboration, Auth, RBAC & Case Management:**  
  Wazuh RBAC/alerting ([link 1](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFbAb9x6InoDp0PrLusqipBq2SckCNE4rKTwIxz4v9MU3Vx2NcDuphK0fAZ4osSgDu4QKSjHJXFjdfnm1HslL1abtxY1OoVzZj4SBQo7Ate0hg7BtlhDTab9jaQEUHgiiXtjxtnd77v2Pi1nQsFzaZMkvVbmTFe6sA_ek91Nc9Op7Gx-b8E4pg=), [link 2](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGHsN1BhEIDy261dOe8EFKt6-U6-vCpVQnn-mZgEv18CGI2er0iFOKiCfsh5MCZhG-YoFmrGsmtSUgBM8wUTAVg4Y9CNFFsVRqjR9KsgPXimJcHR94kPddQmkRG1p7zkRxmOitVy5ZJ3wPX-zYL-0cz615-tXZn2xP-T8LibaGUytwdxzyUHg8uj2r7sqTSPAbe1aCqID_jaWXwk5knXIQ=)), Security Onion case management. AttackLens has no accounts/RBAC, no case notes/status, refuses concurrent runs (HTTP 409).
- **U-07 (High) — Unverified SIEM & Cloud Connectors:**  
  Mock-tested only, cursor/stall/overlap caveats; Linux/Docker secret saving needs `ATTACKLENS_SECRETS_KEY`.
- **U-08 (High) — Real-World Messy Log Robustness:**  
  13.3M rows dropped (`decode_error`) on `firex-10G.log` (59% of 6.54 GB file), 0 incidents on `firex-30G.log`.
- **U-09 (High) — Trust, Code Signing, Docs & Repo Consistency:**  
  `kandiharish/AttackLens` vs `GVN2307/AttackLens` mismatch, no Authenticode signing mentioned, no checksums/SBOM on landing page, hackathon framing.
- **U-10 (Medium) — Cost & Licensing Reality Check:**  
  Graylog Open ([link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFa5DLNgk5zBeJfdljd6yMQYhmC92exKfSrkUgO6q9VN7USCm8Bh3aKWErSlYH6pang-nwcO52cxBtNWauP2Xl5hY4ZZeD0pJKC81bXmEPsXGa5)) & Wazuh are also free with no caps; only Splunk Free (500 MB/day: [link](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGruZUBcYdXAoNwQ1B8dlT8bWgJ7po2hbFK4liY68PYsyRjBEiefJ7rssMO3Gr6pwWsEZTbioe_NwjDKxFI0_BZwkn99a5Wq6OFvIXQ5dj_A0cmIQv-ceLcPOo3bPH0o_WzGxKv7g9wIu9gUrp8bUxIHhSeOJmXewRiQjJZQfzVta20l7mSLV05g97INb3oSln0_GXeBYoI95lBRw_pNsiLWdPOz1ANpqzZuTYG6D8=)) has a steep cap.
- **U-11 (Medium) — Scale & Query Flexibility:**  
  No ad-hoc SQL hunt console in the UI over already-ingested Parquet tables.
- **U-12 (Medium) — Single-Operator Messaging Contradiction:**  
  `site/index.html` pitches Wi-Fi sharing + Enterprise MSI while `README.md` §1/§14 warn to keep on `127.0.0.1` only.

> Note on verbatim URL typo: In `U-02`, the Hayabusa link above preserves the exact string delivered by the client-critic payload.

### 3. Adoption Impact

- Blocks adoption by DFIR analysts who receive raw `.evtx` collections and expect sub-minute triage.
- Blocks adoption by SOC teams needing multi-user case management, RBAC, or validated cloud/SIEM ingestion.
- Creates trust friction on Windows downloads (unsigned `.exe`/`.msi`, no SHA-256/SBOM, conflicting GitHub URLs) and positioning confusion (Wi-Fi sharing vs loopback-only warning).

### 4. "What Would Convince Me" (Top 5 Changes to Switch)

1. Native binary `.evtx` ingestion.
2. Fix messy real-log decoding (UTF-8 fallback + NUL chunking) + real public attack dataset benchmarks + curated low-FP Sigma profiles.
3. Fix Docker-on-Windows first-start penalty (11 min -> < 30 s) + unify repo URLs + sign/checksum Windows binaries.
4. Align `site/index.html` <-> `README.md` positioning around offline IR attack-path reconstructor & SIEM companion; don't overclaim unverified enterprise SIEM connectors.
5. Differentiating features: BloodHound/SharpHound JSON overlay onto reach-next + read-only DuckDB SQL hunt console in UI.

---

## Honest Competitive Wedge (Where AttackLens Already Wins)

1. **Multi-GB single-laptop speed with bounded RAM:** 32.2 GB / 39.1M events in 9m56s at 3.13 GB peak RSS, p50 3.68 ms reads.
2. **Automated N alerts -> 1 incident kill-chain linking + plain-English offline report:** Eliminates manual alert correlation for a single analyst.
3. **No ingest caps & 100% offline air-gapped UX:** Zero cloud dependencies, deterministic template reporting by default.
4. **Pivot-back query generation:** SPL / KQL / Lucene generation for jumping back into existing SIEMs.
5. **Log integrity / tamper checking & transparent drop accounting:** Explicit byte/line accounting and integrity stage rather than silently hiding drops.

---

## Detailed Patch & Remediation Table (`U-01` – `U-12`)

All root causes below were verified directly against the current repository before planning.

| ID | Objection & Alternatives Beating AttackLens | Verified Repo Root Cause | Concrete Smallest Effective Patch / Feature / Positioning Change | Effort | Priority | Verifiable Acceptance Criteria |
|---|---|---|---|---|---|---|
| **U-01** | **Native Windows EVTX & Offline Triage** — Hayabusa + Takajō, Chainsaw parse binary `.evtx` (+ MFT in Chainsaw) natively. | `config/pipeline.yaml` (line 95) restricts `upload.allowed_extensions` to `[".log", ".txt", ".csv", ".json", ".jsonl", ".ndjson", ".cef", ".syslog"]`. No `.evtx` parser exists in `backend/attacklens/ingest*.py`. | **Feature (Phase 8):** Add `evtx` to `upload.allowed_extensions` in `config/pipeline.yaml` and introduce a streaming `.evtx` -> JSONL/Parquet unpacker adapter (e.g., `evtx` Rust/Python binding or invoking `evtx_dump` / `python-evtx` in Stage 0 `cloud_unpack`). Document MFT as out-of-scope (point to Chainsaw for MFT). | **M** | **P0** | Dropping a real `.evtx` file (e.g., Security.evtx) via upload or CLI unpacks and ingests through Stages 0–8 with zero manual pre-conversion, producing normalized events and MITRE-labeled alerts. Unit test covers malformed + valid `.evtx` fixture. |
| **U-02** | **Detection Quality & Sigma Signal-to-Noise** — Hayabusa curated low-FP rules, Elastic Security rules, OpenSearch Security Analytics. | `config/pipeline.yaml` (lines 79–84) and `backend/attacklens/sigma_rules.py` (lines 48, 376) default to `min_level: "low"` and `status: [stable, test, experimental]` with `enabled: true`. This fires noisy experimental/low rules (1,314/1,414 alerts from 1 rule; FP 0.0% -> 28.57%). | **Patch + Benchmark (Phase 8):** Change default Sigma profile in `config/pipeline.yaml` / `sigma_rules.py` to `min_level: "medium"` (or `"high"` for balanced triage) and `status: [stable, test]`; expose profile selector (`strict` / `balanced` / `hunt`) in UI/config. Add FortiGate-specific detection rules + linking rules, and publish benchmark results against a public real attack dataset (e.g., Mordor / EVTX-ATTACK-SAMPLES) alongside synthetic `g1`/`g10`/`f1`. | **M** | **P0** | Default Sigma profile keeps strict FP rate `< 5%` on the benchmark suite while maintaining or improving label accuracy vs Sigma OFF. Public attack dataset benchmark table is committed with reproducible command + metrics JSON. |
| **U-03** | **Time to First Value (Docker on Windows)** — Hayabusa/Chainsaw run in seconds; `docker_demo` took `650.7 s` (~11 min). | `docker-compose.yml` (line 12) bind-mounts `./data:/app/data` on Windows host filesystem. Comment on line 32 confirms `~3-11 min` first start purely due to bind-mount write amplification. | **Packaging Fix (Phase 7):** Switch hot pipeline working dirs (`/app/data/spill`, `/app/data/parquet`, `/app/data/out`) to a Docker named volume (e.g., `attacklens_data:/app/data`) or bake a pre-built tiny `docker_demo` result into the image while keeping user uploads in a separate bind mount `./uploads:/app/uploads`. | **S** | **P0** | Fresh `docker compose up -d` on Windows reaches healthy `/api/health` in `< 30 s` (when reusing precomputed demo) or `< 90 s` (when running 200 MB demo on named volume). |
| **U-04** | **Continuous Monitoring, Endpoint Telemetry & Active Response** — Wazuh, Velociraptor, Security Onion provide live agents and active response. | By design, AttackLens is an offline/batch + lightweight polling analysis tool, not an endpoint agent/EDR. | **Positioning Change (Phase 7):** Explicitly position AttackLens in `README.md` and `site/index.html` as a **post-collection offline IR & kill-chain reconstruction companion** that complements Wazuh/Velociraptor/Security Onion—not a replacement for live endpoint agents or active response. | **XS** | **P0** | Both `README.md` and `site/index.html` contain a concise "When to use AttackLens vs. Wazuh / Velociraptor / Security Onion" table with zero implied EDR/active-response claims. |
| **U-05** | **Attack-Path Visualization ("Reach Next")** — BloodHound CE maps real AD/Entra privileges; AttackLens only infers 3 hops from observed logs. | `backend/attacklens/reach.py` (lines 2, 24, 210–238) computes BFS (`max_hops: 3`) solely from observed `events` table logons/ports, with no directory privilege graph. | **Feature (Phase 9):** Add an optional BloodHound/SharpHound JSON importer (`computers.json`, `users.json`, `groups.json` / AD ACL edges) that overlays real privilege edges onto `reach.py`'s BFS graph, clearly distinguishing *observed log edges* from *directory privilege edges*. | **L** | **P2** | Importing a sample BloodHound CE JSON zip overlays privilege edges onto an incident's "Reach Next" graph, with legend distinguishing observed vs. privilege hops and unit tests verifying path scoring. |
| **U-06** | **Team Collaboration, Auth, RBAC & Case Management** — Wazuh RBAC/alerting and Security Onion case management; AttackLens refuses concurrent runs (`HTTP 409`). | `backend/attacklens/api.py` (line 265) raises `HTTPException(status_code=409)` on concurrent runs. No multi-user accounts, RBAC, or case status/notes exist (only optional single `ATTACKLENS_API_TOKEN` bearer guard). | **Positioning + Small Feature (Phase 7 + Phase 9):** Short-term (P0): state single-analyst scope clearly in docs (do not pitch team SOC replacement). Longer-term (P2): add lightweight local incident status (`open`/`triaging`/`closed`) + analyst markdown notes persisted in `data/out/<set>/notes.json` and basic job queuing instead of hard 409 rejection. | **S** (pos) / **M** (notes+queue) | **P2** | Docs explicitly scope v0.x as single-analyst. Phase 9 adds persistent incident status/notes across reloads and queues a second run cleanly with status reporting instead of silent failure. |
| **U-07** | **Unverified SIEM & Cloud Connectors** — Mock-tested only (`tools/mock_siem.py`), cursor/stall/overlap caveats; Linux/Docker secrets require `ATTACKLENS_SECRETS_KEY`. | `backend/attacklens/secrets_store.py` (lines 30, 181) requires `ATTACKLENS_SECRETS_KEY` on non-Windows platforms without DPAPI. `README.md` documents mock-only validation. | **Docs + Honesty Pass (Phase 7):** Label SIEM/cloud connectors explicitly as **"Beta / Mock-Tested Only"** in `README.md` §11 and UI Integrations tab, document `ATTACKLENS_SECRETS_KEY` setup for Docker/Linux with a one-liner generator, and create a tracked real-tenant validation checklist for a future milestone. | **XS** | **P1** | UI Integrations tab and `README.md` §11 display `Beta (mock-tested)` badges and exact `ATTACKLENS_SECRETS_KEY` generation instructions for Docker/Linux. |
| **U-08** | **Real-World Messy Log Robustness** — 13.3M rows dropped (`decode_error`) on `firex-10G.log` (59% of 6.54 GB), 0 incidents on `firex-30G.log`. | `backend/attacklens/db.py` (lines 64–86) `line_reader()` relies on DuckDB `read_csv(..., ignore_errors=true)` which skips invalid UTF-8 lines silently unless `encoding='latin-1'` is passed. `backend/attacklens/ingest.py` (line 340) buckets all missing lines as `decode_error`. | **Core Pipeline Fix (Phase 8):** Update `line_reader()` callers in `ingest_lines.py` / `ingest_syslog.py` (or add a retry/fallback mode) to ingest messy text logs using `encoding='latin-1'` (or chunked UTF-8 replacement decoding with NUL stripping) so byte sequences never silently drop 59% of a file. Preserve exact drop counters for truly unparseable rows. | **M** | **P1** | Regression test with mixed invalid-UTF-8 bytes + embedded NUL runs ingests 100% of physical lines with `decode_error == 0` and correctly parses valid key=value/syslog payloads on the same line or adjacent lines. |
| **U-09** | **Trust, Code Signing, Docs & Repo Consistency** — `kandiharish/AttackLens` vs `GVN2307/AttackLens`, no Authenticode signing, no checksums/SBOM, hackathon framing. | `README.md` (line 51) clones `https://github.com/kandiharish/AttackLens.git`, whereas `README.md` (line 3) and `site/index.html` (lines 181, 219, 226, 233, 247, 324–326) point to `GVN2307/AttackLens`. Zero mentions of Authenticode, SHA-256 checksums, or SBOM in `site/index.html` or `README.md`. | **Quick Win Fix (Phase 7):** Unify all repo URLs to one canonical owner (`GVN2307/AttackLens`), publish `SHA256SUMS.txt` and CycloneDX/pip-audit SBOM in GitHub Releases and link them on `site/index.html`, and add an explicit unsigned-binary SmartScreen disclaimer until Authenticode/SignPath code signing is obtained. | **XS** (URLs+checksums) / **S** (SBOM+SignPath) | **P0** | Zero mismatched repo URLs across `README.md` and `site/index.html`. Download cards show SHA-256 checksum links + explicit signing status (signed via SignPath/Authenticode or transparent unsigned warning). |
| **U-10** | **Cost & Licensing Reality Check** — Graylog Open & Wazuh are also free with no caps; only Splunk Free has a 500 MB/day cap. | Marketing/positioning comparison over-emphasizes "free/no caps" as unique against all SIEMs rather than specifically against commercial ingest-priced tiers (e.g., Splunk Free 500 MB/day). | **Positioning Change (Phase 7):** Update comparisons in `README.md` and `site/index.html` to credit Graylog Open and Wazuh fairly as free/uncapped, and differentiate AttackLens on **zero-cluster, zero-RAM-bloat single-laptop offline IR triage** instead. | **XS** | **P1** | No claim in `README.md` or `site/index.html` implies AttackLens is the only free/uncapped tool; comparison accurately notes Splunk Free's 500 MB/day cap vs. Wazuh/Graylog Open's cluster overhead. |
| **U-11** | **Scale & Query Flexibility** — No ad-hoc SQL hunt console in the UI over already-ingested Parquet tables. | `backend/attacklens/db.py` (line 43) exposes `events` via DuckDB `read_parquet(...)`, and no API endpoint or frontend view exposes read-only ad-hoc SQL hunting against it. | **Feature (Phase 9):** Add a read-only `POST /api/hunt/sql` endpoint (guarded by existing `BearerAuthGuard`/rate limit, DuckDB `read_only` connection or statement allowlist `SELECT`/`WITH`/`DESCRIBE`, row cap + timeout) and a minimal React SQL Hunt tab with sample pivot queries. | **M** | **P2** | Analysts can run read-only `SELECT` / `WITH` queries over `events` in the UI with capped rows and CSV/JSON export. Write/DDL/filesystem statements (`COPY`, `DROP`, `ATTACH`, `read_csv`) are blocked and covered by unit tests. |
| **U-12** | **Single-Operator Messaging Contradiction** — `site/index.html` pitches Wi-Fi sharing + Enterprise MSI while `README.md` §1/§14 warn `127.0.0.1` only. | `site/index.html` (lines 7, 192, 223, 252, 287) actively pitches "shares on your Wi-Fi" and "Enterprise MSI", contradicting `site/index.html` line 302 (`127.0.0.1 loopback only`) and `README.md` lines 128 & 862 (`Do not run uvicorn --host 0.0.0.0 or publish the port on a shared network`). | **Messaging Fix (Phase 7):** Align `site/index.html` copy to match the security posture in `README.md` §1/§14: lead with **loopback-only offline laptop triage**, rename "Enterprise MSI" to "IT-Managed MSI Installer (per-machine)", and move optional LAN sharing behind an explicit warning referencing `ATTACKLENS_API_TOKEN` + `--allow-remote`. | **XS** | **P0** | Zero contradictions between `site/index.html` and `README.md` §1/§14 regarding network exposure; "shares on your Wi-Fi" hero copy removed/qualified. |

---

## Recommended Execution Order

### Wave 1 — Quick Wins & Trust Fixes (**P0**, Phase 7)
Fast, low-risk changes that immediately remove trust blockers and messaging contradictions without deep pipeline surgery:
1. **U-09** (`XS`): Unify repo URL (`kandiharish` -> `GVN2307`), add `SHA256SUMS.txt` / SBOM / signing status to `site/index.html` & releases.
2. **U-12** (`XS`): Remove "shares on your Wi-Fi" / "Enterprise MSI" contradiction in `site/index.html` so it matches `README.md` §1/§14.
3. **U-04** (`XS`): Add honest "When to use AttackLens vs. Wazuh / Velociraptor / Security Onion" positioning.
4. **U-10** (`XS`): Fix cost/licensing comparison to credit Graylog Open and Wazuh fairly.
5. **U-07** (`XS`): Badge SIEM/cloud connectors as `Beta (mock-tested)` and document `ATTACKLENS_SECRETS_KEY`.
6. **U-03** (`S`): Switch `docker-compose.yml` hot directories to a named volume (or precomputed demo) to cut Windows first start from ~11 min to `< 30–90 s`.

### Wave 2 — Core Technical Gaps (**P0/P1**, Phase 8)
Fixes the two technical blockers and the real-world robustness failure:
7. **U-08** (`M`, P1): Fix `line_reader()` / ingest UTF-8 fallback (`encoding='latin-1'` or replacement decode + NUL handling) so messy FortiGate-style logs stop dropping 59% of rows.
8. **U-02** (`M`, P0): Tighten default Sigma profile (`min_level: medium`, `status: [stable, test]`), add profile selector + FortiGate rules, and benchmark on a real public attack dataset.
9. **U-01** (`M`, P0): Add native binary `.evtx` ingestion to Stage 0 (`cloud_unpack`) and `config/pipeline.yaml` `allowed_extensions`.

### Wave 3 — Differentiating Features (**P2**, Phase 9)
Turns the honest wedge into a category-leading offline IR workbench:
10. **U-11** (`M`, P2): Read-only DuckDB SQL Hunt console in the UI over ingested Parquet `events`.
11. **U-06** (`M`, P2): Lightweight local incident status/notes persistence + job queue (replacing hard `409`).
12. **U-05** (`L`, P2): Optional BloodHound/SharpHound JSON privilege-graph overlay onto `reach.py`.
