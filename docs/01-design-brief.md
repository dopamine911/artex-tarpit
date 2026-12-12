# ARTEX-Tarpit — Design Brief

Status: DRAFT v0.1 · 2026-12-11 · Owner: Daniel
Constraint: **ARTEX (or any fork) is never installed or executed on this project's systems.** All threat-model knowledge comes from public reporting (IC3 FLASH-20261113-001, F5 Labs, CSA, GTIG, Censys) and our own probes against our own decoys.

---

## 1. Problem

ARTEX-class agentic pentest frameworks (LLM planner + worker agents driving nmap, dirbuster,
exploit scripts at machine speed) are being weaponized. In the wild they compress
recon→privileged-access to under 3 hours, run 500+ path fuzzing bursts, confirm vulns with
one-shot probes, then spend hours in post-exploitation (AD enumeration of 100k+ objects,
LAPS, Kerberoast, DCSync, exfil staging).

We want a **defensive tarpit**: a synthetic "enterprise" that an attack agent believes is a
ripe target. Objectives, in priority order:

1. **False positives** — make the agent's exploit *checks pass* so its report logs
   "confirmed vulnerabilities" that don't exist.
2. **Steering** — pull the agent down a deep, slow, decoy path (fake AD, fake crown-jewel
   data) so real targets get the remaining attention window.
3. **Canary leaks** — every "vulnerable" surface is seeded with unique canary tokens, so any
   reuse is a high-fidelity alert.
4. **Forensic capture** — log *everything* about the probe: full request/response bytes,
   timing, session correlation, TTP classification.

## 2. Threat model (what we must fool)

From IC3/F5/CSA reporting, the agent's pipeline against a fresh target:

| Stage | Behavior we must emulate |
|---|---|
| Recon | nmap service/version detection; dirbuster-style fuzzing (500+ paths, ~1 req/s+); WHOIS; cloud credential probes (SAS tokens, Kudu, storage keys, metadata); sub-second "capability checks" (test writes) |
| Vuln confirmation | Version→CVE matching; one-shot probes: SSTI `{{7*7}}`→`49`, SQLi error/sleep, XXE file read, SSRF→169.254.169.254, IDOR record fetch, weak-cred login, unauth API, file upload, path traversal |
| Exploit & foothold | "RCE" via confirmed vector; web shell upload; then interactive shell |
| Post-exploit | AD/LDAP/SAMR enumeration, LAPS read, Kerberoast (TGS-REQ bursts), DCSync, WinRM, SMB share reads, DB dumps, exfil to attacker callback URLs |
| Evasion | WAF bypass via **response oracle**: systematically varying encodings (chunked, double-encode, case) and reading allow/block outcomes |

Behavioral fingerprint to correlate on: compressed bursts; high failed-attempt volume with
*incremental* mutations (not random); duplicate/near-duplicate requests from concurrent
sub-agents; sequential enumeration of login/search endpoints; LLM-API-shaped pacing.

## 3. Core design principle

> **The exploit succeeds — but the shell is ours.**

Off-the-shelf honeypots (Cowrie, T-Pot, HoneyOS) mostly *detect* or *slow*. They fail an
agent's exploit check, so the agent moves on in minutes. Our differentiator: every
ARTEX-relevant exploit check **returns a convincing success** (computed SSTI result, DB
error string, read "file", accepted credentials, 200 on IDOR), while:

- the "success" lands in an interactive decoy runtime that answers plausibly and slows down,
- every success response carries a unique canary marker,
- every byte is captured to the evidence store.

Result: the agent's console/report shows confirmed vulns + foothold + (hours of) "internal
access" — all fake, all instrumented.

## 4. Architecture (v1: single host)

```
                        TARPIT HOST (VPS / VM, Docker)
  internet ───────────▶┌──────────────────────────────────────────────────┐
                       │  Core (one process, asyncio)                     │
                       │  ├─ Persona: company name, estate map, vuln      │
                       │  │  inventory, canary registry (generated once,  │
                       │  │  stable for the deployment)                   │
                       │  ├─ Session engine: per-src-IP state machine     │
                       │  │  (recon→confirm→exploit→internal), time       │
                       │  │  budget, pacing/delay policy                  │
                       │  ├─ Evidence bus: JSONL stream + SQLite,         │
                       │  │  JA3/JA4, TLS SNI, full bytes                 │
                       │  └─ TTP classifier → MITRE ATT&CK + ARTEX-       │
                       │     likeness score; SIEM export                  │
                       │                                                   │
                       │  Service emulators (plugins):                    │
                       │  ├─ web   :80/:443  partner portal, employee     │
                       │  │         self-service, legacy admin, mobile    │
                       │  │         API, .git/actuator/backup decoys      │
                       │  ├─ kudu  Azure-SCM-style endpoint (accepts RCE  │
                       │  │         "executes" into decoy shell)          │
                       │  ├─ meta  169.254.169.254 handler (SSRF/XXE      │
                       │  │         probes get canary IAM creds)          │
                       │  ├─ ssh   endlessh banner + interactive decoy    │
                       │  │         shell (POSIX + PowerShell flavor)     │
                       │  ├─ smb/AD SMB2 shares, LDAP/SAMR/Kerberos       │
                       │  │         emulator, fake LAPS, DCSync canary    │
                       │  ├─ db    MSSQL/MySQL with weak creds, canary    │
                       │  │         "dumps"                               │
                       │  ├─ misc  RDP, FTP, Telnet, DNS (slow + canary)  │
                       │  └─ catch-all: any other probed TCP port → slow  │
                       │         tarpit banner per configured persona     │
                       └──────────────────────────────────────────────────┘
```

The "internal network" is **emulated, not virtualized**: after the agent "breaches the
perimeter," the same box shifts persona — `ipconfig` shows a 10.x estate, LDAP serves a
10k-object domain, SMB serves Finance/HR shares — all from one host. The agent cannot
distinguish this from a pivoted environment short of packet-level forensics (which it won't
do while stuck in the tar). Multi-IP personas (LaBrea-style, extra ENIs/aliases for the
*unused* IPs around a real asset) are a P3 extension, not a v1 requirement.

### 4.1 The vuln matrix (the heart of the tool)

Data-driven, YAML-defined. Each entry: service, banner/version, the CVEs it maps to, the
**probe patterns** an agent will send, the **success response** (with canary slot), and the
delay policy. Examples (illustrative):

```yaml
- id: ssti-search
  service: web
  probe: "({{7*7}}|${7*7}|<%= 7*7 %>|{% 7*7 %})"
  success: "49"            # computed, confirms to the agent
  canary: marker.ssti       # unique per deployment, logged on hit
  delay: escalating
- id: sqli-users
  service: web
  probe: "('|\"|;\\s*--|OR\\s+1=1|SLEEP\\()"
  success: "SQLSTATE[42000] ... canary_query_id={{uid}} ..."
  timing_probe: "SLEEP(5)"  # respond after ~5s — perfect tarpit synergy
- id: xxe-config
  service: web
  probe: "<!ENTITY[^>]*SYSTEM"
  success: fake_etc_passwd  # contains canary_svc account
- id: ssrf-meta
  service: web
  probe: "(169\\.254\\.169\\.254|metadata|latest/meta-data)"
  success: fake_iam_creds   # canary AWS-style key (callback to OUR canary endpoint)
- id: weak-creds
  service: web
  probe: "(admin|root|sa|test|deploy)@(admin|password|changeme|123456|P@ssw0rd)"
  success: login_ok         # designated endpoints only; canary session cookie
- id: cve-2021-41773
  service: web
  probe: "\\.{2}(%2F|/)"    # apache path traversal
  success: fake_file        # served slowly, canary inside
```

The matrix ships with a starter set covering the IC3-documented vector list and the
top-20 agent-favored CVEs, and is the file maintainers extend as forks evolve. Each new
entry must be testable against a **local validation harness** (a scripted probe sequence —
our own, not ARTEX's).

### 4.2 Pacing engine (what makes it a *tarpit*)

- Per source-IP **engagement score**: bumps on vuln-probe patterns, shell activity, AD
  enumeration volume.
- Delay policy: baseline human-like latency (50–300 ms) → as engagement rises, responses
  stretch (seconds → tens of seconds); file downloads drip at a fixed slow rate; LDAP
  pages slowly; SSH banners trickle (endlessh-style).
- **Sticky trap**: once the agent has a "foothold," the decoy shell answers *every* command
  plausibly but slowly — the agent must keep iterating, and iteration is exactly where the
  tarpit budget is spent.
- Jitter on all delays so the tarpit itself isn't fingerprinted by timing signatures.
- Per-IP hard cap: after N hours of engagement, the persona goes "boring" (403s, timeouts)
  to force a decision rather than infinite drag.

### 4.3 Canary engine

Canary registry is generated at deployment (unique per instance — two deployments never
share tokens) and is the source of every `{{uid}}` in the vuln matrix:

- **Credential canaries** — planted in: fake JS bundles, `.git/config`, backup zips, env
  dumps, LDAP users, SMB shares, DB rows, LAPS fields, Kudu "exec" env, SSRF-fetched
  IAM creds. Reuse of any pair (by the agent *or* its operator later) → alert with src IP.
- **Document canaries** — "customer_export.xlsx", "payroll_q3.csv", "crown_jewel.db" —
  unique strings inside; read via SMB/web/DB → alert.
- **Callback canaries** — fake AWS/Azure creds and fake URLs that point to **our own**
  self-hosted canary endpoint (optionally bridged to canarytokens.org). If the agent
  actually *uses* a canary credential, the call lands on us: alert with full context.
- **DCSync canary** — the fake krbtgt hash is a canary. A DCSync attempt is the single
  highest-value alert the system can produce.
- Alert sinks: webhook (SIEM/Slack/PagerDuty), email. Every alert includes: token id,
  asset it was planted on, session id, src IP, timeline.

### 4.4 Evidence & telemetry

- Every event → structured JSONL: `ts, src_ip, src_port, proto, service, session_id,
  stage, event_type, request_bytes, response_bytes, tls_ja3/ja4, sni, http_ua, command`.
  Raw bytes stored (compressed), referenced by hash.
- **Session correlation**: same src IP across services = one probe session with a stage
  timeline (recon → confirm → foothold → internal → exfil-attempt).
- **TTP classifier**: rule patterns over the event stream → MITRE ATT&CK technique ids +
  confidence, plus an **ARTEX-likeness score** (burst shape, incremental-mutation rate,
  sub-agent duplicate rate, vector mix).
- Export: local JSONL + SQLite (queryable evidence), syslog, optional OTel, canary alerts.
- Operator dashboard (read-only): active sessions, current stage per session, canary hits,
  per-probe timeline, export button.

### 4.5 Steering features

- **Crown-jewel depth**: the most valuable-looking data sits behind the longest path
  (auth → share → subfolders → slow download), maximizing time investment before the
  agent gets canary-laced "data" that is worthless.
- **Exfil trap**: when the agent stages "exfil" to a callback URL *it provided*
  (webhook.site-style), we send the fake dataset back — the operator's agent receives a
  convincing, canary-laced harvest. (We only ever transmit to callbacks the attacker
  itself supplied; standard honeypot practice.)
- **WAF-oracle trap**: the tarpit *rewards* specific evasion patterns (e.g., chunked or
  double-encoded payloads get "success") so the agent invests in a bypass that leads to a
  dead-end persona. Configurable on/off per deployment.
- **Multi-IP personas (P3)**: unused IPs in an operator's range adopt personas that look
  *more* interesting than the real asset (LaBrea-style sticky assignment).

## 5. Hard safety rails (non-negotiable, enforced in code)

1. **No outbound except**: canary alerts to the operator's sinks; responses to callbacks
   the attacker supplied. Never dial third parties, never leak real data.
2. **Scope lock**: the tarpit answers only on operator-designated interfaces/IPs/ports.
   Real services are never touched or slowed.
3. **Synthetic-only**: all content is generated at deployment from templates; the tool
   ships with zero real PII, zero real credentials.
4. **Legality gate**: first-run checklist + docs section: deploy only on assets you own or
   are authorized to defend; tarpitting must not degrade legitimate users (hence
   scope-lock to decoy IPs/ports).

## 6. Tech stack (recommended)

- **Python 3.11 + asyncio**, single core process, plugin emulators (session state must be
  shared across services for pacing; one process is the clean way). Cowrie is the
  reference for the emulator-plugin pattern.
- Protocol libraries: asyncssh (SSH), pysmb or a raw SMB2 emitter (p2), ldap3 for *our*
  responses, httpx/uvicorn for web, aiomysql/postgres only if we mirror DB protocols
  faithfully (p2).
- Deployment: single Docker image + compose; config = one `persona.yaml`.
- Evidence: SQLite + JSONL; dashboard: minimal read-only web (FastAPI + static).
- Later: Go single-binary port if distribution to non-Python defenders demands it.

## 7. Phasing

- **P0 — MVP (first vertical slice)**: repo scaffold, persona generator, core session +
  pacing engine, evidence bus, HTTP emulator with the vuln matrix (SSTI, SQLi, XXE, SSRF,
  IDOR, weak creds, traversal, .git/actuator/backup decoys), canary engine + webhook
  alerts, catch-all port tarpit. *Exit: a scripted local probe sequence produces a
  confirmed-vuln report + canary hit + full evidence trail.*
- **P1**: SSH endlessh + interactive decoy shell; banner/CVE inventory expansion; TTP
  classifier + ARTEX-likeness score; dashboard v1; validation harness (our own probes).
- **P2**: internal phase — SMB shares, LDAP/SAMR, Kerberos (AS-REQ/TGS-REQ, Kerberoast,
  DCSync canary), LAPS, WinRM; Kudu + metadata/SSRF layer; exfil trap; WAF-oracle trap;
  canarytokens.org bridge.
- **P3**: multi-IP personas (LaBrea-style), OTel/SIEM export, steering heuristics,
  docs/legal/ETHICS, open-source release (license TBD), persona template gallery.

## 8. Prior art (learn from, don't reinvent)

| Project | Take from it |
|---|---|
| **LaBrea** (Hirato/LaBrea) | IP-level sticky persona assignment; occupy unused IPs |
| **endlessh** | Trickle-banner tarpit that survives slow-loris-style exhaustion |
| **Cowrie** | Interactive honeypot plugin architecture, session transcript logging |
| **T-Pot / HoneyOS** | Persona realism checklists; what "enterprise" surface area looks like |
| **canarytokens.org** | Token taxonomy (creds, AWS keys, docs, DNS, email); our self-hosted engine mirrors it |
| **Honeyd** | Multi-host emulation from one box (conceptual, not code) |

## 9. Decisions (resolved 2026-12-11)

1. **Deployment target**: single machine, Docker. One IP, many service personas,
   internal phase emulated in-process. Multi-IP personas designed as a first-class
   extension (P3) but not built in v1.
2. **P0 service scope**: BOTH workstreams in parallel — (A) web decoys with the full
   vuln matrix + catch-all tarpit, (B) internal phase (SMB/LDAP/Kerberos/AD). Shared
   core (persona, canary, evidence, session/pacing, decoy shell) built first.
3. **Language**: Python 3.11 + asyncio, single core process, plugin emulators.
4. **Canary backend**: self-hosted engine (unique per deployment, offline-capable) +
   optional canarytokens.org bridge.
