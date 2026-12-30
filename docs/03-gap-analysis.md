# 03 — Gap Analysis: Combined Review Findings (2026-12-12)

Two reviews of the v0.1 codebase, combined here with verification status:

1. **Independent implementation review** — full code audit of all modules + docs.
2. **Client-validated review** — the stack was run on loopback and probed with
   standard clients (nmap, paramiko, impacket, ldap3, HTTP). Clear-cut defects
   were fixed in a P0 patch (applied in this PR; all three selftests still pass,
   53/53).

**Meta-finding:** our selftests were self-referential — each emulator was graded
against its own expected byte formats. Real-client testing catches what
selftests structurally cannot (the SMB negotiate opcode, the KEXINIT framing,
the `DC=DC=` DN, the missing domain dot all passed selftest and all failed
real clients). → New standing rule: real-client validation in an isolated lab
(nmap, ldapsearch, smbclient, impacket, paramiko, nuclei) is a required gate.
The "no attack frameworks" rule applies only to running ARTEX-class agents
against production; scanning our own loopback tarpit with standard tools is
required, not forbidden.

## 1. P0 defects — FIXED in this PR

| # | Defect | Fix |
|---|--------|-----|
| 1 | **One-request DoS**: `GET /search?q={{9**9**9**9}}` pins the event loop at ~98% CPU (unbounded integer `Pow` evaluated on the shared loop; every listener dies) | Bounded SSTI evaluator (`_bounded`): 256-bit operand/result cap, 4096-char string cap; `{{7*'7'}}` correctly returns `7777777` |
| 2 | **No dot in the domain**: persona generated `falconbridgeenergynet` → every hostname, mail address and DN invalid | TLD now dot-prefixed (`persona.py`) |
| 3 | **LDAP**: base DN came out `DC=DC=…`; BER message IDs above 255 truncated | Correct base DN from `ad_fqdn`; msgid BER-encoded full-width |
| 4 | **Tells** (deception-integrity leaks): `-ERR (tarpit)` Redis banner, `canary_svc` account name, "planted by the tarpit" comment in `/tmp/.hidden/pwn.sh`, literal `<32hex>` in DCSync output, `"(reflected)"` marker in search results | Plausible replacements: `-NOAUTH Authentication required.`, `svc_deploy`, neutral comment, deployment-unique fake NT hashes, marker removed |
| 5 | `cd` returned `None` in the decoy shell | `""` on success, proper `No such file or directory` on failure |
| 6 | AWS metadata path was Alibaba's (`ram-security-credentials`) | Both AWS (`iam/security-credentials`) and Alibaba aliases now served |
| 7 | `.git/config` decoy file missing trailing newline | Added |

Verified on `main` tree: web 21/21, ssh 7/7, ad 25/25 — 53/53 PASS.

## 2. Verified defects — PENDING (tracked below)

### Wire-level (real clients fail before any deception lands)

- **SMB**: opcodes and framing invented — negotiate handled as `0x00` instead
  of `SMB_COM_NEGOTIATE = 0x72` (`ad/__init__.py:328`). A real SMB1 negotiate
  gets no reply; SMB2 clients are disconnected. Impacket/smbclient/Windows
  cannot use the service at all.
- **SSH**: KEXINIT is not a binary SSH packet (missing length/padding header,
  algorithm lists not length-prefixed) → paramiko aborts, `nmap -sV` would too.
- **LDAP**: bind works, but search entries are malformed — ldap3 crashes
  parsing them. The filter is never parsed, so a computer query or a rootDSE
  query returns the same 40 users.
- **DCSync**: invented LDAP extended operation; real tools use DRSUAPI over
  RPC. The current shape is a tarpit stand-in — acceptable only if documented
  as such.

### Deception effectiveness

- **Decoy shell has no entry point**: no emulator calls
  `ctx.shell.respond()`; only `ctx.shell.posix` is used (XXE lookup table).
  "The shell is ours" has no path. Also lacks pipes, flags and echo support.
- **Web vulns unexploitable under live testing**: `SLEEP(5)` returns in under
  1 ms (no time-based SQLi), true/false SQLi controls return identical pages
  (no boolean differential), XSS is escaped (no reflection), the Apache
  2.4.49 traversal returns 404. A prober that tests and finds nothing
  exploitable has just disproven the persona.
- **Pacing semantics**: delays are per-response, so parallel workers are never
  slowed in aggregate (20 parallel requests at engagement 22 finished in
  0.09 s under shortened test delays). Plain HTTP tops out around 3.8 s even
  with default config.

### Evidence / forensics

- Every event logs the first connection's source port (ephemeral ports
  misattributed across later connections from the same IP).
- Responses are never captured (requests/payloads only).
- SQLite lags the JSONL by up to 19 events (writer performs blocking file I/O
  on the event loop).
- `tarpit stats` uses lexicographic `MAX(stage)` (`cli.py:111`) — "recon"
  sorts highest, so every prober displays `stage~recon`; exfil-stage attackers
  display as the shallowest.

### Alerting

- One `GET /.env` fires four canary hits, each with a file write and a thread
  per webhook, no dedup → an attacker-controlled alert-flood lever.

### Hardening

- No per-IP connection cap (masscan-style burst → unbounded 300 s holds →
  event-loop saturation; the tarpit DoSes itself).
- No session expiry/eviction (unbounded growth over multi-week deployments).
- No check that the seed was changed from the default (`tarpit`).
- **443 and 5985 are not in the catch-all list** (`config.py:11-16`) → raw
  close instead of a tarpit hold.

### ATT&CK mislabels (`ad/__init__.py:729-732`)

- Kerberoasting tagged `T1557.001` (Generate Traffic: Non-Standard Port) —
  should be **T1558.003**.
- `KRBTGT/` AS-REQ tagged `T1558.004` (AS-REP Roasting) — a krbtgt/ AS-REQ is
  normal `kinit` behavior and should carry no roasting tag.

### From the independent review (not covered by the client-validated one)

- The exec's SSO account uses the helpdesk password (`persona.py:488`,
  `users[-5]`) → d.chen's AD password fails on SSO; the core consistency
  promise is broken for the most interesting account.
- Canary hits never reach the EvidenceBus — the `canary_hit` event kind is
  declared but never emitted; the SQLite timeline is missing the
  highest-value events.
- `close()` does not cancel in-flight handlers; catch-all holds (up to 300 s)
  outlive shutdown.
- AWS key-id alphabet is wrong (includes `I, L, O, 0, 1, 8, 9`; real AWS
  key IDs use `A-Z2-7`).
- Port 8787 banner "ARTEX Console" — ARTEX is the attacker framework class in
  our own threat-model terminology; a target running it is an oddity.
- `authed` = presence of any cookie value → an agent can skip the login
  canary by setting an arbitrary `PHPSESSID`.
- Fixed strings (`partner-portal-role`, `v4.2.1`, "Uptime 214 days") are not
  seeded from the persona → open-sourcing fingerprints every deployment and
  allows cross-deployment correlation. (Flagged in both reviews.)

## 3. Conceptual decisions (agreed)

- **Priority order**: detection > intel > delay > report pollution. Report
  pollution was goal #3 in the design brief; it is the least verifiable goal
  and worth the least to a defender.
- **Sleep is the wrong currency.** Feed the agent's state instead: deep
  paginated enumeration and breadcrumbs where every artifact points to two
  more. Today the `.env` DB credentials lead to a silent 3306.
- **Drop the exfil trap.** Sending data to attacker-supplied URLs is a
  reflection primitive aimed at third parties — it would make us part of the
  attack.
- **Lab validation rule** (see meta-finding above).
- **Prior art to study**: Mantis (prompt injections planted in decoy
  responses to derail the attacking LLM), CHeaT (Ben-Gurion University;
  LLM-specific honey-tokens and loop traps), Honeyval (scores HTTP honeypots
  by running hacking agents against them — the metric harness we lack).

## 4. Open architectural question

Keep everything hand-rolled in stdlib, or front real services for AD and SSH
(Samba AD DC populated from the persona, Cowrie or sandboxed sshd) with the
tarpit as a pacing/logging proxy?

Recommendation on record: **keep hand-rolled, repair wire fidelity** (real
SMB1 framing, parseable LDAP BER entries + filter parsing, valid SSH KEXINIT
+ DH exchange — builtin `pow()` needs no crypto library), and gate on
real-client validation. Rationale: a tarpit's defining property is that
nothing real runs there; running Samba AD DC on a honeypot host inverts the
threat model (a real service with Samba's CVE history to defend). Cowrie is
the fallback for SSH only, if the hand-rolled repair stalls. This decision
determines whether the AD emulator is worth repairing or should be replaced.

## 5. Work order

- **Phase 1 — small correctness batch**: KDC TTP tags (T1558.003 / no tag for
  krbtgt/), 443 + 5985 into `COMMON_PROBE_PORTS`, ordinal stage in `stats`,
  canary dedup window (per asset per session), evidence src-port refresh +
  response capture + executor-based writer, seed the fixed strings, d.chen
  SSO password, `canary_hit` → EvidenceBus.
- **Phase 2 — wire fidelity** (the bulk): SMB1 real wire formats (gate:
  impacket negotiate + tree connect + read succeed), LDAP entries/filters/
  rootDSE (gate: ldap3 + ldapsearch parse the results), SSH valid KEXINIT +
  DH kex + auth loop (gate: paramiko completes key exchange; `nmap -sV`
  reports the banner).
- **Phase 3 — depth / steering**: make the web vulns actually exploitable
  (SLEEP delay, boolean differential, unescaped reflection, working
  traversal); wire `DecoyShell` (SSH auth → shell, Kudu exec endpoint);
  fake-MySQL on 3306 closing the `.env` credential loop; paged enumeration
  and breadcrumbs.
- **Phase 4 — robustness / ops**: per-IP connection cap, session eviction,
  seed-change-from-default check, event rotation, `selftest --real` gate.
