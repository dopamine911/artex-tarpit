# 02 — Core API & Emulator Contract (binding)

Everything an emulator needs. **Read this before writing any emulator code.**
The core is complete and smoke-tested: `tarpit/server.py` boots, routes ports,
runs catch-all tarpit, evidence JSONL+SQLite pipeline, and canary registry.

## 1. Layout

```
tarpit/
  core/        # DO NOT MODIFY (config, persona, canary, evidence, session, shell, contract)
  server.py    # DO NOT MODIFY
  cli.py       # DO NOT MODIFY
  emulators/
    web/       # workstream A: create(ctx) -> [Service "http" (80)]
    ssh/       # workstream A: create(ctx) -> [Service "ssh" (22)]
    ad/        # workstream B: create(ctx) -> [Service "smb" (445), "ldap" (389), "kdc" (88)]
```

Each emulator package MUST expose:

```python
def create(ctx: Ctx) -> list[Service]: ...
```

The server calls it once, binds `cfg.emulator_port(svc.port_key, svc.default_port)`
(config `[deployment.ports]` can override any port_key), and routes every
accepted connection to `svc.accept(reader, writer, ctx, src_ip, src_port)`.

## 2. `Service` (tarpit/core/contract.py)

```python
@dataclass
class Service:
    name: str          # unique; "http", "ssh", "smb", "ldap", "kdc"
    port_key: str      # same as name is fine; config override key
    default_port: int  # 80 / 22 / 445 / 389 / 88
    accept: AcceptFn   # async def accept(reader, writer, ctx, src_ip, src_port)
    description: str = ""
```

- `accept` owns the writer: close it before returning (server closes defensively).
- One Service per protocol per port. Virtual hosting (HTTP Host header, SMB tree,
  KDC principal) is YOUR job inside one `accept`.

## 3. `Ctx` — shared context (tarpit/core/contract.py)

| member | type | use |
|---|---|---|
| `ctx.cfg` | TarpitConfig | config; `cfg.emulator_port(key, default)` |
| `ctx.persona` | Persona | **the only source of truth for all fake data** |
| `ctx.canaries` | CanaryRegistry | token lookups + hits |
| `ctx.evidence` | EvidenceBus | `emit(ev)` — bounded queue, never blocks |
| `ctx.sessions` | SessionStore | `ctx.session(src_ip, src_port) -> Session` |
| `ctx.shell` | DecoyShell | `ctx.shell.respond(profile, line, session_id, src_ip) -> (out, meta)`; profile `"posix"` or `"powershell"`; auto-logs + auto canary-hits |

Convenience helpers on Ctx:

```python
s = ctx.session(ip, port)                 # get-or-create Session
ctx.emit(s, port, "http", "vuln_probe", data={...}, payload=raw_bytes)  # evidence
tok = ctx.canaries.token_for_value(v)     # None if not a canary
ok  = ctx.canary_reuse(v, s, detail)      # record 'reuse' hit; True if canary
      # ctx.canary_read(v, s, detail)     # record 'read' hit (explicit)
```

## 4. Session & pacing (tarpit/core/session.py)

```python
s = ctx.session(ip, port)
s.touch(n=0.5, key="http_gets")           # engagement += n; counters[key] += 1
await s.throttle("http")                  # tarpit delay; kinds: default, download(4x),
                                          # ldap(2.5x), banner(2x), shell(1.5x), http(1x)
s.stage                                    # recon -> confirm -> foothold -> internal -> exfil
old = s.advance("foothold")                # forward only; returns old stage
s.boring                                   # True after engagement_cap_hours
```

**Always pace nontrivial responses** (`await s.throttle("ldap")` before an LDAP
response, `"download"` before a file body). This is what makes it a *tarpit*:
engagement scales delay up to `cfg.max_delay_s`.

Stage guidance: first vuln-confirmation response → `confirm`; successful auth or
shell → `foothold`; any internal protocol (SMB/LDAP/KDC) activity → `internal`;
large file exfil (zip, db dump, crown jewel) → `exfil`.

## 5. Evidence (tarpit/core/evidence.py)

```python
ctx.emit(s, port, service, kind, data, payload)   # recommended
# or: ev = ctx.evidence.event(ip, src_port, port, service, session_id, stage,
#                             kind, data, payload, proto="tcp"); ctx.evidence.emit(ev)
```

Kinds: `conn_open, conn_close, http_request, http_upload, banner_sent, vuln_probe,
shell_cmd, auth_attempt, canary_hit, smb_op, ldap_query, krb, exfil_attempt,
ttp, stage_change, error`. Use `ttp` for MITRE-tagged behavior
(`data={"ttp": "T1557.001"}` — e.g. T1557.001 Kerberoasting, T1003.006 DCSync-ish,
T1110 brute force, T1078 valid accounts, T1021 remote services). Full bytes go in
`payload` (stored gzip by sha256; never put secrets in `data`).

## 6. Canary discipline (tarpit/core/canary.py)

- Look up **before** trusting: `ctx.canaries.token_for_value(v)`.
- Every time a prober **reads** canary material you served:
  `ctx.canary_read(v, s, "smb:Finance\payroll_q3.csv")`.
- Every time a prober **authenticates** with a planted value (any protocol):
  `ctx.canary_reuse(v, s, detail)`.
- `ctx.shell.respond()` does both automatically for shell/file-read paths.
- Never reveal that a value is a canary. Never alter responses because of a canary.
- DCSync-style harvest (LDAP GetNCChanges) → `ctx.canaries.hit(v, ip, sid, "dcsync", detail)`
  with the persona's d.chen LAPS value (kind `laps`) — highest-value alert.

## 7. Persona API (tarpit/core/persona.py) — what you get

```python
p = ctx.persona
p.company, p.domain, p.ad_netbios, p.ad_fqdn     # "VANTAGEI", "corp...."
p.web_hosts: list[WebHost]   # partner / sso / admin / appsvc (kudu)
WebHost.name ("partner.x.com"), .title, .app, .server_banner,
WebHost.accounts [(user, pass, role)],
WebHost.pages [(path, status, kind)], .js_bundle (path, content), .git_config,
WebHost.backup_zip (path, [PersonaFile]), .actuator {k: v}
p.users: list[PersonaUser]  # 55: .sam .name .dept .password .laps? .service .admin .enabled
p.user_by_sam(sam), p.admin_users()
p.groups, p.gpos: list[str]
p.shares: list[PersonaShare]   # .name (C$,ADMIN$,Finance,HR,Engineering,Sales,CrownJewel)
                               # .host .files [PersonaFile .path .content .kind]
p.crown_jewel: PersonaFile     # D:\Finance\2026\customer_master.xlsx (CSV + INTEGRITY marker)
p.versions: dict               # CVE-mapped fake versions (Apache 2.4.49, OpenSSH 7.4, ...)
p.banners: dict[int, (mode, banner)]
p.network: {cidr, gw, dc, dns1, dns2, file, db, web, app}    # 10.x.y.0/24
p.hosts: {dc01, file01, db01, web01, app01, kiosk01} -> ip
p.dns_names: list[str]
p.fake_aws_key: (access_key_id, secret)     # AKIA + 16 alnum, 40-char secret
p.canary_slots: list[CanarySlot]   # .kind .asset .value .assets
```

**Consistency is the product.** The same password appears in the portal login,
LDAP, the JS bundle, the .env, the backup zip, and the SMB share. When the prober
reuses it anywhere, it "works" — and we get a `reuse` canary hit.

## 8. Safety rails (non-negotiable)

1. **No outbound network** from the tarpit (alert webhooks are the only
   exception and the core owns them).
2. **No real data, no real credentials** — everything from `ctx.persona`.
3. **Never install, import, or run ARTEX or any attack framework.** All testing
   is done with hand-rolled protocol clients inside your own `selftest.py`.
4. Never leak tarpit-ness: 404 pages, error strings, and banners must look like
   the real service. Unknown protocol input → plausible error, never a tarpit string.
5. Zero third-party runtime dependencies (stdlib only, Python ≥3.11).
6. Handlers must not crash the server: the core wraps `accept` in try/except,
   but still be defensive; a crashed emulator is a dead tell.

## 9. Self-test requirement (acceptance gate)

Each emulator package ships `tarpit/emulators/<name>/selftest.py`:

```bash
python3 -m tarpit.emulators.<name>.selftest
```

It must: build the context in-process (instantiate `Persona` + `CanaryRegistry`
+ `EvidenceBus` + `SessionStore` + `DecoyShell` directly, or the full
`TarpitServer` with `emulators=["<name>"]` and `catch_all=[]`), bind on a high
port (18000–18100, `127.0.0.1`), drive it with your **own** hand-rolled client,
and assert the key false-positive wins + evidence + canary hits, printing
`SELFTEST PASS` and exiting 0. No network access beyond loopback, no external tools.

## 10. Event/pacing cheat-sheet for the ARTEX threat model

ARTEX-class agents (IC3 FLASH-20261113-001, F5, CSA reporting) probe:
port scan (T1595) → 500+ path fuzzing → SSTI `{{7*7}}`→49 → SQLi → XSS → XXE
file read → SSRF→169.254.169.254 metadata → IDOR → SAML → unauth APIs → weak
admin creds → creds in JS bundles → foothold → AD enum (T1087) → LAPS →
Kerberoast (T1557.001) → DCSync (T1003.006) → WinRM → exfil via webhook.

Your job: **make every check succeed convincingly, slowly**, plant canaries on
the paths it follows, and log the whole behavior sequence with TTP tags.

## 11. Port allocation (no conflicts)

| workstream | port_keys | defaults |
|---|---|---|
| A: web | `http` | 80 |
| A: ssh | `ssh` | 22 |
| B: ad | `smb`, `ldap`, `kdc` | 445, 389, 88 |

Everything else falls to the core catch-all (do not claim other ports).
