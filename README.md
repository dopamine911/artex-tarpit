# artex-tarpit

Synthetic enterprise tarpit: presents a convincing fake internal network
(partner portal, SSO, app server, AD domain) to agentic pentest frameworks,
plants canary tokens throughout, tarpit-paces every interaction, and writes
forensic evidence of what the prober touched. Stdlib only — zero
dependencies, one process.

## Quickstart

```bash
pip install -e .
tarpit sample-config -o config.toml   # review, then edit the seed
tarpit persona -c config.toml         # print the synthetic persona it generates
tarpit serve -c config.toml           # run it (binds the ports in config)
tarpit stats --evidence-dir evidence  # summarize what got probed
```

The `seed` deterministically generates the entire persona (company, AD
domain, users, shares, version matrix, canary values). Change the seed and
you get a completely different "company."

## What's emulated

| Service | Port | Behavior |
|---|---|---|
| Web (4 virtual hosts) | 80 | SSTI/SQLi/XXE/SSRF/IDOR "vulnerable" portal, actuator, .env, backup zip, Kudu console, SSO enumeration |
| SSH | 22 | `OpenSSH_7.4` banner + KEXINIT, then tarpit hold; no login is ever accepted |
| SMB1 | 445 | Negotiate/session setup/tree connect/share list/open+read from the persona share layout; crown jewel read = exfil stage |
| LDAP | 389 | Bind, user/computer/group search, DCSync (GetNCChanges) with persona hashes + planted LAPS value |
| KDC | 88 | Pure tarpit: logs the requested principal, answers nothing |
| Catch-all | ~45 common probe ports | Accept, trickle a persona service banner where one is defined, hold, log, answer nothing else |

Everything served comes from the persona; every request is written to the
evidence bus (`evidence/evidence.db`); planted material fires canary hits
(`evidence/canary/canary_hits.jsonl`).

## Selftests

Each emulator ships a loopback selftest that drives its protocol with a
hand-rolled client and asserts the deception wins plus canary/evidence
records (blocking I/O runs in executor threads because the server shares
the process event loop):

```bash
python3 -m tarpit.emulators.web.selftest   # 21 checks
python3 -m tarpit.emulators.ssh.selftest   # 7 checks
python3 -m tarpit.emulators.ad.selftest    # 25 checks
```

Ports are in the 18000–18100 band on 127.0.0.1; never real service ports.

## Layout

```
tarpit/core/      config, persona generator, sessions/pacing, evidence bus,
                  canary registry, decoy shell (POSIX + PowerShell)
tarpit/emulators/ web/, ssh/, ad/  — plugin packages exposing create(ctx)
tarpit/server.py  asyncio server: loads emulators, owns catch-all + pacing
tarpit/cli.py     serve | persona | stats | sample-config
docs/             01 design brief, 02 emulator plugin contract
```

## Notes

- The tarpit makes **no outbound traffic** unless you configure
  `[alerts] webhooks`. The canarytokens.org bridge is not built yet: its
  `[canary]` config keys are read and ignored.
- Evidence and your deployed `config.toml` are gitignored — never commit a
  live seed or hit log.
