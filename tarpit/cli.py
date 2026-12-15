"""CLI: ``tarpit serve | persona | stats | sample-config``."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal
import sqlite3
import sys
from pathlib import Path

from .core.config import TarpitConfig
from .core.evidence import STAGES
from .core.persona import Persona

SAMPLE = """\
# artex-tarpit configuration (see docs/01-design-brief.md)
[deployment]
listen = "0.0.0.0"
seed = "change-me"          # determines the whole synthetic persona
# company = "Acme Industries"   # optional; derived from seed when absent
emulators = ["web", "ssh", "ad"]

# Port overrides (defaults: http 80, ssh 22, smb 445, ldap 389, kdc 88)
[deployment.ports]
# http = 8080

[catch_all]
hold_s = 300
# Extra ports/ranges beyond the built-in common-probe list:
# ports = [4000, 4001]
# ranges = [[10000, 10100]]

[tarpit]
baseline_latency_ms = [50, 300]
max_delay_s = 45
engagement_cap_hours = 12

[evidence]
dir = "evidence"

[alerts]
# Outbound webhooks for canary hits (the only outbound traffic the tarpit
# makes; empty = fully offline).
webhooks = []

[canary]
# Optional bridge to a hosted canarytokens.org account (P2).
canarytokens_bridge_enabled = false
# canarytokens_api_key = "..."
# Webhook alert dedup window (seconds) per token+session+how. Hits are always
# recorded to the evidence dir; only alerts are deduped.
# alert_dedup_s = 300
"""


def _cfg(args) -> TarpitConfig:
    path = Path(args.config)
    if path.exists():
        return TarpitConfig.load(path)
    print(f"warning: {path} not found — using built-in defaults", file=sys.stderr)
    return TarpitConfig()


def cmd_serve(args) -> int:
    from .server import TarpitServer
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = _cfg(args)
    server = TarpitServer(cfg)

    async def main() -> None:
        await server.run_forever()
    asyncio.run(main())
    return 0


def cmd_persona(args) -> int:
    cfg = _cfg(args)
    p = Persona.generate(cfg.seed, cfg.company)
    print(p.summary())
    print("\nVersion matrix (fake, CVE-mapped):")
    for name, ver in sorted(p.versions.items()):
        print(f"  {name:<24} {ver}")
    print("\nCanary slots:")
    for slot in p.canary_slots:
        print(f"  [{slot.kind:<5}] {slot.asset} -> {slot.value[:10]}…")
    return 0


def cmd_stats(args) -> int:
    ev = Path(args.evidence_dir)
    if not ev.exists():
        print(f"no evidence dir at {ev}")
        return 1
    print(f"=== {ev} ===")
    canary_hits = ev / "canary" / "canary_hits.jsonl"
    hits = [json.loads(l) for l in canary_hits.read_text().splitlines() if l.strip()] \
        if canary_hits.exists() else []
    print(f"canary hits : {len(hits)}")
    for h in hits[-20:]:
        print(f"  {time_str(h['ts'])} {h['how']:<9} {h['token_id']} "
              f"asset={h['asset']} from={h['src_ip']}")
    db = ev / "evidence.db"
    if db.exists():
        con = sqlite3.connect(db)
        total = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        print(f"\nevents      : {total}")
        print("by kind:")
        for k, n in con.execute("SELECT kind, COUNT(*) FROM events GROUP BY kind ORDER BY 2 DESC"):
            print(f"  {k:<14} {n}")
        print("by source ip (top 10):")
        # Stages are ranked ordinally: MAX(stage) is lexicographic and would
        # return "recon" for every ip because it sorts highest alphabetically.
        rank = ("CASE stage " +
                " ".join(f"WHEN '{s}' THEN {i}" for i, s in enumerate(STAGES)) +
                " ELSE -1 END")
        for ip, n, mx in con.execute(
                "SELECT src_ip, COUNT(*), MAX(" + rank + ") FROM events"
                " GROUP BY src_ip ORDER BY 2 DESC LIMIT 10"):
            stage = STAGES[mx] if 0 <= mx < len(STAGES) else "?"
            print(f"  {ip:<16} {n:>6}  stage~{stage}")
        con.close()
    return 0


def time_str(ts: float) -> str:
    import time as _t
    return _t.strftime("%Y-%m-%d %H:%M:%S", _t.gmtime(ts))


def cmd_sample(args) -> int:
    out = Path(args.output)
    out.write_text(SAMPLE, encoding="utf-8")
    print(f"wrote {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tarpit",
                                 description="Synthetic enterprise tarpit")
    sub = ap.add_subparsers(dest="cmd")
    for name, fn, help_ in [("serve", cmd_serve, "run the tarpit"),
                            ("persona", cmd_persona, "print the synthetic persona"),
                            ("stats", cmd_stats, "summarize evidence + canary hits"),
                            ("sample-config", cmd_sample, "write a sample config")]:
        p = sub.add_parser(name, help=help_)
        if name in ("serve", "persona"):
            p.add_argument("-c", "--config", default="config.toml")
        if name == "stats":
            p.add_argument("--evidence-dir", default="evidence")
        if name == "sample-config":
            p.add_argument("-o", "--output", default="config.toml")
        p.set_defaults(fn=fn)
    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 1
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
