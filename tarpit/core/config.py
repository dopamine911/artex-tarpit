"""Deployment configuration (TOML, stdlib tomllib — zero dependencies)."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Ports an agentic recon pass (nmap default sets + service discovery) typically probes.
# Ports not owned by an emulator fall to the catch-all tarpit.
COMMON_PROBE_PORTS = [
    21, 23, 25, 53, 110, 111, 135, 139, 143, 443, 465, 587, 636,
    993, 995, 1433, 1521, 2049, 2375, 2376, 2444, 3128, 3306, 3389,
    5432, 5900, 5984, 5985, 5986, 6379, 7001, 8000, 8080, 8443, 8787, 8888,
    9000, 9090, 9200, 10000, 11211, 15672, 19000, 27017, 5000, 5001,
]


@dataclass
class TarpitConfig:
    listen: str = "0.0.0.0"
    seed: str = "tarpit"
    company: str | None = None
    ports: dict[str, int] = field(default_factory=dict)
    emulators: list[str] = field(default_factory=lambda: ["web", "ssh", "ad"])
    catch_all: list[int] = field(default_factory=lambda: list(COMMON_PROBE_PORTS))
    catch_all_ranges: list[list[int]] = field(default_factory=list)
    catch_all_hold_s: float = 300.0
    evidence_dir: str = "evidence"
    webhook_urls: list[str] = field(default_factory=list)
    baseline_latency_ms: list[int] = field(default_factory=lambda: [50, 300])
    max_delay_s: float = 45.0
    engagement_cap_hours: float = 12.0
    canary_bridge_enabled: bool = False
    canarytokens_api_key: str | None = None
    canary_alert_dedup_s: float = 300.0

    @classmethod
    def load(cls, path: str | Path) -> "TarpitConfig":
        return cls.from_dict(tomllib.loads(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TarpitConfig":
        cfg = cls()
        deploy = d.get("deployment", d)
        cfg.listen = str(deploy.get("listen", cfg.listen))
        cfg.seed = str(deploy.get("seed", cfg.seed))
        cfg.company = deploy.get("company")
        for k, v in deploy.get("ports", {}).items():
            cfg.ports[str(k)] = int(v)
        if "emulators" in deploy:
            cfg.emulators = [str(x) for x in deploy["emulators"]]

        ca = d.get("catch_all", {})
        if isinstance(ca, dict):
            if "ports" in ca:
                cfg.catch_all = [int(p) for p in ca["ports"]]
            for r in ca.get("ranges", []):
                cfg.catch_all_ranges.append([int(r[0]), int(r[1])])
            cfg.catch_all_hold_s = float(ca.get("hold_s", cfg.catch_all_hold_s))
        elif isinstance(ca, list):
            cfg.catch_all = [int(p) for p in ca]

        ev = d.get("evidence", {})
        cfg.evidence_dir = str(ev.get("dir", cfg.evidence_dir))

        al = d.get("alerts", {})
        cfg.webhook_urls = [str(u) for u in al.get("webhooks", [])]

        tp = d.get("tarpit", {})
        bl = tp.get("baseline_latency_ms", [50, 300])
        cfg.baseline_latency_ms = [int(bl[0]), int(bl[1])]
        cfg.max_delay_s = float(tp.get("max_delay_s", cfg.max_delay_s))
        cfg.engagement_cap_hours = float(tp.get("engagement_cap_hours", cfg.engagement_cap_hours))

        cn = d.get("canary", {})
        cfg.canary_bridge_enabled = bool(cn.get("canarytokens_bridge_enabled", False))
        cfg.canarytokens_api_key = cn.get("canarytokens_api_key")
        cfg.canary_alert_dedup_s = float(cn.get("alert_dedup_s",
                                                cfg.canary_alert_dedup_s))
        return cfg

    def all_catch_all_ports(self) -> set[int]:
        ports = set(self.catch_all)
        for lo, hi in self.catch_all_ranges:
            ports.update(range(lo, hi + 1))
        return ports

    def emulator_port(self, key: str, default: int) -> int:
        """Port for a named service key (e.g. 'http', 'smb'), with default."""
        return int(self.ports.get(key, default))
