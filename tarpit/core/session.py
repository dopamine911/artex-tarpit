"""Per-source-IP session state machine + tarpit pacing engine.

A Session tracks everything we know about one probing source: which
stage of the kill chain it believes it is in, how engaged it is, and
how slowly we should answer. Pacing is the tarpit: every response we
send passes through ``throttle()`` and the delay scales with
engagement, capped by config.max_delay_s.
"""
from __future__ import annotations

import asyncio
import random
import time
import uuid

from .config import TarpitConfig
from .evidence import STAGE_ORDER
from .persona import Persona

KIND_WEIGHTS = {
    "default": 1.0,
    "download": 4.0,   # file exfil from the decoy is the slowest
    "ldap": 2.5,
    "banner": 2.0,
    "shell": 1.5,
    "http": 1.0,
}


class Session:
    __slots__ = ("src_ip", "src_port", "session_id", "first_seen",
                 "last_seen", "stage", "engagement", "counters", "boring",
                 "cfg", "persona", "_rnd")

    def __init__(self, src_ip: str, src_port: int, cfg: TarpitConfig,
                 persona: Persona):
        self.src_ip = src_ip
        self.src_port = src_port
        self.session_id = f"ses-{uuid.uuid4().hex[:10]}"
        self.first_seen = self.last_seen = time.time()
        self.stage = "recon"
        self.engagement = 0.0
        self.counters: dict[str, int] = {}
        self.boring = False
        self.cfg = cfg
        self.persona = persona
        self._rnd = random.Random(f"{src_ip}:{self.session_id}")

    # ------------------------------------------------------------ state
    def touch(self, n: float = 1.0, key: str | None = None) -> None:
        self.last_seen = time.time()
        self.engagement += n
        if key:
            self.counters[key] = self.counters.get(key, 0) + 1
        if (time.time() - self.first_seen) > self.cfg.engagement_cap_hours * 3600:
            self.boring = True

    def advance(self, stage: str) -> str | None:
        """Move the stage forward; returns the previous stage if changed."""
        if STAGE_ORDER.get(stage, 0) > STAGE_ORDER.get(self.stage, 0):
            old = self.stage
            self.stage = stage
            return old
        return None

    def bump(self, key: str, n: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + n

    # ------------------------------------------------------------ pacing
    def compute_delay(self, kind: str = "default") -> float:
        if self.boring:
            return 0.03  # in boring mode we answer fast with 403s/timeouts
        lo, hi = self.cfg.baseline_latency_ms
        base = self._rnd.uniform(lo, hi) / 1000.0
        # engagement 0 -> 1x, engagement 40 -> 11x
        mult = 1.0 + min(self.engagement, 40.0) / 4.0
        mult *= KIND_WEIGHTS.get(kind, 1.0)
        d = min(base * mult, self.cfg.max_delay_s)
        return d * self._rnd.uniform(0.85, 1.15)

    async def throttle(self, kind: str = "default") -> float:
        d = self.compute_delay(kind)
        if d > 0.005:
            await asyncio.sleep(d)
        return d

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "src_ip": self.src_ip,
            "stage": self.stage,
            "engagement": round(self.engagement, 1),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "boring": self.boring,
            "counters": dict(self.counters),
        }


class SessionStore:
    def __init__(self, cfg: TarpitConfig, persona: Persona,
                 evidence=None):
        self.cfg = cfg
        self.persona = persona
        self.evidence = evidence
        self._sessions: dict[str, Session] = {}

    def get(self, src_ip: str, src_port: int = 0) -> Session:
        s = self._sessions.get(src_ip)
        if s is None:
            s = Session(src_ip, src_port, self.cfg, self.persona)
            self._sessions[src_ip] = s
        elif src_port:
            # Sessions are per-IP, but the ephemeral source port changes with
            # every new connection: refresh it so events attribute to the
            # live connection, not to the first connection seen.
            s.src_port = src_port
        return s

    def record_stage_change(self, session: Session, old: str, new: str) -> None:
        if self.evidence is not None:
            self.evidence.emit(self.evidence.event(
                session.src_ip, session.src_port, 0, "session",
                session.session_id, new, "stage_change",
                data={"from": old, "to": new}))

    def active(self) -> list[Session]:
        return list(self._sessions.values())
