"""Emulator plugin contract.

An emulator package (``tarpit.emulators.<name>``) exposes::

    def create(ctx: Ctx) -> list[Service]: ...

The core server calls ``create`` once at startup, resolves each
``Service`` to its listen port (``cfg.emulator_port(svc.port_key,
svc.default_port)``), and routes every accepted TCP connection on that
port to ``svc.accept(reader, writer, ctx, src_ip, src_port)``.

Rules for emulators:
  * Never block the event loop for more than a few ms without yielding
    (use ``await ctx.sessions.get(ip).throttle(kind)`` for tarpit pacing).
  * Log everything interesting through ``ctx.emit`` / ``ctx.evidence``.
  * Any credential, token, or document marker a prober *reuses* must be
    reported through ``ctx.canaries.hit(value, ...)``, and file reads
    that surface canary material through ``ctx.canary_read``.
  * Answers come from ``ctx.persona`` only. No real data, no outbound
    connections (the server does not allow them either).
  * ``accept`` owns the writer's lifetime: close it before returning
    (the server also closes it defensively in a ``finally``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine

from .canary import CanaryRegistry
from .config import TarpitConfig
from .evidence import EvidenceBus
from .persona import Persona
from .session import Session, SessionStore
from .shell import DecoyShell

AcceptFn = Callable[..., Coroutine[Any, Any, None]]


@dataclass
class Service:
    name: str
    port_key: str
    default_port: int
    accept: AcceptFn
    description: str = ""


@dataclass
class Ctx:
    """Shared context handed to every emulator (and connection)."""
    cfg: TarpitConfig
    persona: Persona
    canaries: CanaryRegistry
    evidence: EvidenceBus
    sessions: SessionStore
    shell: DecoyShell
    started_at: float = 0.0

    # ------------------------------------------------------------ helpers
    def session(self, src_ip: str, src_port: int = 0) -> Session:
        return self.sessions.get(src_ip, src_port)

    def emit(self, session: Session, port: int, service: str, kind: str,
             data: dict | None = None, payload: bytes | None = None,
             proto: str = "tcp") -> None:
        self.evidence.emit(self.evidence.event(
            session.src_ip, session.src_port, port, service,
            session.session_id, session.stage, kind, data, payload, proto))

    def canary_read(self, value: str, session: Session,
                    detail: str = "") -> None:
        """A prober read (or was served) material containing a canary value."""
        self.canaries.hit(value, session.src_ip, session.session_id,
                          "read", detail)

    def canary_reuse(self, value: str, session: Session,
                     detail: str = "") -> bool:
        """A prober authenticated with a planted credential. Returns True if
        the value is a known canary."""
        tok = self.canaries.hit(value, session.src_ip, session.session_id,
                                "reuse", detail)
        return tok is not None
