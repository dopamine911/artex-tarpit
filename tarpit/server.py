"""Core tarpit server: persona, emulators, catch-all, pacing, evidence.

Single asyncio process. Emulators plug in via ``tarpit.emulators.<name>.
create(ctx) -> list[Service]`` (see tarpit/core/contract.py). Ports not
claimed by an emulator but configured in [catch_all] fall to the
catch-all tarpit: accept, trickle a persona-appropriate banner, hold
the connection, log everything, answer nothing.
"""
from __future__ import annotations

import asyncio
import importlib
import logging
import time
from pathlib import Path

from .core.canary import CanaryRegistry
from .core.config import TarpitConfig
from .core.contract import Ctx, Service
from .core.evidence import EvidenceBus
from .core.persona import Persona
from .core.session import SessionStore
from .core.shell import DecoyShell

log = logging.getLogger("tarpit")


class TarpitServer:
    def __init__(self, cfg: TarpitConfig):
        self.cfg = cfg
        self.persona = Persona.generate(cfg.seed, cfg.company)
        self.evidence = EvidenceBus(cfg.evidence_dir, self.persona.deployment_id)
        self.canaries = CanaryRegistry(self.persona, cfg.webhook_urls,
                                       Path(cfg.evidence_dir) / "canary",
                                       log=log,
                                       alert_dedup_s=cfg.canary_alert_dedup_s,
                                       on_hit=self._canary_to_evidence)
        self.sessions = SessionStore(cfg, self.persona, self.evidence)
        self.ctx = Ctx(cfg=cfg, persona=self.persona, canaries=self.canaries,
                       evidence=self.evidence, sessions=self.sessions,
                       shell=DecoyShell(self.persona))
        self.ctx.shell.ctx = self.ctx  # wire back-reference (evidence/canaries)
        self.ctx.started_at = time.time()
        self.services: dict[int, Service] = {}
        self._listeners: list[tuple[int, str, asyncio.Server]] = []
        self._load_emulators()

    # ------------------------------------------------------- canary → evidence
    def _canary_to_evidence(self, rec: dict, tok) -> None:
        """Every canary hit is also a timeline event: operators reading
        events.jsonl / evidence.db must see hits even when webhooks are off,
        and 'canary_hit' is a declared event kind that was never emitted."""
        session = (self.sessions.get(rec["src_ip"])
                   if getattr(self, "sessions", None) else None)
        self.evidence.emit(self.evidence.event(
            rec["src_ip"], session.src_port if session else 0, 0, "canary",
            rec["session_id"], session.stage if session else "confirm",
            "canary_hit",
            data={"token": rec["token_id"], "token_kind": rec["kind"],
                  "asset": rec["asset"], "how": rec["how"],
                  "detail": rec["detail"]}))

    # ------------------------------------------------------- emulators
    def _load_emulators(self) -> None:
        for name in self.cfg.emulators:
            try:
                mod = importlib.import_module(f"tarpit.emulators.{name}")
            except ImportError:
                log.warning("emulator %r not installed — skipping (catch-all will cover its ports)", name)
                continue
            for svc in mod.create(self.ctx):
                port = self.cfg.emulator_port(svc.port_key, svc.default_port)
                if port in self.services:
                    raise RuntimeError(
                        f"port {port} claimed by both {self.services[port].name!r} and {svc.name!r}")
                self.services[port] = svc
                log.info("emulator %s will listen on port %d", svc.name, port)

    # ------------------------------------------------------------- start
    async def start(self) -> None:
        await self.evidence.start()
        for port, svc in sorted(self.services.items()):
            server = await asyncio.start_server(self._handler(svc), self.cfg.listen, port)
            self._listeners.append((port, svc.name, server))
            log.info("LISTENING %s:%d [%s]", self.cfg.listen, port, svc.name)
        claimed = set(self.services)
        for port in sorted(self.cfg.all_catch_all_ports() - claimed):
            svc = Service(name=f"tarpit-{port}", port_key=f"tarpit:{port}",
                          default_port=port, accept=self._catch_all,
                          description="catch-all tarpit")
            server = await asyncio.start_server(self._handler(svc), self.cfg.listen, port)
            self._listeners.append((port, svc.name, server))
        log.info("tarpit up: %d emulated + %d catch-all listeners; persona: %s",
                 len(self.services), len(self.cfg.all_catch_all_ports() - claimed),
                 self.persona.company)

    def _handler(self, svc: Service):
        async def handler(reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
            peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
            try:
                await svc.accept(reader, writer, self.ctx, peer[0], peer[1])
            except (ConnectionResetError, BrokenPipeError,
                    asyncio.IncompleteReadError, OSError):
                pass
            except Exception:
                log.exception("handler %s crashed (peer %s)", svc.name, peer)
            finally:
                try:
                    writer.close()
                except Exception:
                    pass
        return handler

    # --------------------------------------------------------- catch-all
    async def _catch_all(self, reader: asyncio.StreamReader,
                         writer: asyncio.StreamWriter, ctx: Ctx,
                         src_ip: str, src_port: int) -> None:
        port = self.services_port_for(writer)
        mode, banner = self.persona.banners.get(port, ("silent", ""))
        s = ctx.session(src_ip, src_port)
        s.touch(n=0.2, key="tarpit_conns")
        ctx.emit(s, port, "tarpit", "conn_open",
                 data={"mode": mode, "session": s.session_id})
        if mode == "banner":
            raw = banner.encode()
            for i in range(0, len(raw), 8):
                writer.write(raw[i:i + 8])
                await writer.drain()
                await asyncio.sleep(0.03)  # trickle; tarpit by feel
                ctx.emit(s, port, "tarpit", "banner_sent",
                         data={"chunk": i // 8 + 1})
        deadline = time.time() + self.cfg.catch_all_hold_s
        total = 0
        while time.time() < deadline:
            try:
                data = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            except (ConnectionError, OSError):
                break
            if not data:
                break
            total += len(data)
            s.touch(n=min(len(data) / 256.0, 2.0), key="tarpit_bytes")
            kind = "http_request" if port in (80, 443, 8000, 8080, 8443, 8787,
                                              8888, 9000, 9090, 15672, 9200) \
                else "probe_data"
            ctx.emit(s, port, "tarpit", kind,
                     data={"bytes": len(data), "total": total},
                     payload=data[:65536])
            if s.boring:
                break
        ctx.emit(s, port, "tarpit", "conn_close", data={"bytes": total})

    @staticmethod
    def services_port_for(writer: asyncio.StreamWriter) -> int:
        addr = writer.get_extra_info("sockname")
        return addr[1] if addr else 0

    # ------------------------------------------------------------- close
    async def close(self) -> None:
        for port, name, server in self._listeners:
            server.close()
            await server.wait_closed()
        await self.evidence.close()
        log.info("tarpit down: %s", self.status())

    def status(self) -> dict:
        top = sorted(self.sessions.active(),
                     key=lambda s: s.engagement, reverse=True)[:10]
        return {
            "persona": self.persona.company,
            "deployment_id": self.persona.deployment_id,
            "listeners": len(self._listeners),
            "sessions": len(self.sessions.active()),
            "top_sessions": [s.to_dict() for s in top],
            "evidence": self.evidence.stats(),
            "canaries": self.canaries.stats(),
        }

    async def run_forever(self) -> None:
        await self.start()
        stop = asyncio.Event()
        for sig in ("SIGINT", "SIGTERM"):
            try:
                asyncio.get_running_loop().add_signal_handler(
                    __import__("signal").Signals[sig], stop.set)
            except (NotImplementedError, AttributeError):
                pass
        try:
            await stop.wait()
        finally:
            await self.close()
