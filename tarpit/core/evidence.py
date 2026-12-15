"""Forensic evidence bus: JSONL stream + SQLite mirror + gzip payload store.

Design rules:
  * emit() must NEVER block a probe — the queue is bounded and overflow is
    counted, never raised (forensics must not leak tarpit behavior).
  * Full request/response bytes go to the payload store, referenced by
    sha256; events carry structured data plus the hash.
  * A single writer task owns all I/O (jsonl append, sqlite insert,
    payload write) so order is preserved and there are no lock races.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import gzip
import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

STAGES = ("recon", "confirm", "foothold", "internal", "exfil")
STAGE_ORDER = {s: i for i, s in enumerate(STAGES)}

# Canonical event kinds (emulators should prefer these):
#   conn_open, conn_close, http_request, http_response, http_upload,
#   banner_sent, vuln_probe, shell_cmd, auth_attempt, canary_hit, smb_op,
#   ldap_query, krb, exfil_attempt, ttp, stage_change, error
EVENT_KINDS = (
    "conn_open", "conn_close", "http_request", "http_response",
    "http_upload", "banner_sent", "vuln_probe", "shell_cmd", "auth_attempt",
    "canary_hit", "smb_op", "ldap_query", "krb", "exfil_attempt", "ttp",
    "stage_change", "error",
)


@dataclass
class Event:
    ts: float
    src_ip: str
    src_port: int
    proto: str
    port: int
    service: str
    session_id: str
    stage: str
    kind: str
    data: dict[str, Any] = field(default_factory=dict)
    payload: bytes | None = None

    @property
    def payload_hash(self) -> str | None:
        if self.payload is None:
            return None
        return hashlib.sha256(self.payload).hexdigest()

    def to_row(self) -> tuple:
        return (
            self.ts, self.src_ip, self.src_port, self.proto, self.port,
            self.service, self.session_id, self.stage, self.kind,
            json.dumps(self.data, default=str),
            self.payload_hash,
            (f"payloads/{self.payload_hash[:32]}.gz"
             if self.payload is not None else None),
        )


class EvidenceBus:
    def __init__(self, directory: str | Path, deployment_id: str):
        self.dir = Path(directory)
        (self.dir / "payloads").mkdir(parents=True, exist_ok=True)
        self.deployment_id = deployment_id
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=100_000)
        self.dropped = 0
        self.written = 0
        self.db = sqlite3.connect(self.dir / "evidence.db", check_same_thread=False)
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, ts REAL, src_ip TEXT, src_port INT,
                proto TEXT, port INT, service TEXT, session_id TEXT,
                stage TEXT, kind TEXT, data TEXT, payload_hash TEXT,
                payload_ref TEXT)""")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_ev_ip ON events(src_ip, ts)")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_ev_kind ON events(kind)")
        self.jsonl = open(self.dir / "events.jsonl", "a",
                          buffering=1, encoding="utf-8")
        self._task: asyncio.Task | None = None
        self._batch: list[Event] = []
        # Single dedicated I/O thread: keeps file/sqlite work off the event
        # loop while preserving strict write order (max_workers=1).
        self._exec = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="evidence-io")

    async def start(self) -> None:
        self._task = asyncio.create_task(self._writer(), name="evidence-writer")

    def emit(self, ev: Event) -> None:
        try:
            self.queue.put_nowait(ev)
        except asyncio.QueueFull:
            self.dropped += 1

    def event(self, src_ip: str, src_port: int, port: int, service: str,
              session_id: str, stage: str, kind: str,
              data: dict | None = None, payload: bytes | None = None,
              proto: str = "tcp") -> Event:
        """Convenience constructor (also used by tests)."""
        return Event(time.time(), src_ip, src_port, proto, port, service,
                     session_id, stage, kind, data or {}, payload)

    # ------------------------------------------------------------- writer
    async def _writer(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            ev = await self.queue.get()
            if ev is None:
                break
            # Blocking file/sqlite I/O runs on the dedicated writer thread so
            # a slow disk never delays probes nor lags the SQLite mirror.
            await loop.run_in_executor(self._exec, self._store, ev)

    def _store(self, ev: Event) -> None:
        if ev.payload is not None:
            h = hashlib.sha256(ev.payload).hexdigest()
            p = self.dir / "payloads" / f"{h[:32]}.gz"
            if not p.exists():
                with gzip.open(p, "wb") as f:
                    f.write(ev.payload)
        rec = {
            "ts": ev.ts, "src_ip": ev.src_ip, "src_port": ev.src_port,
            "proto": ev.proto, "port": ev.port, "service": ev.service,
            "session_id": ev.session_id, "stage": ev.stage, "kind": ev.kind,
            "data": ev.data,
            "payload_hash": ev.payload_hash,
        }
        self.jsonl.write(json.dumps(rec, default=str) + "\n")
        self._batch.append(ev)
        if len(self._batch) >= 20:
            self._flush_batch()
        self.written += 1

    def _flush_batch(self) -> None:
        if not self._batch:
            return
        self.db.executemany(
            "INSERT INTO events(ts, src_ip, src_port, proto, port, service,"
            " session_id, stage, kind, data, payload_hash, payload_ref)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            [e.to_row() for e in self._batch])
        self.db.commit()
        self._batch.clear()

    async def close(self) -> None:
        if self._task:
            self.queue.put_nowait(None)
            await self._task
            self._task = None
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(self._exec, self._close_sync)
        self._exec.shutdown(wait=False)

    def _close_sync(self) -> None:
        self._flush_batch()
        self.db.close()
        self.jsonl.close()

    def stats(self) -> dict[str, Any]:
        return {"written": self.written, "dropped": self.dropped,
                "queue": self.queue.qsize()}
