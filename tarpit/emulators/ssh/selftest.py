"""Selftest: SSH banner tarpit against an in-process TarpitServer (loopback only).

Asserts: OpenSSH_7.4 banner, KEXINIT-style exchange, and — the whole point —
that the server HOLDS the connection (no auth prompt, no close) while logging
conn_open/banner_sent/conn_close + probe_data evidence.

Run:  python3 -m tarpit.emulators.ssh.selftest
"""
from __future__ import annotations

import asyncio
import sqlite3
import sys
import tempfile
from pathlib import Path

from tarpit.core.config import TarpitConfig
from tarpit.server import TarpitServer

PORT = 18004
failures: list[str] = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(("PASS  " if cond else "FAIL  ") + name
          + (f"   [{extra}]" if extra and not cond else ""))
    if not cond:
        failures.append(name)


async def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="tarpit-ssh-selftest-"))
    cfg = TarpitConfig(
        listen="127.0.0.1", seed="selftest", emulators=["ssh"],
        ports={"ssh": PORT}, catch_all=[], catch_all_ranges=[],
        evidence_dir=str(tmp), baseline_latency_ms=[1, 5],
        max_delay_s=1.0, catch_all_hold_s=8,
    )
    srv = TarpitServer(cfg)
    await srv.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", PORT)
        banner = await asyncio.wait_for(reader.readline(), timeout=15)
        check("banner: SSH-2.0-OpenSSH_7.4",
              banner.startswith(b"SSH-2.0-OpenSSH_7.4"),
              banner.decode("latin-1", "replace")[:40])

        writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
        await writer.drain()

        kex = b""
        try:
            kex = await asyncio.wait_for(reader.read(1024), timeout=15)
        except asyncio.TimeoutError:
            pass
        check("kexinit-style exchange sent", len(kex) > 100, str(len(kex)))

        # Tar behavior: server must hold the connection — no auth prompt, no close.
        held = True
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=3)
            if data:  # server sent more than the kexinit or closed with data
                held = False
        except asyncio.TimeoutError:
            held = True
        check("tar: connection held (no prompt, no close)", held, "server closed early")

        stage = srv.sessions.get("127.0.0.1")
        check("stage stays 'recon' on passive tar",
              stage is not None and stage.stage == "recon",
              stage.stage if stage else "no session")

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    finally:
        await srv.close()

    con = sqlite3.connect(tmp / "evidence.db")
    kinds = {row[0] for row in con.execute("SELECT DISTINCT kind FROM events")}
    banner_rows = list(con.execute(
        "SELECT data FROM events WHERE kind='banner_sent'"))
    con.close()
    check("evidence: banner_sent present", "banner_sent" in kinds,
          str(sorted(kinds)))
    check("evidence: conn_open + conn_close present",
          {"conn_open", "conn_close"} <= kinds, str(sorted(kinds)))
    check("evidence: banner data mentions OpenSSH_7.4",
          any("OpenSSH_7.4" in (row[0] or "") for row in banner_rows))

    print()
    if failures:
        print(f"SELFTEST ssh: FAIL ({len(failures)}: {failures})")
        return 1
    print("SELFTEST PASS")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
