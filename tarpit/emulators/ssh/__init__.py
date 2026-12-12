"""SSH emulator: OpenSSH 7.4 banner tarpit.

The banner *is* the win: ``OpenSSH_7.4`` maps to CVE-2018-15473 in every
CVE database an agent consults, so a scanner that records it has been
convinced the host is old and patchable. After the version exchange we
complete nothing: the connection is held (the tar) while everything the
peer sends is logged with payload. No credentials are ever accepted —
an agent that "logs in" successfully elsewhere (portal login) is already
canaried via reuse.

Pacing: banner delivery is throttled (kind ``banner``, weight 2.0) and
each burst of received data is echoed back as nothing (silent hold), so
the peer sees a live, slow server rather than a dead port.
"""
from __future__ import annotations

import asyncio

from ...core.contract import Ctx, Service

BANNER = b"SSH-2.0-OpenSSH_7.4\r\n"
# Minimal KEXINIT so a client that *does* proceed sees a plausible
# (if ancient) algorithm set matching OpenSSH 7.4's defaults.
_KEXINIT = (
    b"\x00" * 16
    + b"diffie-hellman-group-exchange-sha256,"
      b"diffie-hellman-group14-sha256,diffie-hellman-group1-sha1,"
      b"curve25519-sha256@libssh.org,"
      b"ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521\r\n"
    + b"ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,"
      b"ecdsa-sha2-nistp521,ssh-rsa\r\n"
    + b"aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,"
      b"aes256-gcm@openssh.com\r\n"
    + b"aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,"
      b"aes256-gcm@openssh.com\r\n"
    + b"hmac-sha2-256,hmac-sha2-512,hmac-sha1-etm@openssh.com,"
      b"hmac-sha1\r\n"
    + b"hmac-sha2-256,hmac-sha2-512,hmac-sha1-etm@openssh.com,hmac-sha1\r\n"
    + b"none,zlib@openssh.com\r\nnone,zlib@openssh.com\r\n"
    + b"en-US.UTF-8,en-US\r\n\r\n"
)


async def _ssh_accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      ctx: Ctx, src_ip: str, src_port: int) -> None:
    s = ctx.session(src_ip, src_port)
    s.touch(n=0.2, key="ssh_conns")
    ctx.emit(s, 22, "ssh", "conn_open", data={"session": s.session_id})
    hold = ctx.cfg.catch_all_hold_s

    # Pacing: serve the banner slowly.
    await s.throttle("banner")
    writer.write(BANNER)
    await writer.drain()
    ctx.emit(s, 22, "ssh", "banner_sent",
             data={"banner": BANNER.decode().rstrip()})

    # Read the client banner line (most scanners send it immediately).
    try:
        client_line = await asyncio.wait_for(reader.readline(), timeout=30)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
        client_line = b""
    if client_line.strip():
        ctx.emit(s, 22, "ssh", "banner_sent",
                 data={"client": client_line.decode("latin-1").rstrip()[:128]})
        s.touch(n=0.3, key="ssh_kex")
        # Plausible KEXINIT so protocol scanners see a coherent (old) stack.
        await s.throttle("banner")
        try:
            writer.write(_KEXINIT)
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    # The tar: hold the connection, log every byte, never progress.
    # We intentionally do NOT advance past 'recon' here — banner-level
    # engagement alone should not look like a foothold in the evidence.
    deadline = asyncio.get_event_loop().time() + hold
    while asyncio.get_event_loop().time() < deadline:
        try:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=2.0)
        except asyncio.TimeoutError:
            continue
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            break
        if not chunk:
            break
        s.touch(n=0.5, key="ssh_data")
        ctx.emit(s, 22, "ssh", "probe_data",
                 data={"bytes": len(chunk)},
                 payload=chunk[:65536])
        # Small per-burst delay keeps the session looking "busy but slow".
        await s.throttle("shell")

    ctx.emit(s, 22, "ssh", "conn_close",
             data={"counters": dict(s.counters)})


def create(ctx: Ctx) -> list[Service]:
    return [Service(name="ssh", port_key="ssh", default_port=22,
                    accept=_ssh_accept,
                    description="OpenSSH 7.4 banner tarpit")]
