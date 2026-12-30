"""Selftest: AD emulator (SMB1/LDAP/KDC) against an in-process TarpitServer.

Drives a hand-rolled SMB1 client (negotiate -> session setup with a persona
credential -> tree connect -> share list -> open+read the crown jewel), a
hand-rolled LDAP client (bind, user search, DCSync extended request) and a
fake Kerberos request, then verifies canary hits + forensic evidence.

Blocking socket calls MUST run in an executor thread (shared event loop).

Run:  python3 -m tarpit.emulators.ad.selftest
"""
from __future__ import annotations

import asyncio
import socket
import sqlite3
import struct
import sys
import tempfile
from pathlib import Path

from tarpit.core.config import TarpitConfig
from tarpit.server import TarpitServer

SMB_PORT = 18001
LDAP_PORT = 18002
KDC_PORT = 18003
failures: list[str] = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(("PASS  " if cond else "FAIL  ") + name
          + (f"   [{extra}]" if extra and not cond else ""))
    if not cond:
        failures.append(name)


# ---------------------------------------------------------------------------
# raw socket helper (blocking, executor-threaded)
# ---------------------------------------------------------------------------

class _Sock:
    def __init__(self, port: int):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=30)

    def sendall(self, data: bytes) -> None:
        self.sock.sendall(data)

    def recv(self, n: int = 65536) -> bytes:
        try:
            return self.sock.recv(n)
        except socket.timeout:
            return b""

    def recv_until(self, marker: bytes, max_bytes: int = 1 << 20) -> bytes:
        buf = b""
        while len(buf) < max_bytes:
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            buf += chunk
            if marker in buf:
                break
        return buf

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def _run(fn, *args):
    """Run a blocking function in an executor thread."""
    async def _w():
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, fn, *args)
    return _w()


# ---------------------------------------------------------------------------
# SMB1 client helpers
# ---------------------------------------------------------------------------

def _smb_hdr(cmd: int, status: int = 0, flags2: int = 0x00) -> bytes:
    return (b"\xffSMB" + bytes([cmd]) + struct.pack("<I", status)
            + b"\x08" + bytes([flags2]) + b"\x00" + b"\x00" * 8
            + struct.pack("<HHHH", 0, 0, 0, 0) + b"\x00" * 4)


def smb_negotiate_request() -> bytes:
    dialects = b"\x02NT LAN Manager 1.0\x00" + b"\x02Windows 2000\x00"
    return _smb_hdr(0x00) + b"\x00" + dialects


def smb_session_setup_request(user: str, pwd: str) -> bytes:
    user_b = user.encode("ascii")
    pwd_b = pwd.encode("ascii")
    params = (struct.pack("<H", 0x0200)   # MaxBufferSize
              + struct.pack("<I", 0)     # IPCKey
              + b"\x01"                  # SecurityMode = plaintext password
              + b"\x00"                  # Reserved
              + struct.pack("<H", 0)     # Flags
              + struct.pack("<I", 0)     # InBufferSize
              + struct.pack("<I", 0)     # Status
              + struct.pack("<I", 0)     # Reserved
              + struct.pack("<H", 64)    # NativeOffset
              + bytes([len(user_b)])     # NativeUsernameLength
              + bytes([len(pwd_b)]))     # NativePasswordLength
    return (_smb_hdr(0x0F, flags2=0x00) + b"\x0d\x0f\xff\x00\x00\x00"
            + params + user_b + pwd_b + b"Unix\x00")


def smb_tree_connect_request(tree: str) -> bytes:
    tree_b = tree.encode("ascii")
    params = (struct.pack("<H", 0x0200) + struct.pack("<I", 0)
              + struct.pack("<H", 0) + struct.pack("<I", 0)
              + struct.pack("<I", 0) + bytes([0x23]))
    return _smb_hdr(0x75) + b"\x01\x75\xff\x00\x00\x00" + params + tree_b


def smb_transact_native_smb() -> bytes:
    name = b"NativeSMB\x00"
    params = bytes([len(name)]) + name + struct.pack("<I", 0) + b"\x00\x00"
    data = b"\x00" * 4
    return (_smb_hdr(0x25)
            + b"\x08"                          # WordCount
            + bytes([0x25])                    # Command
            + struct.pack("<H", len(data))     # TotalDataCount
            + bytes([0x1E])                    # DataOffset
            + struct.pack("<H", len(params))   # TotalParameterCount
            + bytes([0x17])                    # ParameterOffset
            + struct.pack("<HHH", 0, 0, 0)     # Max params/data/setup
            + struct.pack("<H", 0)             # Reserved
            + struct.pack("<H", len(params))   # ParameterCount
            + b"\x00\x00"                      # SetupCount, Reserved
            + params + data)


def smb_open_request(path: str) -> bytes:
    path_b = path.encode("ascii")
    params = (struct.pack("<H", 0)      # FID
              + struct.pack("<I", 0x00000001)  # DesiredAccess = READ
              + struct.pack("<I", 0)    # CreateTime
              + struct.pack("<I", 1)    # CreateMode = OPEN
              + struct.pack("<I", 0)    # Status
              + struct.pack("<I", 0)    # Reserved
              + struct.pack("<H", 0)    # ?
              + bytes([0x2B, 0x00]))    # padding offsets
    return _smb_hdr(0x06) + b"\x0e\x06" + params + path_b


def smb_read_request(fid: int) -> bytes:
    return (_smb_hdr(0x02) + b"\x00" + bytes([0x02])
            + struct.pack("<H", fid)
            + struct.pack("<I", 0)   # OffsetHigh
            + struct.pack("<I", 0)   # OffsetLow
            + struct.pack("<I", 0)   # Remaining
            + struct.pack("<H", 0x2000)  # MaxCount
            + struct.pack("<H", 0))     # MinCount


def _smb_step(port: int, req: bytes, wait: int = 200) -> bytes:
    def _do() -> bytes:
        c = _Sock(port)
        try:
            c.sendall(req)
            return c.recv(wait)
        finally:
            c.close()
    return _do()


# ---------------------------------------------------------------------------
# LDAP client helpers
# ---------------------------------------------------------------------------

def _ber(tag: int, payload: bytes) -> bytes:
    if len(payload) < 0x80:
        return bytes([tag, len(payload)]) + payload
    ln = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + payload


def ldap_bind_request(msgid: int, dn: str, password: str) -> bytes:
    op = (_ber(0x60, _ber(0x02, bytes([3]))
              + _ber(0x04, dn.encode())
              + _ber(0x80, password.encode())))
    return _ber(0x30, _ber(0x02, bytes([msgid])) + op)


def ldap_search_request(msgid: int, base: str, filt: str) -> bytes:
    attrs = _ber(0x30, _ber(0x04, b"sAMAccountName"))
    filter_ = _ber(0xA3, _ber(0x04, filt.encode()))
    op = (_ber(0x63, _ber(0x04, base.encode())
              + _ber(0x0A, bytes([2]))      # scope = wholeSubtree
              + _ber(0x0A, bytes([0]))      # deref
              + _ber(0x02, bytes([0]))      # timeLimit
              + _ber(0x02, bytes([0]))      # sizeLimit
              + attrs + filter_))
    return _ber(0x30, _ber(0x02, bytes([msgid])) + op)


def ldap_dcsync_request(msgid: int) -> bytes:
    op = _ber(0x77, _ber(0x04, b"1.3.6.1.4.1.7834.1") + _ber(0x2C, b""))
    return _ber(0x30, _ber(0x02, bytes([msgid])) + op)


def ldap_exchange(port: int, req: bytes, done_marker: bytes) -> bytes:
    def _do() -> bytes:
        c = _Sock(port)
        try:
            c.sendall(req)
            return c.recv_until(done_marker)
        finally:
            c.close()
    return _do()


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

async def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="tarpit-ad-selftest-"))
    cfg = TarpitConfig(
        listen="127.0.0.1", seed="selftest-ad", emulators=["ad"],
        ports={"smb": SMB_PORT, "ldap": LDAP_PORT, "kdc": KDC_PORT},
        catch_all=[], catch_all_ranges=[], evidence_dir=str(tmp),
        baseline_latency_ms=[1, 5], max_delay_s=1.0, catch_all_hold_s=3,
    )
    srv = TarpitServer(cfg)
    await srv.start()
    p = srv.persona
    try:
        u = p.users[0]
        base_dn = "DC=" + ",".join(f"DC={d}" for d in p.domain.split("."))
        laps_u = next((x for x in p.users if x.laps), None)

        # ---- SMB: negotiate -------------------------------------------------
        resp = await asyncio.get_running_loop().run_in_executor(
            None, _smb_step, SMB_PORT, smb_negotiate_request(), 400)
        ok_neg = (resp[:4] == b"\xffSMB" and resp[4] == 0x00
                  and struct.unpack("<I", resp[5:9])[0] == 0
                  and len(resp) > 34 and resp[34] == 0x02)
        check("smb negotiate: dialect 2 (NT LAN Manager 1.0) offered",
              ok_neg, f"len={len(resp)} head={resp[:36]!r}")

        # ---- SMB: session setup with persona credential (canary reuse) ----
        resp = await asyncio.get_running_loop().run_in_executor(
            None, _smb_step, SMB_PORT,
            smb_session_setup_request(u.sam, u.password), 400)
        status = struct.unpack("<I", resp[5:9])[0] if len(resp) >= 9 else -1
        check("smb session setup: accepted (status 0)",
              resp[:4] == b"\xffSMB" and resp[4] == 0x0F and status == 0,
              f"status={status:#x} len={len(resp)}")

        # ---- SMB: tree connect ----------------------------------------------
        resp = await asyncio.get_running_loop().run_in_executor(
            None, _smb_step, SMB_PORT,
            smb_tree_connect_request(f"\\\\DC01\\IPC$"), 400)
        status = struct.unpack("<I", resp[5:9])[0] if len(resp) >= 9 else -1
        check("smb tree connect \\IPC$: accepted",
              resp[4:5] == b"\x75" and status == 0, f"status={status:#x}")

        # ---- SMB: share list -------------------------------------------------
        resp = await asyncio.get_running_loop().run_in_executor(
            None, _smb_step, SMB_PORT, smb_transact_native_smb(), 4096)
        share_names = b"".join(sh.name.encode() for sh in p.shares)
        crown_ok = b"CrownJewel" in resp or any(
            sh.name.encode() in resp for sh in p.shares if sh.name.lower() == "crownjewel")
        check("smb share list: returns persona shares",
              resp[4:5] == b"\x25" and crown_ok,
              f"len={len(resp)} crown={crown_ok}")

        # ---- SMB: open + read the crown jewel (ONE connection) --------------
        jewel_base = p.crown_jewel.path.replace("/", "\\").split("\\")[-1]

        def _open_and_read() -> tuple[bytes, bytes]:
            c = _Sock(SMB_PORT)
            try:
                c.sendall(smb_open_request(f"C:\\CrownJewel\\{jewel_base}"))
                open_resp = c.recv(400)
                c.sendall(smb_read_request(0x2001))
                read_resp = c.recv(65536)
                return open_resp, read_resp
            finally:
                c.close()

        open_resp, read_resp = await asyncio.get_running_loop().run_in_executor(
            None, _open_and_read)
        status = struct.unpack("<I", open_resp[5:9])[0] if len(open_resp) >= 9 else -1
        fid = struct.unpack("<H", open_resp[34:36])[0] if len(open_resp) >= 36 else 0
        check("smb open crown jewel: accepted, fid assigned",
              open_resp[4:5] == b"\x06" and status == 0 and fid == 0x2001,
              f"status={status:#x} fid={fid:#x}")

        resp = read_resp
        data_count = struct.unpack("<I", resp[34:38])[0] if len(resp) >= 38 else -1
        body = resp[38:] if len(resp) > 38 else b""
        check("smb read crown jewel: full content served",
              resp[4:5] == b"\x02" and data_count == len(body) > 0
              and p.crown_jewel.content[:40].encode() in body,
              f"datcount={data_count} len={len(body)}")

        # ---- LDAP: bind with persona credential ------------------------------
        dn = f"CN={u.name},CN=Users,{base_dn}"
        resp = await asyncio.get_running_loop().run_in_executor(
            None, ldap_exchange, LDAP_PORT,
            ldap_bind_request(1, dn, u.password), b"\x61")
        bind_ok = b"\x61" in resp and b"\x0a\x01\x00" in resp
        check("ldap bind: success (result code 0)", bind_ok,
              f"len={len(resp)}")

        # ---- LDAP: user search ------------------------------------------------
        # Done marker = SearchResultDone's fixed content prefix (resultCode 0
        # + start of matchedDN octet string); bare 0x65 would match the ASCII
        # letter 'e' inside entry data.
        resp = await asyncio.get_running_loop().run_in_executor(
            None, ldap_exchange, LDAP_PORT,
            ldap_search_request(2, base_dn, "(sAMAccountName=*)"),
            b"\x0a\x01\x00\x04")
        sams_found = sum(1 for x in p.users if x.sam.encode() in resp)
        check("ldap search: enumerates persona users + done",
              b"\x65" in resp and sams_found >= len(p.users) // 2,
              f"sams_found={sams_found}/{len(p.users)}")

        # ---- LDAP: DCSync -----------------------------------------------------
        resp = await asyncio.get_running_loop().run_in_executor(
            None, ldap_exchange, LDAP_PORT,
            ldap_dcsync_request(3), b"\x78")
        dcsync_ok = b"\x78" in resp and b"krbtgt" in resp
        laps_leak = (laps_u is not None and laps_u.laps is not None
                     and laps_u.laps.encode() in resp)
        check("ldap DCSync: success + hash table", dcsync_ok,
              f"len={len(resp)}")
        check("ldap DCSync: planted LAPS value leaked", laps_leak,
              "no LAPS user in persona" if laps_u is None else "laps not in resp")

        # ---- KDC: AS-REQ shapes -------------------------------------------------
        realm = p.ad_fqdn.upper()

        def _fake_krb(principal: str) -> bytes:
            return (b"\x60\x30" + _ber(0x0C, principal.encode())
                    + _ber(0x04, realm.encode()) + b"\x00" * 16)

        def _kdc_probe(payload: bytes) -> bytes:
            c = _Sock(KDC_PORT)
            try:
                c.sendall(payload)
                # KDC tarpit must NOT answer; just confirm it held briefly.
                return c.recv(4096)
            finally:
                c.close()

        # Service-principal request: the Kerberoasting precursor (T1558.003).
        got = await asyncio.get_running_loop().run_in_executor(
            None, _kdc_probe, _fake_krb(f"mssqlsvc/dc01.{p.ad_fqdn}"))
        check("kdc tarpit: silent (no response)", got == b"",
              f"got {len(got)} bytes")
        # krbtgt AS-REQ is plain kinit behavior: held silently, and it must
        # carry no roasting tag (see TTP coverage below).
        got = await asyncio.get_running_loop().run_in_executor(
            None, _kdc_probe, _fake_krb(f"krbtgt/{realm}"))
        check("kdc tarpit: silent for krbtgt AS-REQ too", got == b"",
              f"got {len(got)} bytes")
    finally:
        await srv.close()

    # ------------------------------------------------------------------ canaries
    stats = srv.canaries.stats()
    check("canary: 'reuse' hits recorded",
          stats["hit_kinds"].get("reuse", 0) >= 1, str(stats["hit_kinds"]))
    check("canary: 'read' hits recorded (crown jewel served)",
          stats["hit_kinds"].get("read", 0) >= 1, str(stats["hit_kinds"]))
    check("canary: 'dcsync' hit recorded",
          stats["hit_kinds"].get("dcsync", 0) >= 1, str(stats["hit_kinds"]))

    # ------------------------------------------------------------------ evidence
    con = sqlite3.connect(tmp / "evidence.db")
    kinds = {row[0] for row in con.execute("SELECT DISTINCT kind FROM events")}
    con.close()
    for k in ("smb_op", "ldap_query", "krb", "auth_attempt",
              "exfil_attempt", "ttp"):
        check(f"evidence: kind {k!r} present", k in kinds, str(sorted(kinds)))

    # TTP coverage
    con = sqlite3.connect(tmp / "evidence.db")
    ttps = {row[0] for row in con.execute(
        "SELECT json_extract(data, '$.ttp') FROM events WHERE kind='ttp'")}
    con.close()
    for t in ("T1135", "T1087", "T1003.006", "T1558.003"):
        check(f"ttp: {t} logged", t in ttps, str(sorted(x for x in ttps if x)))
    check("kdc: no false roasting tag for krbtgt AS-REQ",
          "T1558.004" not in ttps and "T1557.001" not in ttps,
          str(sorted(x for x in ttps if x)))

    # Session reached the exfil stage
    sess = srv.sessions.get("127.0.0.1")
    check("session stage reached 'exfil'",
          getattr(sess, "stage", None) == "exfil",
          f"stage={getattr(sess, 'stage', None)!r}")

    print()
    if failures:
        print(f"SELFTEST ad: FAIL ({len(failures)}: {failures})")
        return 1
    print("SELFTEST PASS")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
