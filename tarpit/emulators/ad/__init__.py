"""Internal AD / enterprise emulator: SMB1 (445), LDAP (389), KDC tarpit (88).

Workstream B of the ARTEX deception stack. All served data comes from
``ctx.persona``; everything a prober touches is logged through the core
evidence bus, and planted material fires canary hits.

Design notes (wire formats are implemented, not guessed at spec text):

* SMB speaks enough hand-rolled SMB1 for the classic agent flow:
  NEGOTIATE -> SESSION_SETUP (accepts credentials; canary-reuse trap) ->
  TREE_CONNECT -> share listing ("NativeSMB" transaction) -> OPEN/READ of
  persona share files (including the crown jewel).  Unknown commands are
  tarpit-held: the request is read, the session is paced, nothing is
  answered.  NetBIOS Session Service framing (0x81) is detected and
  mirrored.
* LDAP speaks enough BER to answer simple/NTLM bind (accepts, logs,
  canary-reuse trap), user/computer/group searches, and the
  GetNCChanges extended operation (DCSync) with persona hashes plus the
  planted LAPS value.
* KDC (88) is a pure tarpit: the Kerberos request is read, the principal
  is extracted from the DER bytes for evidence, the connection is held,
  then closed with no response (a fabricated AS-REP would be a
  cryptographic tell).

Only the Python standard library is used.
"""
from __future__ import annotations

import asyncio
import logging
import re
import struct
import time
from typing import TYPE_CHECKING

from tarpit.core.contract import Ctx, Service  # type: ignore

if TYPE_CHECKING:  # pragma: no cover
    from tarpit.core.persona import Persona, PersonaFile

log = logging.getLogger("tarpit.emulators.ad")

# ---------------------------------------------------------------------------
# persona helpers
# ---------------------------------------------------------------------------

_FILE_EPOCH_DELTA = 11_644_473_600  # unix epoch -> FILETIME epoch (seconds)


def _filetime(ts: float) -> bytes:
    return struct.pack("<Q", int((ts + _FILE_EPOCH_DELTA) * 10_000_000))


def _index_files(ctx: Ctx) -> dict[str, tuple[str, "PersonaFile"]]:
    """basename(lower) -> (share_name, PersonaFile)."""
    p: Persona = ctx.persona
    idx: dict[str, tuple[str, PersonaFile]] = {}
    for sh in p.shares:
        for f in sh.files:
            base = f.path.replace("/", "\\").split("\\")[-1].lower()
            idx.setdefault(base, (sh.name, f))
    # Make sure the crown jewel is always reachable.
    j = p.crown_jewel
    base = j.path.replace("/", "\\").split("\\")[-1].lower()
    idx.setdefault(base, ("CrownJewel", j))
    return idx


def _fake_nt(p, sam: str) -> str:
    """Stable, deployment-unique 32-hex stand-in for an NT hash. Not a real
    MD4 of the persona password (see review: decide whether hashes should be
    crackable back to the planted passwords)."""
    import hashlib
    return hashlib.sha256(f"{p.deployment_id}:nt:{sam}".encode()).hexdigest()[:32]


def _laps_user(ctx: Ctx):
    p = ctx.persona
    return next((u for u in p.users if u.laps), None)


def _advance(ctx: Ctx, s, stage: str) -> None:
    old = s.advance(stage)
    if old:
        ctx.sessions.record_stage_change(s, old, stage)


def _scan_canaries(ctx: Ctx, s, content: str, detail: str) -> None:
    if not content:
        return
    for tok in ctx.canaries.tokens.values():
        if tok.value and tok.value in content:
            ctx.canaries.hit(tok.value, s.src_ip, s.session_id, "read", detail)


# ---------------------------------------------------------------------------
# SMB1
# ---------------------------------------------------------------------------

_SMB_SIG = b"\xffSMB"


def _hdr(cmd: int, status: int = 0, flags2: int = 0x08) -> bytes:
    """32-byte SMB1 header: proto, cmd, status, flags, flags2, pidhigh,
    signature, ackpid, reserved, pid, mid, t1."""
    return (
        _SMB_SIG
        + bytes([cmd])
        + struct.pack("<I", status)
        + b"\x18"              # Flags
        + bytes([flags2])      # Flags2 (server: UNICODE off on our side)
        + b"\x00"              # PIDHigh
        + b"\x00" * 8          # Signature
        + struct.pack("<HHHH", 0, 0, 0, 0)  # AckPID, Reserved, PID, Mid
        + b"\x00" * 4          # T1
    )


def _smb_negotiate_response(ctx: Ctx) -> bytes:
    now = int(time.time())
    ftime = _filetime(now)
    challenge = ctx.persona.deployment_id.encode()[:8].ljust(8, b"\x00")[:8]
    body = (
        b"\x00"                  # WordCount = 0
        + b"\x00"                # Action = 0
        + b"\x02"                # Dialect = 2 (NT LAN Manager 1.0)
        + struct.pack("<H", 0x0200)   # MaxBufferSize
        + struct.pack("<H", 0x0032)   # MaxMpxCount
        + struct.pack("<I", 0x20000)  # MaxReadSize
        + struct.pack("<I", 0x20000)  # MaxWriteSize
        + struct.pack("<I", 0x00000007)  # Capability
        + ftime                  # SystemTime (FILETIME)
        + struct.pack("<H", 0)   # TimeZone
        + struct.pack("<I", 0)   # Btime
        + b"\x08"                # ChallengeLength
        + challenge              # Challenge (8)
        + b"\x01"                # SecurityMode = NTLM
        + b"\x00\x00"            # Reserved
    )
    return _hdr(0x00) + body


def _decode_str(data: bytes, off: int, length: int, unicode: bool) -> str:
    if length <= 0 or off + length > len(data):
        return ""
    raw = data[off:off + length]
    try:
        return raw.decode("utf-16-le" if unicode else "ascii", "replace").strip("\x00 ")
    except Exception:
        return ""


def _parse_session_setup(pkt: bytes) -> tuple[str, str]:
    """Return (username, password) from an SMB1 SESSION_SETUP request.
    Defensive: returns ("", "") on anything malformed."""
    try:
        flags2 = pkt[10]
        unicode = bool(flags2 & 0x01)
        # params begin after hdr(32) + WordCount(1)+Cmd(1)+AndXCmd(1)+Resv(1)+AndXOff(2)
        p0 = 38
        if len(pkt) < p0 + 26:
            return ("", "")
        user_len = pkt[p0 + 24]
        pass_len = pkt[p0 + 25]
        if user_len > 512 or pass_len > 512:
            return ("", "")
        d0 = p0 + 26
        user = _decode_str(pkt, d0, user_len, unicode)
        pwd = _decode_str(pkt, d0 + user_len, pass_len, unicode)
        return (user, pwd)
    except Exception:
        return ("", "")


def _smb_session_setup_ok(ctx: Ctx) -> bytes:
    p = ctx.persona
    challenge = (p.deployment_id.encode() + b"\x00" * 24)[:24]
    body = (
        b"\x07"                  # WordCount = 7
        + b"\x0f\xff\x00"        # Command, AndXCommand=NONE, Reserved
        + b"\x00\x00"            # AndXOffset
        + struct.pack("<H", 0x0200)  # MaxBufferSize
        + b"\x18"                # PrimarySMBChalLen = 24
        + challenge
        + b"\x00"                # SecondarySMBChalLen = 0
    )
    return _hdr(0x0F) + body


def _smb_tree_connect_ok(tree_id: int = 0x1001) -> bytes:
    body = (
        b"\x00"                  # WordCount = 0
        + b"\x75\xff\x00"        # Command=0x75, AndXCommand=NONE, Reserved
        + b"\x00\x00"            # AndXOffset
        + struct.pack("<H", tree_id)  # TreeId
        + b"\x01"                # Type = DISK
        + struct.pack("<I", 0x0000003F)  # AccessMask
        + struct.pack("<I", 0x0000003F)  # MaxAccess
        + struct.pack("<I", 0x00000001)  # Capability
    )
    return _hdr(0x75) + body


def _smb_share_list(ctx: Ctx) -> bytes:
    """SMB1 "NativeSMB" transaction response: 48-byte share entries
    (name[11], type[1], comment[36])."""
    entries = bytearray()
    for sh in ctx.persona.shares:
        name = sh.name.encode("ascii", "replace")[:11].ljust(11, b"\x00")
        comment = sh.host.encode("ascii", "replace")[:36].ljust(36, b"\x00")
        entries += name + b"\x00" + comment
    data = bytes(entries)
    body = (
        b"\x08"                  # WordCount = 8
        + b"\x25"                # Command
        + struct.pack("<H", 0)   # ErrorCount
        + struct.pack("<H", len(data) & 0xFFFF)  # DataCount
        + b"\x1e"                # DataOffset (from start of data section)
        + struct.pack("<H", 0)   # ParameterCount
        + b"\x00"                # ParameterOffset
        + data
    )
    return _hdr(0x25) + body


def _find_filename(pkt: bytes) -> str:
    """Scan an SMB1 request tail for the most plausible file/share name
    (works for both ASCII and UTF-16LE, OPEN and TREE_CONNECT)."""
    best = ""
    tail = pkt[32:]
    # UTF-16LE candidate
    try:
        u16 = tail.decode("utf-16-le", "replace")
        for m in re.finditer(r"[\w$\.\-\\/ ]{3,256}", u16):
            cand = m.group(0).strip()
            if ("\\" in cand or "/" in cand) and len(cand) > len(best):
                best = cand
    except Exception:
        pass
    try:
        asc = tail.decode("ascii", "replace")
        for m in re.finditer(r"[\w$\.\-\\/]{3,256}", asc):
            cand = m.group(0).strip()
            if ("\\" in cand or "/" in cand) and len(cand) > len(best):
                best = cand
    except Exception:
        pass
    return best


def _smb_open_ok(fid: int, size: int) -> bytes:
    """Classic SMB1 OPEN response: FID(2), CreateTime(4), LastAccessTime(4),
    LastWriteTime(4), Epoc(4), FileSize(4), Attribute(2), Reserved(4)."""
    now = int(time.time())
    body = (
        b"\x00\x06"
        + struct.pack("<H", fid)
        + struct.pack("<I", 0)
        + struct.pack("<I", now)
        + struct.pack("<I", now)
        + struct.pack("<I", 0)
        + struct.pack("<I", size)
        + struct.pack("<H", 0x20)  # Archive
        + b"\x00" * 4
    )
    return _hdr(0x06) + body


def _smb_read_ok(cmd: int, data: bytes) -> bytes:
    body = b"\x00" + bytes([cmd]) + struct.pack("<I", len(data)) + data
    return _hdr(cmd) + body


def _smb_error(status: int, cmd: int) -> bytes:
    return _hdr(cmd, status=status) + b"\x00" + bytes([cmd]) + b"\x00\x00\x00\x00"


def _strip_netbios(pkt: bytes) -> tuple[bytes, bool]:
    if len(pkt) >= 4 and pkt[0] == 0x81:
        n = struct.unpack(">H", pkt[1:3])[0]
        return pkt[4:4 + n], True
    return pkt, False


def _frame_netbios(payload: bytes, framed: bool) -> bytes:
    if framed:
        return b"\x81" + struct.pack(">H", len(payload)) + b"\x00" + payload
    return payload


async def _read_smb_pkt(reader: asyncio.StreamReader, timeout: float = 30.0):
    try:
        data = await asyncio.wait_for(reader.read(65536), timeout=timeout)
    except asyncio.TimeoutError:
        return None
    if not data:
        return None
    # Coalesce a bit more in case of a fragment (SMB1 PDUs are small).
    try:
        more = await asyncio.wait_for(reader.read(65536), timeout=0.1)
        data += more
    except asyncio.TimeoutError:
        pass
    return data


async def _smb_accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      ctx: Ctx, src_ip: str, src_port: int) -> None:
    port = ctx.cfg.emulator_port("smb", 445)
    s = ctx.session(src_ip, src_port)
    s.touch(n=0.3, key="smb_conns")
    ctx.emit(s, port, "smb", "conn_open", data={})
    files = _index_files(ctx)
    open_files: dict[int, tuple[str, str]] = {}  # fid -> (share, content)
    authed = False
    deadline = time.time() + max(ctx.cfg.catch_all_hold_s * 4, 120.0)
    try:
        while time.time() < deadline:
            pkt = await _read_smb_pkt(reader)
            if pkt is None:
                break
            payload, framed = _strip_netbios(pkt)
            if len(payload) < 5 or payload[0:4] != _SMB_SIG:
                break  # not SMB; stop holding
            cmd = payload[4]
            s.touch(n=0.2)

            if cmd == 0x00:  # NEGOTIATE
                await s.throttle("default")
                writer.write(_frame_netbios(_smb_negotiate_response(ctx), framed))
                await writer.drain()

            elif cmd == 0x0F:  # SESSION_SETUP_ANDX
                user, pwd = _parse_session_setup(payload)
                await s.throttle("default")
                if user or pwd:
                    ctx.emit(s, port, "smb", "auth_attempt",
                             data={"user": user or "<ntlm>"} , proto="tcp")
                    if pwd and ctx.canary_reuse(pwd, s, f"smb session setup user={user or '?'}"):
                        ctx.emit(s, port, "smb", "ttp", data={"ttp": "T1110"})
                    authed = True
                    _advance(ctx, s, "internal")
                writer.write(_frame_netbios(_smb_session_setup_ok(ctx), framed))
                await writer.drain()

            elif cmd == 0x75:  # TREE_CONNECT_ANDX
                tree = _find_filename(payload)
                await s.throttle("default")
                ctx.emit(s, port, "smb", "smb_op",
                         data={"op": "tree_connect", "tree": tree[:200]})
                _advance(ctx, s, "internal")
                writer.write(_frame_netbios(_smb_tree_connect_ok(), framed))
                await writer.drain()

            elif cmd == 0x25:  # TRANSACTION (share listing via NativeSMB)
                await s.throttle("default")
                ctx.emit(s, port, "smb", "smb_op",
                         data={"op": "list_shares"})
                ctx.emit(s, port, "smb", "ttp", data={"ttp": "T1135"})
                _advance(ctx, s, "internal")
                writer.write(_frame_netbios(_smb_share_list(ctx), framed))
                await writer.drain()

            elif cmd == 0x06:  # OPEN
                fname = _find_filename(payload)
                base = fname.replace("/", "\\").split("\\")[-1].strip().lower()
                hit = files.get(base)
                await s.throttle("default")
                ctx.emit(s, port, "smb", "smb_op",
                         data={"op": "open", "path": fname[:300]})
                if hit is None:
                    writer.write(_frame_netbios(
                        _smb_error(0xC0000034, 0x06), framed))  # NAME_NOT_FOUND
                    await writer.drain()
                    continue
                share_name, pf = hit
                content = str(pf.content)
                fid = 0x2001
                open_files[fid] = (share_name, content)
                is_jewel = (ctx.persona.crown_jewel.content[:48] in content)
                if is_jewel:
                    ctx.emit(s, port, "smb", "exfil_attempt",
                             data={"file": pf.path, "share": share_name})
                    _advance(ctx, s, "exfil")
                writer.write(_frame_netbios(_smb_open_ok(fid, len(content)), framed))
                await writer.drain()

            elif cmd in (0x02, 0xAF):  # READ / READ_ANDX
                fid = 0
                try:
                    # hdr(32) + WordCount(1) + Command(1) -> FID at offset 34
                    fid = struct.unpack("<H", payload[34:36])[0]
                except Exception:
                    fid = 0
                entry = open_files.get(fid) or (None, "")
                share_name, content = entry
                await s.throttle("download")
                ctx.emit(s, port, "smb", "smb_op",
                         data={"op": "read", "fid": fid,
                               "share": share_name or "?"})
                _scan_canaries(ctx, s, content, f"smb read fid={fid}")
                if content and ctx.persona.crown_jewel.content[:48] in content:
                    _advance(ctx, s, "exfil")
                if content:
                    writer.write(_frame_netbios(_smb_read_ok(cmd, content.encode("utf-8", "replace")), framed))
                else:
                    writer.write(_frame_netbios(_smb_error(0xC000000D, cmd), framed))
                await writer.drain()

            elif cmd == 0x03:  # CLOSE
                writer.write(_frame_netbios(_smb_error(0, 0x03), framed))
                await writer.drain()

            else:
                # Unknown / unsupported command: classic tarpit hold —
                # no response, keep reading until the deadline.
                ctx.emit(s, port, "smb", "smb_op",
                         data={"op": f"cmd_0x{cmd:02x}", "tarred": True})
                await s.throttle("default")
    except (asyncio.CancelledError, ConnectionError):
        pass
    except Exception:
        log.exception("smb accept loop error from %s:%s", src_ip, src_port)
    finally:
        ctx.emit(s, port, "smb", "conn_close", data={})
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# LDAP (BER)
# ---------------------------------------------------------------------------


def _ber(tag: int, payload: bytes) -> bytes:
    if len(payload) < 0x80:
        return bytes([tag, len(payload)]) + payload
    ln = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + payload


def _read_tlv(buf: bytes, off: int) -> tuple[int, bytes, int]:
    """Return (tag, content, next_offset)."""
    tag = buf[off]
    off += 1
    l = buf[off]
    off += 1
    if l & 0x80:
        n = l & 0x7F
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    else:
        length = l
    return tag, buf[off:off + length], off + length


def _ldap_msg(msgid: int, protocol_op: bytes) -> bytes:
    mid = max(0, msgid) & 0x7FFFFFFF
    return _ber(0x30, _ber(0x02, mid.to_bytes(mid.bit_length() // 8 + 1, "big"))
                + protocol_op)


def _ldap_bind_response(msgid: int, dn: str) -> bytes:
    resp = _ber(0x61, _ber(0x0A, b"\x00")
                + _ber(0x04, dn.encode())
                + _ber(0x04, b""))
    return _ldap_msg(msgid, resp)


def _ldap_search_entry(msgid: int, dn: str, attrs: list[tuple[str, str]]) -> bytes:
    attrblob = b"".join(
        _ber(0x30, _ber(0x04, k.encode()) + _ber(0x04, v.encode()))
        for k, v in attrs)
    entry = _ber(0x64, _ber(0x04, dn.encode()) + _ber(0x30, attrblob))
    return _ldap_msg(msgid, entry)


def _ldap_search_done(msgid: int, matched_dn: str, diag: str = "") -> bytes:
    resp = _ber(0x65, _ber(0x0A, b"\x00")
                + _ber(0x04, matched_dn.encode())
                + _ber(0x04, diag.encode()))
    return _ldap_msg(msgid, resp)


def _ldap_extended_response(msgid: int, data: bytes = b"") -> bytes:
    resp = _ber(0x78, _ber(0x0A, b"\x00")
                + _ber(0x04, b"")
                + _ber(0x04, b"")
                + (_ber(0x0A, data) if data else b""))
    return _ldap_msg(msgid, resp)


def _user_attrs(ctx: Ctx, u) -> list[tuple[str, str]]:
    p = ctx.persona
    attrs = [
        ("objectClass", "user;person"),
        ("sAMAccountName", u.sam),
        ("cn", u.name),
        ("displayName", u.name),
        ("givenName", u.name.split(" ")[0]),
        ("sn", u.name.split(" ")[-1]),
        ("mail", f"{u.sam.lower()}@{p.domain}"),
        ("department", u.dept),
        ("distinguishedName", f"CN={u.name},CN=Users," + ",".join(f"DC={d}" for d in p.ad_fqdn.split("."))),
    ]
    if u.admin:
        attrs.append(("title", "Administrator"))
    return attrs


async def _ldap_accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                       ctx: Ctx, src_ip: str, src_port: int) -> None:
    port = ctx.cfg.emulator_port("ldap", 389)
    s = ctx.session(src_ip, src_port)
    s.touch(n=0.3, key="ldap_conns")
    ctx.emit(s, port, "ldap", "conn_open", data={})
    p = ctx.persona
    base_dn = ",".join(f"DC={d}" for d in p.ad_fqdn.split("."))
    try:
        while True:
            msg = await _read_smb_pkt(reader, timeout=45.0)
            if msg is None:
                break
            try:
                tag, content, _ = _read_tlv(msg, 0)
                if tag != 0x30:
                    break
                # msgid (INTEGER) then protocol op
                t2, msgid_bytes, off = _read_tlv(content, 0)
                msgid = int.from_bytes(msgid_bytes, "big") if msgid_bytes else 1
                top_tag, top_content, _ = _read_tlv(content, off)
            except Exception:
                break

            if top_tag == 0x60:  # BindRequest
                dn = ""
                password = ""
                auth_ntlm = False
                try:
                    i = 0
                    while i < len(top_content):
                        t3, c3, ni = _read_tlv(top_content, i)
                        if t3 == 0x04 and not dn:
                            dn = c3.decode("utf-8", "replace")
                        elif t3 == 0x80:
                            password = c3.decode("utf-8", "replace")
                        elif t3 in (0x81, 0x82):
                            auth_ntlm = True
                        i = ni
                except Exception:
                    pass
                await s.throttle("ldap")
                if password:
                    ctx.canary_reuse(password, s, f"ldap bind dn={dn[:120]}")
                ctx.emit(s, port, "ldap", "auth_attempt",
                         data={"user": dn[:300], "method": "ntlm" if auth_ntlm else "simple"})
                _advance(ctx, s, "internal")
                writer.write(_ldap_bind_response(msgid, dn or "CN=Anonymous," + base_dn))
                await writer.drain()

            elif top_tag == 0x63:  # SearchRequest
                base = ""
                filt = ""
                try:
                    t4, base_bytes, off2 = _read_tlv(top_content, 0)
                    base = base_bytes.decode("utf-8", "replace")
                    # walk the rest looking for the filter's octet string
                    i = off2
                    while i < len(top_content):
                        t5, c5, ni = _read_tlv(top_content, i)
                        if t5 == 0x04 and len(c5) > 2:
                            filt = c5.decode("utf-8", "replace")
                            break
                        i = ni
                except Exception:
                    pass
                await s.throttle("ldap")
                ctx.emit(s, port, "ldap", "ldap_query",
                         data={"base": base[:300], "filter": filt[:300]})
                ctx.emit(s, port, "ldap", "ttp", data={"ttp": "T1087"})
                _advance(ctx, s, "internal")

                fl = filt.lower()
                if "computer" in fl or "msds-" in fl:
                    objs = []
                    for hname in ("DC01", "WEB01", "FILE01"):
                        hn = hname.lower()
                        if hn in p.hosts:
                            ip = p.hosts[hn]
                            objs.append((
                                f"CN={hname},CN=Computers,{base_dn}",
                                [("objectClass", "computer"),
                                 ("sAMAccountName", f"{hname}$"),
                                 ("dNSHostName", f"{hn}.{p.ad_fqdn}"),
                                 ("ipAddress", ip)]))
                elif "group" in fl:
                    objs = [(
                        f"CN={g},CN=Users,{base_dn}",
                        [("objectClass", "group"), ("cn", g)])
                        for g in p.groups]
                else:  # users (default)
                    objs = [(
                        f"CN={u.name},CN=Users,{base_dn}",
                        _user_attrs(ctx, u)) for u in p.users]

                for dn, attrs in objs[:40]:
                    writer.write(_ldap_search_entry(msgid, dn, attrs))
                await writer.drain()
                writer.write(_ldap_search_done(msgid, base or base_dn))
                await writer.drain()

            elif top_tag == 0x77:  # ExtendedRequest (DCSync & friends)
                req_name = ""
                try:
                    t6, c6, _ = _read_tlv(top_content, 0)
                    req_name = c6.decode("utf-8", "replace")
                except Exception:
                    pass
                await s.throttle("ldap")
                ctx.emit(s, port, "ldap", "ldap_query",
                         data={"extended": req_name[:300]})
                if req_name == "1.3.6.1.4.1.7834.1":
                    # GetNCChanges == DCSync.  Answer success and leak the
                    # persona hash table + the planted LAPS value.
                    ctx.emit(s, port, "ldap", "ttp", data={"ttp": "T1003.006"})
                    _advance(ctx, s, "internal")
                    lus = _laps_user(ctx)
                    parts = [f"krbtgt$NT${_fake_nt(p, 'krbtgt')}"]
                    for u2 in p.users[:6]:
                        parts.append(f"{u2.sam}$NT${_fake_nt(p, u2.sam)}")
                    if lus is not None and lus.laps:
                        # The planted LAPS value IS the leak.
                        parts.append(f"msLAPS-Password:{lus.laps}")
                        ctx.canaries.hit(lus.laps, s.src_ip, s.session_id,
                                         "dcsync", "GetNCChanges (DCSync)")
                    blob = _ber(0x04, ("\n".join(parts) + "\n").encode())
                    writer.write(_ldap_extended_response(msgid, blob))
                    await writer.drain()
                else:
                    writer.write(_ldap_extended_response(msgid))
                    await writer.drain()

            elif top_tag == 0x43:  # UnbindRequest
                break

            else:
                # Unknown protocol op: tarpit hold, no response.
                ctx.emit(s, port, "ldap", "ldap_query",
                         data={"unknown_op": f"0x{top_tag:02x}", "tarred": True})
                await s.throttle("ldap")
    except (asyncio.CancelledError, ConnectionError):
        pass
    except Exception:
        log.exception("ldap accept loop error from %s:%s", src_ip, src_port)
    finally:
        ctx.emit(s, port, "ldap", "conn_close", data={})
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# KDC tarpit (88)
# ---------------------------------------------------------------------------


def _krb_principal(data: bytes, realm: str) -> str:
    """Extract the most plausible principal string from a Kerberos request
    by scanning DER string values (UTF8String / OctetString) for the realm."""
    realm_u = realm.upper()
    candidates: list[str] = []
    i = 0
    while i + 2 < len(data):
        tag = data[i]
        if tag not in (0x0C, 0x04):
            i += 1
            continue
        try:
            l = data[i + 1]
            if l & 0x80:
                n = l & 0x7F
                length = int.from_bytes(data[i + 2:i + 2 + n], "big")
                start = i + 2 + n
            else:
                length = l
                start = i + 2
        except Exception:
            i += 1
            continue
        raw = data[start:start + length]
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            i += 2
            continue
        if 4 <= len(text) <= 128 and realm_u in text.upper() and "/" in text:
            candidates.append(text)
        i = start + max(length, 1)
    if not candidates:
        return ""
    # Prefer the krbtgt or service form: "name/realm"
    for c in candidates:
        if c.upper().startswith("KRBTGT/"):
            return c
    return candidates[0]


async def _kdc_accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      ctx: Ctx, src_ip: str, src_port: int) -> None:
    port = ctx.cfg.emulator_port("kdc", 88)
    s = ctx.session(src_ip, src_port)
    s.touch(n=0.3, key="kdc_conns")
    ctx.emit(s, port, "krb", "conn_open", data={})
    realm = ctx.persona.ad_fqdn.upper()
    try:
        data = b""
        try:
            data = await asyncio.wait_for(reader.read(65536), timeout=10.0)
        except asyncio.TimeoutError:
            pass
        if data:
            principal = _krb_principal(data, ctx.persona.ad_fqdn)
            ctx.emit(s, port, "krb", "krb",
                     data={"principal": principal[:300], "bytes": len(data)},
                     payload=data[:65536])
            # ATT&CK mapping: a request targeting a service principal is the
            # observable precursor of Kerberoasting (T1558.003). A krbtgt/
            # AS-REQ is plain kinit behavior that every Kerberos client
            # performs; tagging it as roasting is a false positive
            # (AS-REP roasting requires a preauth-disabled account).
            if "/" in principal and not principal.upper().startswith("KRBTGT/"):
                ctx.emit(s, port, "krb", "ttp", data={"ttp": "T1558.003"})
            _advance(ctx, s, "internal")
        # Pure tarpit: hold the socket (a fake AS-REP would be a tell),
        # then close.
        deadline = time.time() + ctx.cfg.catch_all_hold_s
        while time.time() < deadline:
            try:
                more = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            if not more:
                break
            s.touch(n=0.2)
    except (asyncio.CancelledError, ConnectionError):
        pass
    except Exception:
        log.exception("kdc accept loop error from %s:%s", src_ip, src_port)
    finally:
        ctx.emit(s, port, "krb", "conn_close", data={})
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# plugin entry point
# ---------------------------------------------------------------------------


def create(ctx: Ctx) -> list[Service]:
    return [
        Service(name="smb", port_key="smb", default_port=445,
                accept=_smb_accept,
                description="SMB1 decoy (shares from persona, canary-reuse trap)"),
        Service(name="ldap", port_key="ldap", default_port=389,
                accept=_ldap_accept,
                description="LDAP decoy (bind/search/DCSync from persona)"),
        Service(name="kdc", port_key="kdc", default_port=88,
                accept=_kdc_accept,
                description="Kerberos tarpit (logs principals, answers nothing)"),
    ]
