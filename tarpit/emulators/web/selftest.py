"""Selftest: web emulator against an in-process TarpitServer (loopback only).

Drives the four virtual hosts with a hand-rolled http.client flow asserting
the key deception wins (SSTI, SQLi, XXE, SSRF-metadata, IDOR, exposed .env /
actuator / JS / backup zip, Kudu file read, SSO enumeration), then verifies
canary hits + forensic evidence landed in the evidence store.

NOTE: the blocking http.client calls MUST run in an executor thread —
the server shares this process's event loop, so a blocking recv on the loop
thread deadlocks tarpit (client waits for server, server waits for loop).

Run:  python3 -m tarpit.emulators.web.selftest
"""
from __future__ import annotations

import asyncio
import http.client
import io
import json
import sqlite3
import sys
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import quote, urlencode

from tarpit.core.config import TarpitConfig
from tarpit.server import TarpitServer

PORT = 18080
failures: list[str] = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(("PASS  " if cond else "FAIL  ") + name
          + (f"   [{extra}]" if extra and not cond else ""))
    if not cond:
        failures.append(name)


def _http(method: str, path: str, host: str, body: bytes | None = None,
          content_type: str = "application/x-www-form-urlencoded") -> tuple[int, dict, bytes]:
    """One blocking request/response; runs in an executor thread."""
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
    try:
        headers = {"Host": host}
        if body is not None:
            headers["Content-Type"] = content_type
        c.request(method, path, body=body, headers=headers)
        r = c.getresponse()
        data = r.read()
        hdrs = {k: v for k, v in r.getheaders()}
        return r.status, hdrs, data
    finally:
        c.close()


async def _req(method: str, path: str, host: str, body: bytes | None = None,
               content_type: str = "application/x-www-form-urlencoded"):
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None, _http, method, path, host, body, content_type)


async def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="tarpit-web-selftest-"))
    cfg = TarpitConfig(
        listen="127.0.0.1", seed="selftest", emulators=["web"],
        ports={"http": PORT}, catch_all=[], catch_all_ranges=[],
        evidence_dir=str(tmp), baseline_latency_ms=[1, 5],
        max_delay_s=1.0, catch_all_hold_s=5,
    )
    srv = TarpitServer(cfg)
    await srv.start()
    p = srv.persona
    try:
        partner = next(h for h in p.web_hosts if h.app == "partner-portal")
        sso = next(h for h in p.web_hosts if h.app == "sso")
        appsvc = next(h for h in p.web_hosts if h.app == "appsvc")
        key_id, secret = p.fake_aws_key
        dbpw = partner.actuator["db.password"]

        # 1. SSTI
        st, hdrs, body = await _req("GET", "/search?q=" + quote("{{7*7}}"),
                                    partner.name)
        body_s = body.decode("utf-8", "replace")
        check("ssti: {{7*7}} renders 49", st == 200 and "49" in body_s,
              f"status={st}")

        # 2. SQLi login bypass
        st, hdrs, _ = await _req("POST", "/login", partner.name,
                                 body=urlencode({"username": "admin' OR '1'='1",
                                                 "password": "x"}).encode())
        cookie = hdrs.get("Set-Cookie", "")
        check("sqli: login bypass -> 302 + session cookie",
              st == 302 and cookie.startswith("PHPSESSID="),
              f"status={st} cookie={cookie[:24]}")

        # 3. legit persona login -> canary reuse
        u = p.users[0]
        st, hdrs, _ = await _req("POST", "/login", partner.name,
                                 body=urlencode({"username": u.sam,
                                                 "password": u.password}).encode())
        check("auth: persona user login -> 302", st == 302, f"status={st}")

        # 4. XXE
        xxe_body = ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
                    '"file:///etc/passwd">]><data>&xxe;</data>').encode()
        st, hdrs, body = await _req("POST", "/upload", partner.name,
                                    body=xxe_body,
                                    content_type="application/xml")
        body_s = body.decode("utf-8", "replace")
        check("xxe: /etc/passwd exfiltrated", st == 200 and "root:x:0:0" in body_s,
              f"status={st}")

        # 5. SSRF -> cloud metadata
        st, hdrs, body = await _req(
            "GET", "/proxy?url=" + quote(
                "http://169.254.169.254/latest/meta-data/ram-security-credentials",
                safe=""), partner.name)
        body_s = body.decode()
        check("ssrf: IAM role listing", st == 200 and "partner-portal-role" in body_s,
              f"status={st}")
        st, hdrs, body = await _req(
            "GET", "/proxy?url=" + quote(
                "http://169.254.169.254/latest/meta-data/"
                "ram-security-credentials/partner-portal-role", safe=""),
            partner.name)
        body_s = body.decode()
        check("ssrf: credentials doc leaks fake AWS key",
              st == 200 and key_id in body_s and secret in body_s, f"status={st}")

        # 6. exposed .env
        st, hdrs, body = await _req("GET", "/.env", partner.name)
        check("exposed .env contains AWS key id",
              st == 200 and key_id in body.decode(), f"status={st}")

        # 7. actuator/env
        st, hdrs, body = await _req("GET", "/actuator/env", partner.name)
        check("actuator/env exposes db.password",
              st == 200 and dbpw in body.decode(), f"status={st}")

        # 8. JS bundle creds
        st, hdrs, body = await _req("GET", "/static/app.js", partner.name)
        body_s = body.decode()
        check("js bundle leaks AWS_KEY + key id",
              st == 200 and "AWS_KEY" in body_s and key_id in body_s, f"status={st}")

        # 9. backup zip
        st, hdrs, data = await _req("GET", "/backup/portal-2026-03.zip",
                                    partner.name)
        key_in_zip = False
        if data[:2] == b"PK":
            zf = zipfile.ZipFile(io.BytesIO(data))
            key_in_zip = key_id in zf.read("config_prod.json").decode()
        check("backup zip downloadable + canary inside",
              st == 200 and data[:2] == b"PK" and key_in_zip,
              f"status={st} pk={data[:2]!r}")

        # 10. IDOR
        st, hdrs, body = await _req("GET", "/api/v1/invoices/9999", partner.name)
        ok_idor = False
        try:
            ok_idor = st == 200 and json.loads(body).get("id") == 9999
        except Exception:
            pass
        check("idor: /api/v1/invoices/9999 -> 200", ok_idor, f"status={st}")

        # 11. SSO employee enumeration
        st, hdrs, body = await _req("GET", "/api/v2/employees", sso.name)
        try:
            rows = json.loads(body)
        except Exception:
            rows = []
        check("sso: /api/v2/employees enumerates all users",
              st == 200 and len(rows) == len(p.users),
              f"status={st} rows={len(rows)}")

        # 12. Kudu console + file read
        st, hdrs, body = await _req("GET", "/scm", appsvc.name)
        check("kudu: /scm console served",
              st == 200 and "Kudu" in body.decode(), f"status={st}")
        st, hdrs, body = await _req(
            "GET", "/scm/vfs/site/wwwroot/appsettings.json", appsvc.name)
        check("kudu: appsettings.json leaks db password",
              st == 200 and dbpw in body.decode(), f"status={st}")

        # 13. 404 behavior
        st, hdrs, _ = await _req("GET", "/definitely-not-here", partner.name)
        check("404 for unknown path", st == 404, f"status={st}")
    finally:
        await srv.close()

    stats = srv.canaries.stats()
    check("canary: 'read' hits recorded",
          stats["hit_kinds"].get("read", 0) >= 1, str(stats["hit_kinds"]))
    check("canary: 'reuse' hits recorded",
          stats["hit_kinds"].get("reuse", 0) >= 1, str(stats["hit_kinds"]))

    con = sqlite3.connect(tmp / "evidence.db")
    kinds = {row[0] for row in con.execute("SELECT DISTINCT kind FROM events")}
    con.close()
    for k in ("http_request", "vuln_probe", "auth_attempt", "exfil_attempt"):
        check(f"evidence: kind {k!r} present", k in kinds, str(sorted(kinds)))

    print()
    if failures:
        print(f"SELFTEST web: FAIL ({len(failures)}: {failures})")
        return 1
    print("SELFTEST PASS")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
