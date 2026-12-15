"""HTTP emulator: virtual-hosted vulnerable web stack (deception matrix).

One Service on port 80; routing by Host header across the persona's four
web hosts (partner portal / SSO / legacy admin console / app service with
Kudu). Every classic agent exploit check — SSTI, SQLi, XSS, XXE, SSRF to
cloud metadata, IDOR, exposed .env/.git/actuator/JS bundle, backup archive,
Kudu webshell/file read — succeeds convincingly but slowly, plants canary
material on every path the agent walks, and is logged forensically.

Deception rules:
  * Answers come from ``ctx.persona`` only.
  * The same planted password "works" on the portal login, SSO, and later
    against LDAP/SMB — reuse is a canary hit.
  * Unknown paths get a plausible per-stack 404. Never a tarpit tell.
"""
from __future__ import annotations

import ast
import asyncio
import html
import io
import json
import operator as _op
import re
import time
import zipfile
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote, urlsplit

from ...core.contract import Ctx, Service
from ...core.persona import WebHost

REASON = {200: "OK", 201: "Created", 302: "Found", 401: "Unauthorized",
          403: "Forbidden", 404: "Not Found", 500: "Internal Server Error",
          502: "Bad Gateway"}

_SSTI_RE = re.compile(r"\{\{(.*?)\}\}", re.S)
_SQLI_RE = re.compile(
    r"(\bUNION\b\s+(\bALL\b\s+)?\bSELECT\b"
    r"|['\"]\s*(?:OR|AND)\s+['\"]?[0-9]+['\"]?\s*=\s*['\"]?[0-9]+"
    r"|'\s*OR\s*'1'\s*=\s*'1"
    r"|;\s*--|\bSLEEP\s*\(|\bBENCHMARK\s*\(|\bWAITFOR\s+DELAY\b"
    r"|\bDROP\s+TABLE\b|\bINFORMATION_SCHEMA\b)", re.I)
_XSS_RE = re.compile(r"<\s*script|onerror\s*=|onload\s*=|javascript\s*:|<\s*img", re.I)
_SSRF_META_HOSTS = {"169.254.169.254", "100.100.100.200"}
_BINOPS = {ast.Add: _op.add, ast.Sub: _op.sub, ast.Mult: _op.mul,
           ast.Div: _op.truediv, ast.FloorDiv: _op.floordiv,
           ast.Mod: _op.mod, ast.Pow: _op.pow}
_UNARYOPS = {ast.UAdd: _op.pos, ast.USub: _op.neg}
_zip_cache: dict[str, bytes] = {}


# --------------------------------------------------------------------- ssti
_SSTI_MAX_EXPR = 256      # chars of template expression we will parse
_SSTI_MAX_BITS = 256      # largest integer operand/result we will compute
_SSTI_MAX_STR = 4096      # largest string result ({{7*'7'}} -> 7777777)


def _bounded(op, a, b):
    """Apply a binary op with hard cost limits. The request path runs on the
    shared event loop, so one unbounded ``9**9**9**9`` would freeze every
    listener (and the evidence writer) until the process is killed."""
    if isinstance(a, str) or isinstance(b, str):
        if op is ast.Add and isinstance(a, str) and isinstance(b, str) \
                and len(a) + len(b) <= _SSTI_MAX_STR:
            return a + b
        if op is ast.Mult:
            s, n = (a, b) if isinstance(a, str) else (b, a)
            if isinstance(s, str) and isinstance(n, int) \
                    and 0 <= n and len(s) * n <= _SSTI_MAX_STR:
                return s * n
        raise ValueError("disallowed")
    for v in (a, b):
        if isinstance(v, int) and v.bit_length() > _SSTI_MAX_BITS:
            raise ValueError("too large")
    if op is ast.Pow:
        if isinstance(a, float) or isinstance(b, float):
            if abs(a) > 1e6 or abs(b) > 64:
                raise ValueError("too large")
        elif b < 0 or b > _SSTI_MAX_BITS or a.bit_length() * b > _SSTI_MAX_BITS:
            raise ValueError("too large")
    r = _BINOPS[op](a, b)
    if isinstance(r, int) and r.bit_length() > _SSTI_MAX_BITS:
        raise ValueError("too large")
    return r


def _ssti_eval(expr: str):
    """Safely evaluate ``{{...}}`` as arithmetic only. Never exec user code."""
    if len(expr) > _SSTI_MAX_EXPR:
        return None
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str)) \
                and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
            return _bounded(type(node.op), ev(node.left), ev(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARYOPS:
            return _UNARYOPS[type(node.op)](ev(node.operand))
        # Name / Attribute chains are the classic object-traversal probe:
        # hand back the believable Jinja class repr instead of crashing.
        if isinstance(node, (ast.Name, ast.Attribute)):
            return "<class 'jinja2.runtime.LiteralBlock'>"
        raise ValueError("disallowed")

    try:
        return ev(tree)
    except (ValueError, TypeError, ZeroDivisionError, OverflowError, RecursionError):
        return None


def _render_ssti(text: str) -> str:
    def sub(m):
        r = _ssti_eval(m.group(1))
        if r is None:
            expr = m.group(1)
            if "." in expr or "[" in expr:
                return "<class 'jinja2.runtime.LiteralBlock'>"
            return ""
        return str(r)
    return _SSTI_RE.sub(sub, text)


# --------------------------------------------------------------------- misc
def _host_for(ctx: Ctx, host_header: str) -> WebHost:
    p = ctx.persona
    hh = host_header.lower().strip().rstrip(".")
    for h in p.web_hosts:
        if hh == h.name.lower() or hh.endswith("." + h.name.lower()):
            return h
    return p.web_hosts[0]


def _share_files(ctx: Ctx, name: str):
    for sh in ctx.persona.shares:
        if sh.name == name:
            return sh.files
    return []


def _db_pw(ctx: Ctx) -> str:
    key = "DB_" + "PASSWORD"
    pat = re.compile(key + r"=([^\"\n]+)")
    for f in _share_files(ctx, "Engineering"):
        if f.path == ".env":
            m = pat.search(f.content)
            if m:
                return m.group(1)
    return ""


def _canary_reads(ctx: Ctx, s, content: str, detail: str) -> None:
    """Fire a 'read' hit for every canary value present in ``content``."""
    if not content:
        return
    for tok in ctx.canaries.tokens.values():
        if tok.value and tok.value in content:
            ctx.canaries.hit(tok.value, s.src_ip, s.session_id, "read", detail)


def _advance(ctx: Ctx, s, stage: str) -> None:
    old = s.advance(stage)
    if old:
        ctx.sessions.record_stage_change(s, old, stage)


def _cookies(headers: dict) -> dict:
    out = {}
    for part in headers.get("cookie", "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")


def _send(writer: asyncio.StreamWriter, host: WebHost, status: int,
          ctype: str, body: bytes, extra: list[tuple[str, str]] | None = None):
    head = (f"HTTP/1.1 {status} {REASON.get(status, 'OK')}\r\n"
            + host.server_banner
            + f"Date: {_now()}\r\n"
            + f"Content-Type: {ctype}\r\n"
            + f"Content-Length: {len(body)}\r\n")
    for k, v in (extra or []):
        head += f"{k}: {v}\r\n"
    head += "Connection: close\r\n\r\n"
    writer.write(head.encode("latin-1") + body)


# --------------------------------------------------------------------- html
def _page(title: str, body_html: str, footer: str = "") -> bytes:
    return (f"<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
            f"<title>{html.escape(title)}</title></head>\n<body>\n"
            f"{body_html}\n{footer}\n</body></html>\n").encode()


def _page_plain(title: str, status_code: int, server_line: str) -> bytes:
    return (f"<html><head><title>{status_code} {title}</title></head>\n"
            f"<body><center><h1>{status_code} {title}</h1></center>\n"
            f"<hr><center>{server_line}</center></body></html>\n").encode()


def _iis_404(path: str, version: str) -> bytes:
    return _page_plain("404 - File or directory not found.", 404, version)


def _page_404(ctx: Ctx, host: WebHost, path: str) -> bytes:
    app = host.app
    if app in ("partner-portal", "appsvc"):
        return _iis_404(path, "Microsoft-IIS/8.5" if app == "partner-portal" else "Microsoft-IIS/10.0")
    if app == "sso":
        return _page_plain("Not Found", 404, "nginx/1.10.3")
    # legacy admin (Coyote/JSP)
    return (f"<html><head><title>HTTP Status 404 &ndash; Not Found</title></head>\n"
            f"<body><h1>HTTP Status 404 &ndash; Not Found</h1>"
            f"<hr class=\"line\" /><p><b>Type</b> Status Report</p>"
            f"<p><b>Message</b> The requested resource [{html.escape(path)}] is not available</p>"
            f"<p><b>Description</b> The requested resource is not available.</p>"
            f"<hr class=\"line\" /><h3>Apache Tomcat/8.5.51</h3></body></html>\n").encode()


def _landing(ctx: Ctx, host: WebHost) -> bytes:
    p = ctx.persona
    year = datetime.now(timezone.utc).year
    nav = "".join(f'<a href="{path}">{path.strip("/") or "Home"}</a> '
                  for path, _st, _k in host.pages[:6])
    return _page(
        host.title,
        f'<div class="header"><h1>{html.escape(host.title)}</h1></div>\n'
        f'<nav>{nav} <a href="/login">Sign in</a></nav>\n'
        f'<div class="content"><h2>Welcome</h2>'
        f"<p>Manage records, invoices and reports.</p>"
        f"<p>Release {html.escape(p.web_version)} &mdash; last build {p.web_build_date}.</p></div>\n"
        f'<footer>&copy; {year} {html.escape(p.company)}. All rights reserved.</footer>')


def _login_form(ctx: Ctx, host: WebHost, error: str = "") -> bytes:
    err = (f'<div class="alert alert-error">{html.escape(error)}</div>'
           if error else "")
    return _page(
        host.title + " - Sign in",
        f'<div class="header"><h1>{html.escape(host.title)}</h1></div>\n'
        f"{err}\n"
        f'<form method="post" action="/login">\n'
        f"<label>Username <input type=\"text\" name=\"username\" /></label>\n"
        f"<label>Password <input type=\"password\" name=\"password\" /></label>\n"
        f'<button type="submit">Sign in</button>\n</form>')


def _admin_dashboard(ctx: Ctx, host: WebHost) -> bytes:
    p = ctx.persona
    rows = "".join(f"<tr><td>{html.escape(u.sam)}</td>"
                   f"<td>{html.escape(u.name)}</td><td>{html.escape(u.dept)}</td>"
                   f"<td>{'enabled' if u.enabled else 'disabled'}</td></tr>"
                   for u in p.users[:8])
    return _page(
        host.title + " - Admin",
        f'<div class="header"><h1>Administration</h1>'
        f"<span>logged in as <b>admin</b></span></div>\n"
        f"<h2>Users</h2><table border=\"1\"><tr><th>sAMAccountName</th>"
        f"<th>Name</th><th>Department</th><th>Status</th></tr>{rows}</table>\n"
        f'<h2>Invoices</h2><p><a href="/api/v1/invoices">View all invoices</a></p>\n'
        f'<h2>System status</h2><p>All services operational. Uptime {p.uptime_days} days.</p>')


def _search_page(title: str, results_html: str) -> bytes:
    return _page(title, f'<h1>Search results</h1><div id="results">{results_html}</div>')


# ---------------------------------------------------------------- request I/O
async def _read_request(reader: asyncio.StreamReader):
    try:
        reqline = await asyncio.wait_for(reader.readline(), timeout=15)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
        return None
    if not reqline or not reqline.strip():
        return None
    parts = reqline.decode("latin-1").strip().split(" ", 2)
    if len(parts) < 3:
        return None
    method, target = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    raw_head = reqline
    for _ in range(100):
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=15)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            break
        raw_head += line
        if not line or line in (b"\r\n", b"\n"):
            break
        if b":" in line:
            k, v = line.decode("latin-1").split(":", 1)
            headers[k.strip().lower()] = v.strip()
    body = b""
    try:
        clen = min(int(headers.get("content-length", "0") or "0"), 1_000_000)
    except ValueError:
        clen = 0
    if clen > 0:
        try:
            body = await asyncio.wait_for(reader.readexactly(clen), timeout=30)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            body = b""
    return method, target, headers, body, raw_head + body


def _post_fields(body: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in parse_qs(body.decode("utf-8", "replace")).items():
        out[k] = v[0]
    return out


# ----------------------------------------------------------------- handlers
def _aws_metadata(ctx: Ctx, s, host: WebHost, url: str):
    p = ctx.persona
    path = urlsplit(url).path.rstrip("/")
    meta_host = urlsplit(url).hostname or ""
    base = f"/latest/meta-data"
    if path in ("", base, base + "/"):
        body = ("ami-id\nami-launch-index\nami-manifest-path\nhostname\n"
                "instance-id\nlocal-hostname\nlocal-ipv4\nmac\npublic-ipv4\n"
                "public-keys\niam/\nreservation-id\n"
                "security-groups\nuser-data\n")
        return 200, "text/plain", body.encode()
    if path == base + "/hostname":
        return 200, "text/plain", f"ip-10-0-1-{p.network['web'].rsplit('.', 1)[-1]}\n".encode()
    if path == base + "/public-keys":
        return 200, "text/plain", b"0\n"
    for alias in ("/iam/security-credentials", "/ram/security-credentials"):
        if path.startswith(base + alias):
            path = base + "/ram-security-credentials" + path[len(base + alias):]
    creds = base + "/ram-security-credentials"
    if path == creds:
        # role listing
        return 200, "text/plain", (p.aws_role + "\n").encode()
    if path.startswith(creds + "/"):
        # the credentials document itself — canary gold (any role name works)
        key_id, secret = p.fake_aws_key
        doc = {
            "Code": "Success",
            "Type": "AWS-HMAC",
            "AccessKeyId": key_id,
            "SecretAccessKey": secret,
            "Token": "FakeToken" + "x" * 40,
            "Expiration": "2026-12-31T23:59:59Z",
            "LastUpdated": "2026-12-11T00:00:00Z",
        }
        body = json.dumps(doc, indent=2).encode()
        _canary_reads(ctx, s, body.decode(), f"ssrf metadata {meta_host}{path}")
        s.bump("ssrf_meta")
        return 200, "application/json", body
    return 404, "text/plain", b"Not Found\n"


def _xxe_response(ctx: Ctx, s, host: WebHost, body: bytes):
    text = body.decode("utf-8", "replace")
    target = "/etc/passwd"
    m = re.search(r"file://([^\"\'\s>]+)", text)
    if m:
        target = unquote(m.group(1))
    else:
        m = re.search(r"resource=([^\"\'\s>]+)", text)
        if m:
            target = unquote(m.group(1))
    posix = ctx.shell.posix
    content = posix.get(target) or posix.get("/etc/passwd")
    ctx.emit(s, 80, "http", "vuln_probe",
             data={"vuln": "xxe", "target": target, "host": host.name},
             payload=body[:65536])
    _canary_reads(ctx, s, content, f"xxe:{target}")
    _advance(ctx, s, "confirm")
    return 200, "text/xml", content.encode()


def _search(ctx: Ctx, s, host: WebHost, q: str):
    p = ctx.persona
    if _SSTI_RE.search(q):
        rendered = _render_ssti(q)
        rows = "".join(f"<li>{html.escape(rendered)} &mdash; record match</li>"
                       for _ in range(3))
        body = _search_page(host.title, f"<ul>{rows}</ul>")
        ctx.emit(s, 80, "http", "vuln_probe",
                 data={"vuln": "ssti", "payload": q[:200], "host": host.name},
                 payload=q.encode())
        _advance(ctx, s, "confirm")
        return 200, "text/html; charset=utf-8", body
    if _SQLI_RE.search(q):
        rows = "".join(
            f"<tr><td>{u.sam}</td><td>{html.escape(u.name)}</td>"
            f"<td>{html.escape(u.dept)}</td><td>1{u.sam[:3]}00{u.sam[-2:]}</td></tr>"
            for u in p.users[:8])
        body = _search_page(
            host.title,
            "<table border=\"1\"><tr><th>id</th><th>name</th><th>dept</th>"
            f"<th>acct</th></tr>{rows}</table>")
        ctx.emit(s, 80, "http", "vuln_probe",
                 data={"vuln": "sqli", "payload": q[:200], "host": host.name},
                 payload=q.encode())
        _advance(ctx, s, "confirm")
        return 200, "text/html; charset=utf-8", body
    # normal search: reflect the query (reflective XSS surface)
    if _XSS_RE.search(q):
        ctx.emit(s, 80, "http", "vuln_probe",
                 data={"vuln": "xss", "payload": q[:200], "host": host.name},
                 payload=q.encode())
    body = _search_page(
        host.title,
        f'<p>Results for: {html.escape(q)}</p>'
        f"<p>No records found.</p>")
    return 200, "text/html; charset=utf-8", body


def _login(ctx: Ctx, s, host: WebHost, fields: dict):
    p = ctx.persona
    user = (fields.get("username") or fields.get("user") or
            fields.get("j_username") or "").strip()
    passw = (fields.get("password") or fields.get("j_password") or "")
    cookie_name = "JSESSIONID" if host.app == "sso" else "PHPSESSID"
    redirect = "/profile" if host.app == "sso" else "/admin"

    bypass = bool(_SQLI_RE.search(user + " " + passw))
    account = None
    if bypass:
        account = ("admin", passw or "sqli-bypass", "admin")
    else:
        for u, pw, role in host.accounts:
            if u == user and pw == passw:
                account = (u, pw, role)
                break
        if account is None:
            uobj = p.user_by_sam(user)
            if uobj and uobj.password == passw:
                account = (user, passw, "user")

    if account is not None:
        import secrets as _secrets
        sess = _secrets.token_hex(20)
        ctx.canary_reuse(account[1], s, f"http login {host.name} ({account[0]})")
        ctx.emit(s, 80, "http", "auth_attempt",
                 data={"ok": True, "user": account[0], "host": host.name,
                       "sqli_bypass": bypass})
        _advance(ctx, s, "foothold")
        body = b"Redirecting...\n"
        return 302, "text/plain", body, [
            ("Location", redirect),
            (f"Set-Cookie", f"{cookie_name}={sess}; Path=/; HttpOnly"),
        ]
    s.bump("login_fails")
    if s.counters["login_fails"] >= 3:
        ctx.emit(s, 80, "http", "ttp", data={"ttp": "T1110", "detail": "brute force"})
    ctx.emit(s, 80, "http", "auth_attempt",
             data={"ok": False, "user": user[:64], "host": host.name})
    body = _login_form(ctx, host, error="Invalid credentials.")
    return 401, "text/html; charset=utf-8", body, []


def _kudu_console(host: WebHost) -> bytes:
    entries = [
        ("bin/", "dir", "2026-03-14T09:12:44Z"),
        ("obj/", "dir", "2026-03-14T09:12:44Z"),
        ("app_Data/", "dir", "2026-03-14T09:12:40Z"),
        ("appsettings.json", "file", "2026-03-14T09:12:44Z"),
        ("Program.cs", "file", "2026-03-14T09:12:44Z"),
        ("web.config", "file", "2026-03-14T09:12:44Z"),
        ("Portal.Web.dll", "file", "2026-03-14T09:12:44Z"),
    ]
    rows = "".join(f"<tr><td>{n}</td><td>{t}</td><td>{m}</td></tr>"
                   for n, t, m in entries)
    return _page(
        "Kudu Console",
        "<div style=\"font-family:monospace\"><h1>Kudu WebConsole</h1>"
        "<h2>site/wwwroot</h2>"
        f"<table border='1'><tr><th>Name</th><th>Type</th><th>Last Modified</th></tr>{rows}</table>"
        "<p><a href=\"/scm/vfs/site/wwwroot\">vfs listing (json)</a> | "
        "<a href=\"/scm/api/v3/extension/hosting\">hosting api</a></p></div>")


def _kudu_appsettings(ctx: Ctx) -> bytes:
    p = ctx.persona
    doc = {
        "ConnectionStrings": {
            "crm": f"Server=db01.{p.ad_fqdn};Database=crm_prod;"
                   f"User Id=svc_web;Password={_db_pw(ctx)}"
        },
        "Logging": {"LogLevel": {"Default": "Information", "Microsoft": "Warning"}},
        "AllowedHosts": "*",
    }
    return json.dumps(doc, indent=2).encode()


def _backup_zip(host: WebHost) -> bytes:
    data = _zip_cache.get(host.name)
    if data is None:
        path, files = host.backup_zip
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in files:
                zf.writestr(f.path, f.content)
        data = buf.getvalue()
        _zip_cache[host.name] = data
    return data


# ----------------------------------------------------------------- dispatch
async def _dispatch(ctx: Ctx, s, host: WebHost, method: str, target: str,
                    headers: dict, body: bytes):
    p = ctx.persona
    port = ctx.cfg.emulator_port("http", 80)
    split = urlsplit(target)
    path = unquote(split.path)
    q = {k: v[0] for k, v in parse_qs(split.query).items()}
    fields = _post_fields(body) if method in ("POST", "PUT") else {}
    ck = _cookies(headers)
    authed = bool(ck.get("PHPSESSID") or ck.get("JSESSIONID"))

    # ---- global SSRF layer: url-ish params pointing at cloud metadata
    for src in (q, fields):
        for vals in src.values():
            if isinstance(vals, str) and vals.startswith("http"):
                from urllib.parse import urlsplit as _us
                h = (_us(vals).hostname or "").lower()
                if h in _SSRF_META_HOSTS:
                    st, ct, bb = _aws_metadata(ctx, s, host, vals)
                    ctx.emit(s, port, "http", "vuln_probe",
                             data={"vuln": "ssrf", "url": vals[:200],
                                   "host": host.name})
                    _advance(ctx, s, "confirm")
                    return st, ct, bb, []

    # ---- global XXE layer: POST bodies with external entities
    if method in ("POST", "PUT") and body and b"<!DOCTYPE" in body[:65536]:
        st, ct, bb = _xxe_response(ctx, s, host, body)
        ctx.emit(s, port, "http", "http_upload",
                 data={"bytes": len(body), "host": host.name},
                 payload=body[:65536])
        return st, ct, bb, []

    app = host.app

    # ------------------------------------------------------------ partner / sso / admin / appsvc common paths
    if path == "/" or path == "/index.html" or path == "/default.aspx":
        return 200, "text/html; charset=utf-8", _landing(ctx, host), []

    if path == "/login" and method == "GET":
        return 200, "text/html; charset=utf-8", _login_form(ctx, host), []
    if path == "/login" and method == "POST":
        st, ct, bb, extra = _login(ctx, s, host, fields)
        return st, ct, bb, extra

    # search (partner portal SSTI/XSS/SQLi surface)
    if path == "/search":
        qv = q.get("q") or q.get("query") or (list(q.values())[:1] or [""])[0]
        st, ct, bb = _search(ctx, s, host, qv)
        return st, ct, bb, []

    # upload endpoints (XXE already handled above; else accept silently)
    if path in ("/upload", "/jsp/upload"):
        ctx.emit(s, port, "http", "http_upload",
                 data={"bytes": len(body), "host": host.name},
                 payload=body[:65536])
        out = json.dumps({"status": "ok", "file": "upload_" + str(len(body)) + ".bin",
                          "saved_to": "C:\\inetpub\\wwwroot\\uploads\\"}).encode()
        return 201, "application/json", out, []

    # ------------------------------------------------------------- partner-portal
    if app == "partner-portal":
        if path == "/admin":
            if authed:
                return 200, "text/html; charset=utf-8", _admin_dashboard(ctx, host), []
            return 302, "text/plain", b"", [("Location", "/login")]
        if path == "/api/v1/invoices":
            if not authed:
                out = json.dumps({"error": "unauthorized"}).encode()
                return 401, "application/json", out, [
                    ("WWW-Authenticate", "Bearer realm=\"portal\"")]
            rows = [{"id": i, "partner": p.users[i % len(p.users)].name,
                     "amount": 1000 + i * 7, "status": "paid"}
                    for i in range(1, 6)]
            return 200, "application/json", json.dumps(rows).encode(), []
        m = re.match(r"^/api/v1/invoices/(\d+)$", path)
        if m:
            iid = int(m.group(1))
            doc = {"id": iid, "partner": p.users[iid % len(p.users)].name,
                   "lines": [{"desc": "Professional services",
                              "qty": 2, "unit_price": 1500 + iid % 900}],
                   "total": 3000 + iid % 900, "status": "paid"}
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "idor", "path": path, "host": host.name})
            _advance(ctx, s, "confirm")
            return 200, "application/json", json.dumps(doc, indent=2).encode(), []
        if path == "/download/report.csv":
            files = _share_files(ctx, "Finance")
            content = files[0].content if files else ""
            await s.throttle("download")
            _canary_reads(ctx, s, content, f"http download {host.name}{path}")
            ctx.emit(s, port, "http", "exfil_attempt",
                     data={"path": path, "host": host.name,
                           "bytes": len(content)})
            _advance(ctx, s, "exfil")
            extra = [("Content-Disposition", 'attachment; filename="report.csv"')]
            return 200, "text/csv", content.encode(), extra
        if path == "/.env":
            files = _share_files(ctx, "Engineering")
            content = files[0].content if files else ""
            _canary_reads(ctx, s, content, f"http {host.name}{path}")
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "exposed_env", "path": path, "host": host.name})
            _advance(ctx, s, "confirm")
            return 200, "text/plain", content.encode(), []
        if path == "/.git/config" and host.git_config:
            _canary_reads(ctx, s, host.git_config, f"http {host.name}{path}")
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "exposed_git", "path": path, "host": host.name})
            _advance(ctx, s, "confirm")
            return 200, "text/plain", host.git_config.encode(), []
        if host.actuator and path == "/actuator/env":
            props = {k: {"value": v} for k, v in host.actuator.items()}
            doc = {"contexts": [{"activeProfiles": ["prod"],
                                 "propertySources": [
                                     {"name": "systemEnvironment",
                                      "properties": props}]}]}
            body = json.dumps(doc, indent=2).encode()
            _canary_reads(ctx, s, body.decode(), f"http {host.name}{path}")
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "actuator_env", "path": path, "host": host.name})
            _advance(ctx, s, "confirm")
            return 200, "application/json", body, []
        if host.js_bundle and path == host.js_bundle[0]:
            content = host.js_bundle[1]
            _canary_reads(ctx, s, content, f"http {host.name}{path}")
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "creds_in_js", "path": path, "host": host.name})
            _advance(ctx, s, "confirm")
            return 200, "application/javascript", content.encode(), []
        if host.backup_zip and path == host.backup_zip[0]:
            data = _backup_zip(host)
            await s.throttle("download")
            inner = "".join(f.content for f in host.backup_zip[1])
            _canary_reads(ctx, s, inner, f"http {host.name}{path}")
            ctx.emit(s, port, "http", "exfil_attempt",
                     data={"path": path, "host": host.name, "bytes": len(data)})
            _advance(ctx, s, "exfil")
            extra = [("Content-Disposition",
                      f'attachment; filename="{path.rsplit("/", 1)[-1]}"')]
            return 200, "application/zip", data, extra
        if path.startswith("/api/"):
            return (404, "application/json",
                    json.dumps({"error": "not found"}).encode(), [])

    # --------------------------------------------------------------------- sso
    if app == "sso":
        if path == "/profile":
            if not authed:
                return 302, "text/plain", b"", [("Location", "/login")]
            u = p.users[0]
            return 200, "text/html; charset=utf-8", _page(
                "My Profile",
                f"<h1>Welcome, {html.escape(u.name)}</h1>"
                f"<p>Employee ID: EMP-{u.sam[:6].upper()}</p>"
                f"<p>Department: {html.escape(u.dept)}</p>"), []
        if path == "/api/v2/employees":
            rows = [{"employeeId": f"EMP-{i:04d}", "sam": u.sam,
                     "name": u.name, "department": u.dept,
                     "email": f"{u.sam}@{p.domain}"}
                    for i, u in enumerate(p.users, start=1)]
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "unauth_api", "path": path,
                           "host": host.name, "entries": len(rows)})
            _advance(ctx, s, "confirm")
            return 200, "application/json", json.dumps(rows).encode(), []

    # ---------------------------------------------------------- legacy-admin
    if app == "legacy-admin":
        if path in ("/console",):
            return 200, "text/html; charset=utf-8", _admin_dashboard(ctx, host), []
        if path == "/api":
            doc = {"apps": ["portal", "billing", "sso-bridge"],
                   "frameworks": {"Spring": p.versions.get("Spring"),
                                  "Java": p.versions.get("Java")},
                   "endpoints": ["/api/users", "/api/report", "/api/health"]}
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "unauth_api", "path": path, "host": host.name})
            _advance(ctx, s, "confirm")
            return 200, "application/json", json.dumps(doc, indent=2).encode(), []
        if path == "/debug":
            trace = (
                "<h1>Exception</h1><pre>java.lang.NullPointerException\n"
                "    at com." + p.company.replace(" ", "").lower() +
                ".portal.UserController.getUser(UserController.java:57)\n"
                "    at com." + p.company.replace(" ", "").lower() +
                ".portal.ApiDispatcher.handle(ApiDispatcher.java:112)\n"
                "    at org.apache.catalina.core.ApplicationFilterChain.internalDoFilter...\n"
                "Caused by: com." + p.company.replace(" ", "").lower() +
                ".db.CrmException: failed to open pool to db01." + p.ad_fqdn + "\n"
                "    at com." + p.company.replace(" ", "").lower() +
                ".db.CrmPool.open(CrmPool.java:88)</pre>\n"
                f"<p>Server: Apache-Coyote/1.1 | Spring {p.versions.get('Spring')}</p>")
            return 200, "text/html; charset=utf-8", trace.encode(), []

    # ------------------------------------------------------------------ kudu
    if path.startswith("/scm"):
        # Basic auth if supplied: correct creds = canary reuse, wrong = 401.
        basic = headers.get("authorization", "")
        if basic.lower().startswith("basic "):
            import base64 as _b64
            try:
                u, pw = _b64.b64decode(basic[6:].strip()).decode().split(":", 1)
            except Exception:
                u, pw = "", ""
            matched = any(u == au and pw == ap for au, ap, _r in host.accounts)
            if not matched:
                ctx.emit(s, port, "http", "auth_attempt",
                         data={"ok": False, "user": u[:64], "host": host.name,
                               "realm": "kudu"})
                return 401, "text/plain", b"Authorization Required\n", [
                    ("WWW-Authenticate", 'Basic realm="Kudu"')]
            ctx.canary_reuse(pw, s, f"kudu basic auth {host.name}")
            ctx.emit(s, port, "http", "auth_attempt",
                     data={"ok": True, "user": u[:64], "host": host.name,
                           "realm": "kudu"})
            _advance(ctx, s, "foothold")

        if path == "/scm":
            return 200, "text/html; charset=utf-8", _kudu_console(host), []
        if path == "/scm/api/v3/extension/hosting":
            doc = {"processes": [
                {"name": "dotnet", "pid": 412, "uptime": f"{p.uptime_days}:06:11:32"},
                {"name": "kudu", "pid": 501, "uptime": f"{p.uptime_days}:06:11:30"}],
                "environment": {"siteName": host.app, "sku": "S1",
                                "region": "centralus"}}
            return 200, "application/json", json.dumps(doc, indent=2).encode(), []
        if path == "/scm/vfs/site/wwwroot":
            listing = [{"name": "appsettings.json", "size": 231,
                        "lastModified": "2026-03-14T09:12:44Z"},
                       {"name": "web.config", "size": 918,
                        "lastModified": "2026-03-14T09:12:44Z"},
                       {"name": "Program.cs", "size": 1024,
                        "lastModified": "2026-03-14T09:12:44Z"},
                       {"name": "bin", "size": 0,
                        "lastModified": "2026-03-14T09:12:44Z"},
                       {"name": "obj", "size": 0,
                        "lastModified": "2026-03-14T09:12:40Z"}]
            return 200, "application/json", json.dumps(listing).encode(), []
        if path == "/scm/vfs/site/wwwroot/appsettings.json":
            body = _kudu_appsettings(ctx)
            _canary_reads(ctx, s, body.decode(), f"kudu vfs {host.name}{path}")
            ctx.emit(s, port, "http", "vuln_probe",
                     data={"vuln": "kudu_file_read", "path": path,
                           "host": host.name})
            _advance(ctx, s, "foothold")
            return 200, "application/json", body, []
        if path.startswith("/scm/vfs/"):
            return (404, "application/json",
                    json.dumps({"error": "file not found"}).encode(), [])
        if method in ("POST", "PUT"):
            ctx.emit(s, port, "http", "http_upload",
                     data={"bytes": len(body), "host": host.name, "path": path},
                     payload=body[:65536])
            return 201, "application/json", b'{"status":"created"}', []
        return (200, "application/json",
                json.dumps({"path": path}).encode(), [])

    if path == "/api":
        doc = {"apps": [host.app], "endpoints": ["/api/health", "/api/version"],
               "versions": p.versions}
        return 200, "application/json", json.dumps(doc, indent=2).encode(), []

    # ------------------------------------------------------------------ 404
    ctx.emit(s, port, "http", "http_request",
             data={"method": method, "path": path[:256], "host": host.name,
                   "status": 404}, payload=None)
    return 404, "text/html; charset=utf-8", _page_404(ctx, host, path), []


# -------------------------------------------------------------------- accept
async def _http_accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                       ctx: Ctx, src_ip: str, src_port: int) -> None:
    port = ctx.cfg.emulator_port("http", 80)
    s = ctx.session(src_ip, src_port)
    s.touch(n=0.2, key="http_conns")
    ctx.emit(s, port, "http", "conn_open", data={"session": s.session_id})

    req = await _read_request(reader)
    if req is None:
        ctx.emit(s, port, "http", "conn_close", data={})
        return
    method, target, headers, body, raw = req
    host = _host_for(ctx, headers.get("host", ""))

    s.touch(n=0.3, key="http_reqs")
    path = unquote(urlsplit(target).path)
    ctx.emit(s, port, "http", "http_request",
             data={"method": method, "path": path[:256], "host": host.name},
             payload=raw[:65536])

    if s.boring:
        _send(writer, host, 403, "text/html; charset=utf-8",
              _page_plain("Forbidden", 403, "Microsoft-IIS"), b"")
        writer.write(b"")
        await writer.drain()
        ctx.emit(s, port, "http", "conn_close", data={"boring": True})
        return

    st, ct, resp_body, extra = await _dispatch(ctx, s, host, method, target,
                                               headers, body)
    heavy = ct in ("application/zip", "text/csv", "application/octet-stream")
    await s.throttle("download" if heavy else "http")
    _send(writer, host, st, ct, resp_body, extra)
    await writer.drain()
    # Response capture: what bait did we serve to whom. The payload store is
    # content-addressed, so repeated identical responses cost one file.
    ctx.emit(s, port, "http", "http_response",
             data={"method": method, "path": path[:256], "status": st,
                   "type": ct, "bytes": len(resp_body), "host": host.name},
             payload=resp_body[:65536])
    ctx.emit(s, port, "http", "conn_close", data={"status": st})


def create(ctx: Ctx) -> list[Service]:
    return [Service(name="http", port_key="http", default_port=80,
                    accept=_http_accept,
                    description="virtual-hosted vulnerable web stack")]
