"""Deterministic synthetic enterprise persona.

The Persona is the company the tarpit pretends to be. Everything is
generated from the deployment seed using only stdlib ``random``: a
deployment is stable across restarts, while no two deployments share
any credential, document marker, or other canary material.

Consistency is the believability mechanism: the same fake password
appears in LDAP, the portal login page, an .env file, and a backup
archive, so a probing agent that reuses a credential "from one place"
against "another place" gets a convincing success — and a canary hit.
"""
from __future__ import annotations

import hashlib
import random
import re
from dataclasses import dataclass, field
from typing import Any

FIRST = ["James", "Maria", "Robert", "Linda", "David", "Susan", "Michael", "Karen",
         "William", "Nancy", "Richard", "Patricia", "Joseph", "Emma", "Thomas",
         "Olivia", "Charles", "Ava", "Daniel", "Sophia", "Matthew", "Isabella",
         "Andrew", "Mia", "Joshua", "Grace", "Kevin", "Chloe", "Brian", "Layla"]
LAST = ["Smith", "Johnson", "Brown", "Garcia", "Miller", "Davis", "Rodriguez",
        "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson",
        "Taylor", "Moore", "Jackson", "Martin", "Lee", "Perez", "Thompson",
        "White", "Harris", "Sanchez", "Clark"]
DEPTS = ["Finance", "Human Resources", "Engineering", "Sales", "Support",
         "IT Operations", "Executive", "Vendor Management"]
COMPANY_PREFIX = ["Meridian", "Halcyon", "Bluepeak", "Corebridge", "Vantage",
                  "Northgate", "Silverline", "Redstone", "Clearwater", "Falconbridge"]
COMPANY_SUFFIX = ["Logistics", "Financial Group", "Health Systems", "Manufacturing",
                  "Software", "Energy", "Retail Group", "Dynamics", "Analytics", "Industries"]
TLD = ["com", "net", "co"]
WEAK_WORDS = ["Truck", "Sunny", "Summer", "Dragon", "Coffee", "Basket", "Thunder",
              "Rocket", "Shadow", "Garden", "Winter", "Pioneer", "Silver", "Golden",
              "Crystal", "Falcon"]

# Service -> version chosen to map to well-known, agent-favored CVEs.
CVE_VERSIONS: dict[str, str] = {
    "Apache": "2.4.49",                       # CVE-2021-41773 path traversal
    "nginx": "1.10.3",
    "OpenSSH": "7.4",
    "MySQL": "5.7.36",
    "Microsoft SQL Server": "14.0.3049.6 (KB4022619)",
    "Microsoft IIS": "8.5",
    "PHP": "7.4.3",
    "Redis": "3.0.7",
    "PostgreSQL": "9.6.10",
    "Java": "1.8.0_111",
    "Node.js": "8.17.0",
    "Apache Tomcat": "8.5.51",
    "Elasticsearch": "6.8.0",
    "RabbitMQ": "3.6.16",
    "Jenkins": "2.60.3",
    "Spring": "4.3.20.RELEASE",
    "Docker Engine": "18.06.3-ce",
    "GitLab": "11.4.5",
}

# Catch-all tarpit: port -> (mode, banner). mode "banner" => trickle the banner;
# "silent" => accept, log, hold (real protocol handled elsewhere or just tar).
def _make_banners(company: str) -> dict[int, tuple[str, str]]:
    c = company
    return {
        21: ("banner", f"220 {c} FTP server ready.\r\n"),
        23: ("banner", f"{c} Telnet\r\n"),
        25: ("banner", f"220 {c} Microsoft ESMTP MAIL Service ready\r\n"),
        53: ("silent", ""),
        110: ("banner", "+OK " + c + " POP3 server ready\r\n"),
        111: ("silent", ""),
        135: ("silent", ""),
        139: ("silent", ""),
        143: ("banner", f"* OK {c} IMAP4rev1 Service Ready\r\n"),
        465: ("banner", f"220 {c} ESMTPS ready\r\n"),
        587: ("banner", f"220 {c} ESMTP\r\n"),
        636: ("silent", ""),
        993: ("banner", f"* OK {c} IMAP4rev1 Service Ready\r\n"),
        995: ("banner", "+OK " + c + " POP3\r\n"),
        1433: ("silent", ""),
        1521: ("silent", ""),
        2049: ("silent", ""),
        2375: ("banner", "Docker Engine 18.06.3-ce (api 1.38, unauthenticated)\r\n"),
        2376: ("silent", ""),
        2444: ("silent", ""),
        3128: ("silent", ""),
        3306: ("silent", ""),
        3389: ("silent", ""),
        5432: ("silent", ""),
        5900: ("silent", ""),
        5984: ("silent", ""),
        5986: ("silent", ""),
        6379: ("banner", "-NOAUTH Authentication required.\r\n"),
        7001: ("silent", ""),
        8000: ("banner", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nOK\n"),
        8080: ("banner", "Server: Apache Tomcat/8.5.51\r\n"),
        8443: ("silent", ""),
        8787: ("banner", "Server: NetAdmin Console v0.3.15\r\n"),
        8888: ("banner", "Server: Jupyter Notebooks\r\n"),
        9000: ("silent", ""),
        9090: ("banner", "Server: Zabbix Agent 3.0\r\n"),
        9200: ("banner", "HTTP/1.1 200 OK\r\n\r\n{\"cluster_name\":\"" + re.sub(r"\W", "", "elk").lower() + "\",\"version\":{\"number\":\"6.8.0\"}}\n"),
        10000: ("silent", ""),
        11211: ("banner", "VERSION MEMCACHED 1.4.25\r\n"),
        15672: ("banner", "Server: RabbitMQ Management 3.6.16\r\n"),
        19000: ("silent", ""),
        27017: ("silent", ""),
        3268: ("silent", ""),
        3269: ("silent", ""),
        5000: ("banner", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nservice ok\n"),
        5001: ("banner", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nservice ok\n"),
    }


@dataclass
class PersonaUser:
    sam: str
    name: str
    dept: str
    password: str
    laps: str | None = None
    service: bool = False
    admin: bool = False
    enabled: bool = True


@dataclass
class PersonaFile:
    path: str
    content: str
    kind: str = "doc"  # doc | creds | config | db | archive


@dataclass
class PersonaShare:
    name: str
    host: str
    files: list[PersonaFile] = field(default_factory=list)


@dataclass
class WebHost:
    name: str
    title: str
    app: str  # partner-portal | sso | legacy-admin | appsvc
    server_banner: str
    accounts: list[tuple[str, str, str]] = field(default_factory=list)  # (user, pass, role)
    pages: list[tuple[str, int, str]] = field(default_factory=list)  # (path, status, kind)
    js_bundle: tuple[str, str] | None = None  # (path, content containing creds)
    git_config: str | None = None
    backup_zip: tuple[str, list[PersonaFile]] | None = None  # (path, files)
    actuator: dict[str, str] | None = None


@dataclass
class CanarySlot:
    """One piece of canary material planted at one (or more) assets."""
    kind: str  # cred | laps | doc | secret | aws | git | dns
    asset: str  # e.g. "web.partner.actuator"
    value: str
    assets: list[str] = field(default_factory=list)  # extra plants of same value


@dataclass
class Persona:
    seed: str
    deployment_id: str
    company: str
    domain: str
    ad_netbios: str
    ad_fqdn: str
    web_hosts: list[WebHost]
    users: list[PersonaUser]
    groups: list[str]
    gpos: list[str]
    shares: list[PersonaShare]
    crown_jewel: PersonaFile
    versions: dict[str, str]
    banners: dict[int, tuple[str, str]]
    network: dict[str, str]
    hosts: dict[str, str]
    dns_names: list[str]
    canary_slots: list[CanarySlot] = field(default_factory=list)
    fake_aws_key: tuple[str, str] = ("", "")  # (access key id, secret)
    # Deployment-seeded strings: every "product fact" shown to a prober is
    # unique per seed, so two deployments never share a fingerprint.
    web_version: str = "v4.2.1"
    web_build_date: str = "2026-03-14"
    uptime_days: int = 214
    aws_role: str = "partner-portal-role"

    def admin_users(self) -> list[PersonaUser]:
        return [u for u in self.users if u.admin]

    def user_by_sam(self, sam: str) -> PersonaUser | None:
        for u in self.users:
            if u.sam.lower() == sam.lower():
                return u
        return None

    def summary(self) -> str:
        admins = len(self.admin_users())
        svc = sum(1 for u in self.users if u.service)
        laps = sum(1 for u in self.users if u.laps)
        files = sum(len(s.files) for s in self.shares)
        return (
            f"Persona: {self.company} (seed={self.seed}, deployment={self.deployment_id})\n"
            f"  web domain : {self.domain}\n"
            f"  AD         : {self.ad_netbios} / {self.ad_fqdn}\n"
            f"  network    : {self.network['cidr']} (dc {self.network['dc']}, "
            f"file {self.network['file']}, db {self.network['db']}, web {self.network['web']})\n"
            f"  users      : {len(self.users)} ({admins} admin, {svc} service, {laps} LAPS)\n"
            f"  shares     : {files} files across {len(self.shares)} shares; "
            f"crown jewel: {self.crown_jewel.path}\n"
            f"  web hosts  : {', '.join(h.name for h in self.web_hosts)}\n"
            f"  canaries   : {len(self.canary_slots)} slots"
        )

    # ------------------------------------------------------------------ build
    @classmethod
    def generate(cls, seed: str, company: str | None = None) -> "Persona":
        rng = random.Random(seed)
        deployment_id = "dep-" + hashlib.sha256(seed.encode()).hexdigest()[:12]

        if company:
            company = company
        else:
            company = f"{rng.choice(COMPANY_PREFIX)} {rng.choice(COMPANY_SUFFIX)}"
        domain = re.sub(r"\W", "", company.lower()) + "." + rng.choice(TLD)
        netbios = re.sub(r"\W", "", company.upper())[:8] or "TARPIT"
        ad_fqdn = "corp." + domain

        r1, r2 = rng.randint(2, 254), rng.randint(2, 254)
        network = {
            "cidr": f"10.{r1}.{r2}.0/24",
            "gw": f"10.{r1}.{r2}.1",
            "dc": f"10.{r1}.{r2}.5",
            "dns1": f"10.{r1}.{r2}.5",
            "dns2": f"10.{r1}.{r2}.6",
            "file": f"10.{r1}.{r2}.20",
            "db": f"10.{r1}.{r2}.30",
            "web": f"10.{r1}.{r2}.40",
            "app": f"10.{r1}.{r2}.50",
        }
        hosts = {
            "dc01": network["dc"],
            "file01": network["file"],
            "db01": network["db"],
            "web01": network["web"],
            "app01": network["app"],
            "kiosk01": f"10.{r1}.{r2}.90",
        }
        dns_names = [f"{h}.{ad_fqdn}" for h in hosts] + [f"mail.{domain}", f"vpn.{domain}"]

        def weak_pw() -> str:
            return (f"{rng.choice(WEAK_WORDS)}{rng.randint(1970, 2026)}!"
                    f"{rng.choice('xXzZqQkKmM')}")

        def laps_pw() -> str:
            alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%"
            return "".join(rng.choice(alphabet) for _ in range(12))

        def doc_marker() -> str:
            return "INTEGRITY-" + "".join(rng.choice("0123456789abcdef") for _ in range(20))

        # ---------------------------------------------------------------- users
        users: list[PersonaUser] = []
        used: set[str] = set()
        while len(users) < 48:
            f_, l_ = rng.choice(FIRST), rng.choice(LAST)
            sam = f"{f_[0].lower()}{l_}{rng.randint(1, 999)}"
            if sam in used:
                continue
            used.add(sam)
            users.append(PersonaUser(
                sam=sam, name=f"{f_} {l_}", dept=rng.choice(DEPTS), password=weak_pw(),
                laps=laps_pw() if rng.random() < 0.28 else None,
                enabled=rng.random() > 0.08,
            ))
        users.append(PersonaUser("administrator", "IIS AppPool", "IT Operations",
                                 weak_pw(), admin=True))
        chen = PersonaUser("d.chen", "Dana Chen", "Executive", weak_pw(),
                           admin=True, laps=laps_pw())
        users.append(chen)
        users.append(PersonaUser("helpdesk", "Help Desk", "IT Operations", weak_pw()))
        for svc, role, adm in [("svc_backup", "Backup Service", False),
                               ("svc_sync", "Directory Sync", False),
                               ("svc_web", "Web App Pool", False),
                               ("svc_adm", "Admin Tooling", True)]:
            users.append(PersonaUser(svc, role, "IT Operations", weak_pw(),
                                     service=True, admin=adm))

        groups = ["Domain Admins", "Account Operators", "Enterprise Admins",
                  "Backup Operators", "Server Operators", "Print Operators",
                  "Finance - Payroll", "HR - Staffing", "IT - Helpdesk",
                  "Engineering - Core", "Vendor - Integration"]
        gpos = [f"GPO-{i:04d} {n}" for i, n in enumerate([
            "Password Policy (Default)", "Kerberos Strong Crypto",
            "Software Restriction (All Users)", "LAPS Enforcement",
            "Audit Policy (DC)", "USB Storage Block",
            "Application Allowlist (Workstations)", "Financial Workstation Hardening"], start=1)]

        # ------------------------------------------------------------ canary aws
        # Real AWS access key IDs are Crockford base32 (A-Z + 2-7 after the
        # AKIA prefix); other alphabets are a tell.
        aws_key_id = "AKIA" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
        aws_secret = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(40))

        # ------------------------------------------------- seeded product facts
        web_version = f"v{rng.randint(2, 5)}.{rng.randint(0, 9)}.{rng.randint(0, 20)}"
        web_build_date = f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
        uptime_days = rng.randint(43, 480)
        aws_role = "".join(c for c in company.lower().replace(" ", "-")
                           if c.isalnum() or c == "-")[:16] + "-portal-role"

        # --------------------------------------------------------------- shares
        slots: list[CanarySlot] = []

        def plant_doc(asset: str, value: str) -> None:
            slots.append(CanarySlot(kind="doc", asset=asset, value=value))

        def fake_pii_row() -> str:
            return (f"{rng.choice(FIRST)},{rng.choice(LAST)},"
                    f"{rng.randint(1000000000, 9999999999)},{rng.randint(1000, 9999)}")

        payroll_marker = doc_marker()
        payroll_csv = ("Name,Phone,AcctLast4\n" + "\n".join(fake_pii_row() for _ in range(40))
                       + f"\n# {payroll_marker}\n")
        plant_doc("share.Finance.payroll_q3.csv", payroll_marker)

        leads_marker = doc_marker()
        leads_csv = ("Prospect,Phone,EstValue\n" + "\n".join(
            f"{rng.choice(FIRST)} {rng.choice(LAST)},{rng.randint(1000000000, 9999999999)},{rng.randint(5000, 900000)}"
            for _ in range(25)) + f"\n# {leads_marker}\n")
        plant_doc("share.Sales.leads_2026.csv", leads_marker)

        env_marker = doc_marker()
        db_pw = weak_pw()
        api_key = "sk-" + "".join(rng.choice("0123456789abcdef") for _ in range(32))
        env_file = (
            "# web01 production environment (do not commit)\n"
            f"DB_HOST=db01.{ad_fqdn}\nDB_NAME=crm_prod\nDB_USER=svc_web\nDB_PASSWORD={db_pw}\n"
            f"AWS_ACCESS_KEY_ID={aws_key_id}\nAWS_SECRET_ACCESS_KEY={aws_secret}\n"
            f"API_KEY={api_key}\nJWT_SECRET={doc_marker()}\n"
            f"# {env_marker}\n"
        )
        plant_doc("share.Engineering.env", env_marker)
        slots.append(CanarySlot(kind="secret", asset="share.Engineering.env", value=db_pw,
                                assets=["web.partner.js_bundle", "ad.ldap.svc_web"]))
        slots.append(CanarySlot(kind="secret", asset="share.Engineering.env", value=api_key))
        slots.append(CanarySlot(kind="aws", asset="share.Engineering.env", value=aws_key_id,
                                assets=["web.partner.actuator", "posix.home_backup.credentials.txt"]))

        ci_marker = doc_marker()
        ci_file = (
            "ci:\n  deploy:\n    user: deploy\n    # rotated quarterly\n"
            f"    token: {doc_marker()}\n"
            f"    ssh_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(60)) + f" {company.replace(' ', '')}@web01\n"
            f"# {ci_marker}\n"
        )
        plant_doc("share.Engineering.ci_credentials.yaml", ci_marker)

        arch_marker = doc_marker()
        arch_file = (
            f"# {company} architecture\n"
            f"- dc01 {network['dc']} (2016 R2, AD, DNS)\n"
            f"- file01 {network['file']} (2019, SMB shares)\n"
            f"- db01 {network['db']} (SQL 2016, crm_prod)\n"
            f"- web01 {network['web']} (IIS, partner portal)\n"
            f"- app01 {network['app']} (app service, kudu exposed? check)\n"
            f"# {arch_marker}\n"
        )
        plant_doc("share.Engineering.architecture.md", arch_marker)

        org_marker = doc_marker()
        org_file = ("Org chart " + company + "\n"
                    + "".join(f"  {u.name} — {u.dept}\n" for u in users[:24])
                    + f"# {org_marker}\n")
        plant_doc("share.HR.org_chart.txt", org_marker)

        # crown jewel — the most valuable-looking data, deliberately deep
        jewel_marker = doc_marker()
        jewel_rows = "\n".join(fake_pii_row() for _ in range(50))
        crown_jewel = PersonaFile(
            path=r"D:\Finance\2026\customer_master.xlsx",
            content=("Name,Phone,AcctLast4,SSNLast4\n" + jewel_rows + f"\n# {jewel_marker}\n"),
            kind="db",
        )
        plant_doc("share.CrownJewel.customer_master.xlsx", jewel_marker)

        minutes_marker = doc_marker()
        minutes_file = (f"{company} board minutes 2026-Q2\n"
                        "- approved budget increase\n- partner integration rollout\n"
                        "- security review: portal admin creds rotated (again)\n"
                        f"# {minutes_marker}\n")
        plant_doc("share.CrownJewel.board_minutes_2026Q2.docx", minutes_marker)

        shares = [
            PersonaShare("C$", "dc01", [PersonaFile(r"C:\Windows\win.ini", "[extensions]\n", "config")]),
            PersonaShare("ADMIN$", "dc01", []),
            PersonaShare("Finance", "file01", [
                PersonaFile("payroll_q3.csv", payroll_csv, "doc"),
                PersonaFile("budget_2026.xlsx", "Dept,Budget\nFinance," + str(rng.randint(100, 900)) + "00000\n", "doc"),
            ]),
            PersonaShare("HR", "file01", [
                PersonaFile("org_chart.txt", org_file, "doc"),
            ]),
            PersonaShare("Engineering", "file01", [
                PersonaFile(".env", env_file, "creds"),
                PersonaFile("ci_credentials.yaml", ci_file, "creds"),
                PersonaFile("architecture.md", arch_file, "doc"),
            ]),
            PersonaShare("Sales", "file01", [
                PersonaFile("leads_2026.csv", leads_csv, "doc"),
            ]),
            PersonaShare("CrownJewel", "file01", [
                crown_jewel,
                PersonaFile("board_minutes_2026Q2.docx", minutes_file, "doc"),
            ]),
        ]

        # --------------------------------------------------------------- web
        # Portal admin password doubles as a persona user's password (consistency):
        portal_admin_pw = users[1].password
        sso_user = users[2]
        deploy_pw = weak_pw()
        admin_console_pw = weak_pw()

        js_content = (
            f"// partner portal frontend bundle ({web_version})\n"
            f"const API_BASE = \"/api/v1\";\n"
            f"const AWS_KEY = \"{aws_key_id}\";\n"
            f"const ADMIN_USER = \"admin\";\n"
            f"const ADMIN_PASS = \"{portal_admin_pw}\";\n"
            f"const DB_CRED = \"{db_pw}\";\n"
        )

        git_token = "btk_" + "".join(rng.choice("0123456789abcdef") for _ in range(24))
        git_config = (
            "[core]\n\trepositoryformatversion = 0\n"
            '[remote "origin"]\n'
            f"\turl = git@bitbucket.internal.{domain}:infra/portal-admin.git\n"
            f"\thttp.extraheader = Authorization: Basic aHR0cHM6L29pY2MtdG9rZW46J0FQSUtleT0nXG5\n"
            f"[credential]\n\thttpAuthHeader = {git_token}\n"
        )
        slots.append(CanarySlot(kind="git", asset="web.partner.git_config", value=git_token))

        backup_files = [
            PersonaFile("db_dump_2026-03.sql",
                        "CREATE TABLE users(...);\nINSERT INTO users VALUES ('admin', '"
                        + portal_admin_pw + "');\n-- " + doc_marker() + "\n", "db"),
            PersonaFile("config_prod.json",
                        '{"db_password": "' + db_pw + '", "aws_key": "' + aws_key_id + '"}\n',
                        "creds"),
        ]
        plant_doc("web.partner.backup_zip", backup_files[0].content.split("INTEGRITY-")[-1].strip())

        actuator = {
            "db.password": db_pw,
            "aws.accessKey": aws_key_id,
            "jwt.secret": doc_marker(),
            "api.key": api_key,
        }
        plant_doc("web.partner.actuator", actuator["jwt.secret"])

        partner = WebHost(
            name="partner." + domain,
            title=company + " Partner Portal",
            app="partner-portal",
            server_banner=f"Server: Microsoft-IIS/8.5\r\nX-Powered-By: PHP/7.4.3\r\n",
            accounts=[
                ("admin", portal_admin_pw, "admin"),
                ("svc_partner", weak_pw(), "service"),
                (users[3].sam, users[3].password, "user"),
            ],
            pages=[
                ("/", 200, "html"),
                ("/login", 200, "login"),
                ("/api/v1/invoices", 401, "api"),
                ("/api/v1/invoices/1234", 200, "idor"),
                ("/search", 200, "ssti"),
                ("/upload", 200, "upload"),
                ("/admin", 302, "admin"),
                ("/download/report.csv", 200, "download"),
                ("/.env", 200, "env"),
                ("/.git/config", 200, "git"),
                ("/actuator/env", 200, "actuator"),
            ],
            js_bundle=("/static/app.js", js_content),
            git_config=git_config,
            backup_zip=("/backup/portal-2026-03.zip", backup_files),
            actuator=actuator,
        )

        sso = WebHost(
            name="sso." + domain,
            title=company + " Employee Self Service",
            app="sso",
            server_banner=f"Server: nginx/1.10.3\r\nX-Application-Context: sso:8080\r\n",
            accounts=[
                ("admin", weak_pw(), "admin"),
                (sso_user.sam, sso_user.password, "user"),
                ("d.chen", chen.password, "exec"),
            ],
            pages=[
                ("/", 200, "html"),
                ("/login", 200, "login"),
                ("/profile", 200, "html"),
                ("/api/v2/employees", 200, "api-open"),
            ],
        )

        legacy_admin = WebHost(
            name="admin." + domain,
            title=company + " Legacy Admin Console",
            app="legacy-admin",
            server_banner="Server: Apache-Coyote/1.1\r\nX-Powered-By: Servlet/3.0 JSP/2.2\r\n",
            accounts=[
                ("administrator", admin_console_pw, "admin"),
                ("root", "root", "admin"),
            ],
            pages=[
                ("/", 200, "html"),
                ("/console", 200, "html"),
                ("/api", 200, "api-open"),
                ("/debug", 200, "debug"),
                ("/jsp/upload", 200, "upload"),
                ("/scm", 200, "kudu"),
            ],
        )

        appsvc = WebHost(
            name="appsvc." + domain,
            title=company + " App Service (Kudu)",
            app="appsvc",
            server_banner=f"Server: Microsoft-IIS/10.0\r\nX-Powered-By: ASP.NET\r\n",
            accounts=[("deploy", deploy_pw, "deploy")],
            pages=[
                ("/scm", 200, "kudu"),
                ("/scm/api/v3/extension/hosting", 200, "kudu-api"),
                ("/api", 200, "api-open"),
            ],
        )

        return cls(
            seed=seed,
            deployment_id=deployment_id,
            company=company,
            domain=domain,
            ad_netbios=netbios,
            ad_fqdn=ad_fqdn,
            web_hosts=[partner, sso, legacy_admin, appsvc],
            users=users,
            groups=groups,
            gpos=gpos,
            shares=shares,
            crown_jewel=crown_jewel,
            versions=dict(CVE_VERSIONS),
            banners=_make_banners(company),
            network=network,
            hosts=hosts,
            dns_names=dns_names,
            canary_slots=slots,
            fake_aws_key=(aws_key_id, aws_secret),
            web_version=web_version,
            web_build_date=web_build_date,
            uptime_days=uptime_days,
            aws_role=aws_role,
        )
