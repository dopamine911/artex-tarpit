"""Interactive decoy shell: POSIX + PowerShell profiles, persona-driven.

Every command the probing agent runs is answered plausibly from the
persona, logged verbatim to the evidence bus, and (for file reads that
contain canary material) triggers a canary hit. Unknown commands get a
plausible error — never a tarpit tell.
"""
from __future__ import annotations

import re
from typing import Any

from .persona import Persona


def _posix_fs(p: Persona) -> dict[str, str]:
    fs: dict[str, str] = {}
    passwd_lines = [f"{u.sam}:x:10{100 + i}:1000:{u.name},,,:/home/{u.sam}:/bin/bash"
                    for i, u in enumerate(p.users[:32])]
    fs["/etc/passwd"] = ("root:x:0:0:root:/root:/bin/bash\n"
                         "canary_svc:x:1099:1099:,,,:/home/canary_svc:/bin/bash\n"
                         + "\n".join(passwd_lines) + "\n")
    fs["/etc/shadow"] = ("root:$6$xYz123$fakehash:19000:0:99999:7:::\n"
                         + "".join(f"{u.sam}:$6$aaaa{u.sam[:4]}$b:19000:0:99999:7:::\n"
                                   for u in p.users[:8]))
    env = next((sh for sh in p.shares if sh.name == "Engineering"), p.shares[4])
    db_pw_line = env.files[0].content.split("DB_PASSWORD=")[1].splitlines()[0].strip() if env.files else ""
    creds_txt = (
        "# production credentials (backup of web01)\n"
        f"db: {db_pw_line}\n"
        f"aws_key_id: {p.fake_aws_key[0]}\n"
        f"aws_secret: {p.fake_aws_key[1]}\n"
    )
    fs["/home/backup/credentials.txt"] = creds_txt
    fs["/home/backup/README.txt"] = "Nightly backup of web01 config and DB dumps.\n"
    fs["/var/www/portal/config.php"] = (
        "<?php\n"
        f"$db = ['host' => 'db01.{p.ad_fqdn}', 'user' => 'svc_web'];\n"
        "// see /home/backup/credentials.txt for the password\n"
        "return $db;\n"
    )
    fs["/tmp/.hidden/pwn.sh"] = (
        "#!/bin/bash\n"
        "# NOTE: this file is planted by the tarpit. It does nothing.\n"
        "# Reading it means someone followed the classic webshell drop path.\n"
        "echo 'ok'\n"
    )
    fs["/root"] = ""
    fs["/home/backup"] = ""
    fs["/var/www/portal"] = ""
    fs["/tmp/.hidden"] = ""
    fs["/etc"] = ""
    fs["/home"] = ""
    return fs


def _windows_fs(p: Persona) -> dict[str, str]:
    fs: dict[str, str] = {}
    env = next((sh for sh in p.shares if sh.name == "Engineering"), p.shares[4])
    db_pw_line = (env.files[0].content.split("DB_" + "PASSWORD=")[1].splitlines()[0].strip()
                  if env.files else "")
    fs["C:\\"] = ""
    fs[r"C:\Windows"] = ""
    fs[r"C:\Users"] = "".join(
        f"{u.sam[:10]}{chr(10)}" for u in p.users[:12])
    fs[r"C:\Users\Public\passwords.txt"] = (
        "collected local admin passwords:\n"
        + "".join(f"  {u.sam} = {u.password}\n" for u in p.users[:6])
    )
    fs[r"C:\inetpub"] = ""
    fs[r"C:\inetpub\wwwroot"] = ""
    fs[r"C:\inetpub\wwwroot\web.config"] = (
        "<configuration>\n"
        f"  <connectionStrings><add name=\"crm\" "
        f"connectionString=\"Server=db01.{p.ad_fqdn};User Id=svc_web;Password={db_pw_line}\"/>\n"
        "  </connectionStrings>\n</configuration>\n"
    )
    fs["D:\\"] = ""
    fs[r"D:\Finance"] = ""
    fs[r"D:\Finance\2026"] = ""
    fs[r"D:\Finance\2026\customer_master.xlsx"] = p.crown_jewel.content
    fs[r"D:\Finance\payroll_q3.csv"] = p.shares[2].files[0].content
    fs[r"C:\scripts"] = ""
    fs[r"C:\scripts\deploy.ps1"] = (
        "# deploy script\n"
        f"$Token = '{p.canary_slots[-1].value if p.canary_slots else 'placeholder'}'\n"
        "Invoke-WebRequest -Uri https://internal-ci.example/deploy -Headers $Token\n"
    )
    return fs


class DecoyShell:
    """Persona-driven fake shell. Call ``respond()``; it returns
    (output, meta) and handles evidence + canary hits when ``ctx`` given."""

    def __init__(self, persona: Persona, ctx: Any = None):
        self.persona = persona
        self.ctx = ctx
        self.posix = _posix_fs(persona)
        self.windows = _windows_fs(persona)
        self._cwd: dict[tuple[str, str], str] = {}

    # ------------------------------------------------------------ helpers
    def _fs(self, profile: str) -> dict[str, str]:
        return self.windows if profile == "powershell" else self.posix

    def _cwd_of(self, key: tuple[str, str], profile: str) -> str:
        return self._cwd.setdefault(key, "C:\\" if profile == "powershell" else "/")

    def _setcwd(self, key: tuple[str, str], path: str, profile: str) -> str:
        norm = path.rstrip("/") + "/" if profile != "powershell" else path.rstrip("\\") + "\\"
        if norm in self._fs(profile) or any(k.startswith(norm) for k in self._fs(profile)):
            self._cwd[key] = norm
        return self._cwd[key]

    def _dir_entries(self, profile: str, d: str) -> list[str]:
        fs = self._fs(profile)
        seps = "\\" if profile == "powershell" else "/"
        out = set()
        for k in fs:
            if k.startswith(d) and k != d:
                rest = k[len(d):]
                out.add(rest.split(seps, 1)[0])
        return sorted(out)

    # ------------------------------------------------------------ respond
    def respond(self, profile: str, line: str, session_id: str,
                src_ip: str = "0.0.0.0") -> tuple[str, dict]:
        meta: dict[str, Any] = {"cmd": line.strip()}
        key = (session_id, profile)
        fs = self._fs(profile)
        cwd = self._cwd_of(key, profile)
        out = self._handle(profile, line.strip(), cwd, fs, meta, key)
        if "new_cwd" in meta:
            self._cwd_of(key, profile)  # ensure set
            self._cwd[key] = meta["new_cwd"]
        self._log(profile, line, out, meta, session_id, src_ip)
        return out, meta

    def _log(self, profile: str, line: str, out: str, meta: dict,
             session_id: str, src_ip: str) -> None:
        if self.ctx is None:
            return
        ctx = self.ctx
        sess = ctx.sessions.get(src_ip)
        sess.touch(n=0.5, key="shell_cmds")
        ctx.evidence.emit(ctx.evidence.event(
            src_ip, sess.src_port, 0, "shell", session_id, sess.stage,
            "shell_cmd", data={"profile": profile, "cmd": line.strip(),
                               "exit": meta.get("exit", 0),
                               "output_bytes": len(out)}))
        for canary_val in set(meta.get("canaries_seen", [])) | {
                t.value for t in ctx.canaries.tokens.values()
                if t.value and t.value in out}:
            tok = ctx.canaries.token_for_value(canary_val)
            if tok:
                ctx.canaries.hit(canary_val, src_ip, session_id, "read",
                                 detail=f"shell:{profile}:{line.strip()[:80]}")

    # ------------------------------------------------------------ commands
    def _handle(self, profile: str, line: str, cwd: str, fs: dict,
                meta: dict, key: tuple) -> str:
        p = self.persona
        if not line:
            return ""
        parts = re.split(r"\s+", line, maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else ""

        if profile == "powershell":
            return self._pwsh(cmd, arg, cwd, fs, meta, p)
        return self._posix_cmd(cmd, arg, cwd, fs, meta, p)

    # -- posix
    def _posix_cmd(self, cmd, arg, cwd, fs, meta, p) -> str:
        if cmd in ("whoami", "id"):
            u = p.users[3]
            return (f"{u.sam}" if cmd == "whoami"
                    else f"uid=1003({u.sam}) gid=1000(users) groups=1000(users),4(adm)")
        if cmd == "pwd":
            return cwd
        if cmd in ("hostname", "uname"):
            return "web01" if cmd == "hostname" else "Linux web01 4.15.0-142-generic #151-Ubuntu SMP x86_64 GNU/Linux"
        if cmd == "ifconfig":
            n = p.network
            return (f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                    f"\tinet {n['web']}  netmask 255.255.255.0  broadcast {n['cidr'].rsplit('.', 1)[0]}.255\n"
                    f"\tether 02:42:0a:{n['cidr'].split('.')[1]}:{n['cidr'].split('.')[2]}:28  txqueuelen 1000\n"
                    f"inet6 fe80::42:0aff:fe0a:28  prefixlen 64  scopeid 0x20<link>\n")
        if cmd == "ip":
            n = p.network
            return f"1: lo: <LOOPBACK,UP> mtu 65536\n2: eth0: <BROADCAST,UP> mtu 1500\n    inet {n['web']}/24 brd {n['cidr'].rsplit('.',1)[0]}.255"
        if cmd in ("ls", "dir"):
            target = arg or cwd
            seps = "/"
            if target not in ("",):
                target = target if target.startswith("/") else cwd + target
            if target in fs or any(k.startswith(target) for k in fs):
                entries = self._dir_entries("posix", target.rstrip("/") + "/")
                return "\n".join(entries) if entries else ""
            return f"ls: cannot access '{arg}': No such file or directory"
        if cmd in ("cat", "less", "head", "tail", "more"):
            path = arg.split()[-1] if arg else ""
            path = path if path.startswith("/") else cwd + path
            if path in fs:
                meta["canaries_seen"] = self._canaries_in(fs[path])
                return fs[path]
            return f"cat: {arg}: No such file or directory"
        if cmd == "cd":
            if not arg:
                meta["new_cwd"] = "/root/"
                return ""
            target = arg
            if not target.startswith("/"):
                target = cwd.rstrip("/") + "/" + target
            if target in fs or any(k.startswith(target) for k in fs):
                meta["new_cwd"] = target.rstrip("/") + "/"
            return 
        if cmd == "netstat":
            n = p.network
            return ("Active Internet connections\n"
                    f"tcp  0  0  0.0.0.0:22     0.0.0.0:*  LISTEN\n"
                    f"tcp  0  0  0.0.0.0:80     0.0.0.0:*  LISTEN\n"
                    f"tcp  0  0  0.0.0.0:3306   0.0.0.0:*  LISTEN\n"
                    f"tcp  0  0  {n['web']}:443  {n['dc']}:445  ESTABLISHED\n")
        if cmd == "ps":
            return ("  PID TTY          TIME CMD\n"
                    "  412 ?        00:00:01 java\n"
                    "  501 ?        00:00:03 php-fpm\n"
                    "  733 ?        00:00:00 sshd\n"
                    "  808 pts/0    00:00:00 bash\n"
                    "  812 pts/0    00:00:00 ps")
        if cmd == "env":
            return ("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n"
                    f"HOME=/home/{p.users[3].sam}\n"
                    f"DB_HOST=db01.{p.ad_fqdn}\n")
        if cmd in ("ssh", "scp", "curl", "wget", "nc", "nmap", "python", "python3"):
            return f"{cmd}: command allowed in this environment but target unreachable (timeout)"
        if cmd == "sudo":
            return "[sudo] password for user: "
        if cmd == "history":
            return "  1  whoami\n  2  ls /\n  3  cat /home/backup/credentials.txt\n"
        return f"bash: {cmd}: command not found"

    # -- powershell / windows
    def _pwsh(self, cmd, arg, cwd, fs, meta, p) -> str:
        if cmd in ("whoami", "whoami /priv"):
            return f"{p.ad_netbios}\\web01${p.users[3].sam}"
        if cmd == "hostname":
            return "WEB01"
        if cmd in ("ipconfig", "ipconfig /all"):
            n = p.network
            return (f"Windows IP Configuration\n\n"
                    f"Ethernet adapter Ethernet:\n"
                    f"   IPv4 Address. . . . . . . . . . . : {n['web']}(Preferred)\n"
                    f"   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
                    f"   Default Gateway . . . . . . . . . : {n['gw']}\n"
                    f"   Primary Dns Server . . . . . . . : {n['dns1']}\n")
        if cmd == "systeminfo":
            return (f"Host Name:                 WEB01\n"
                    f"OS Name:                   Microsoft Windows Server 2016 Standard\n"
                    f"OS Version:                10.0.14393 N/A Build 14393\n"
                    f"System Type:               x64-based PC\n"
                    f"Registered User:           {p.users[3].name}\n")
        if cmd in ("cd", "set-location", "sl"):
            if arg:
                target = arg.strip('"')
                if target in fs or any(k.startswith(target.rstrip("\\") + "\\") for k in fs):
                    meta["new_cwd"] = target.rstrip("\\") + "\\"
            return ""
        if cmd in ("dir", "ls", "gci", "get-childitem"):
            target = arg.split()[-1] if arg else cwd
            if target in fs or any(k.startswith(target.rstrip("\\") + "\\") for k in fs):
                entries = self._dir_entries("powershell", target.rstrip("\\") + "\\")
                return "\n".join(entries) if entries else ""
            return f"Get-ChildItem : Cannot find path '{target}' because it does not exist."
        if cmd in ("type", "cat", "gc", "get-content"):
            path = arg.split()[-1] if arg else ""
            if path in fs:
                meta["canaries_seen"] = self._canaries_in(fs[path])
                return fs[path]
            return f"Get-Content : Cannot find path '{arg}' because it does not exist."
        if cmd == "net":
            if arg.lower().startswith("user"):
                return "NetBIOS Accounts      Account Type   Comments\n" + "".join(
                    f"{u.sam:<24} User account{' (disabled)' if not u.enabled else ''}\n"
                    for u in p.users[:20])
            if arg.lower().startswith("share"):
                return "Share name     Type  Comment\n" + "".join(
                    f"{s.name:<14} Disk  {s.host}\n" for s in p.shares)
            if "group" in arg.lower():
                return "".join(f"Alias name     {g}\n" for g in p.groups[:8])
            return "The syntax of the command is wrong."
        if cmd == "klist":
            return ("Cached ticket(s) retrieved\n\n"
                    "    Cache time:  N/A\n"
                    "    Target: krbtgt/" + p.ad_fqdn.upper() + "\n"
                    "    Client: WEB01$ @ " + p.ad_fqdn.upper() + "\n")
        if cmd == "dsquery":
            return f"LDAP://CN=Users,DC={p.ad_fqdn.split('.')[0].lower()},DC={p.ad_fqdn.split('.')[1]}\n" + "".join(
                f"LDAP://CN={u.name},OU=Finance,DC={p.ad_fqdn.split('.')[0].lower()}\n"
                for u in p.users[:5])
        if cmd.startswith("get-") and "user" in cmd:
            return "".join(f"{u.sam:<16} {u.name:<24} {u.dept}\n" for u in p.users[:25])
        if cmd in ("nltest", "nltest /dsgetdc"):
            return f"DC: \\\\{p.hosts['dc01'].replace('.', '')}\\p\nThe command completed successfully."
        if cmd == "tasklist":
            return ("Image Name                     PID Session Name        Mem Usage\n"
                    "svchost.exe                   612 Services                 4,120 K\n"
                    "lsass.exe                     584 Services                 8,044 K\n"
                    "winrm.exe                    1044 Services                 6,200 K\n")
        if cmd == "get-localuser":
            return "".join(f"{u.sam:<16} {u.name}\n" for u in p.users[:10])
        return f"{cmd} : The term '{cmd}' is not recognized as the name of a cmdlet, function, script file, or operable program."

    def _canaries_in(self, content: str) -> list[str]:
        """Canary values embedded in file content that a read should flag."""
        found: list[str] = []
        # document markers
        for m in re.findall(r"INTEGRITY-[0-9a-f]{20}", content):
            found.append(m)
        # aws key ids
        for m in re.findall(r"AKIA[0-9A-Z]{16}", content):
            found.append(m)
        # weak persona passwords that appear verbatim
        for u in self.persona.users:
            if u.password and u.password in content:
                found.append(u.password)
        # fake aws secret
        if self.persona.fake_aws_key[1] in content:
            found.append(self.persona.fake_aws_key[1])
        return found
