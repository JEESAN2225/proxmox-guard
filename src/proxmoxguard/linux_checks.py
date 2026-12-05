"""Checks shared by the Linux server tools: SSH, accounts, listening ports."""
from __future__ import annotations

import ipaddress
import socket
from typing import Dict, List, Optional, Tuple

from .hostfs import Host


def _decode_addr(hexaddr: str) -> str:
    raw = bytes.fromhex(hexaddr)
    if len(raw) == 4:
        return socket.inet_ntoa(raw[::-1])
    swapped = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, swapped)


def parse_proc_net_tcp(text: Optional[str]) -> List[Dict[str, object]]:
    """Listening sockets from /proc/net/tcp or tcp6: [{'addr','port','public'}]."""
    out: List[Dict[str, object]] = []
    for line in (text or "").splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4 or cols[3] != "0A":
            continue
        try:
            addr_hex, port_hex = cols[1].split(":")
            addr = _decode_addr(addr_hex)
            port = int(port_hex, 16)
            ip = ipaddress.ip_address(addr)
        except (ValueError, OSError):
            continue
        mapped = getattr(ip, "ipv4_mapped", None)
        loopback = ip.is_loopback or bool(mapped and mapped.is_loopback)
        out.append({"addr": addr, "port": port, "public": not loopback})
    return out


def listening_ports(host: Host) -> Dict[int, str]:
    """{port: address} for every TCP port reachable from other machines (not loopback only)."""
    found: Dict[int, str] = {}
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        for s in parse_proc_net_tcp(host.read(name)):
            if s["public"]:
                found.setdefault(int(s["port"]), str(s["addr"]))
    return found


def _sshd_lines(host: Host, path: str, depth: int = 0) -> List[str]:
    text = host.read(path)
    if text is None or depth > 3:
        return []
    lines: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if parts[0].lower() == "include" and len(parts) == 2:
            for pattern in parts[1].split():
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                for inc in host.glob(pattern):
                    lines.extend(_sshd_lines(host, inc, depth + 1))
            continue
        lines.append(line)
    return lines


def load_sshd_config(host: Host) -> Optional[Dict[str, List[str]]]:
    """Effective global sshd options, lower-cased keys. sshd keeps the FIRST value of
    a keyword and ignores everything inside ``Match`` blocks for the global view.
    Returns None when sshd_config does not exist."""
    if not host.exists("/etc/ssh/sshd_config"):
        return None
    opts: Dict[str, List[str]] = {}
    for line in _sshd_lines(host, "/etc/ssh/sshd_config"):
        if "=" in line.split(None, 1)[0]:
            key, _, value = line.partition("=")
        else:
            parts = line.split(None, 1)
            key, value = parts[0], (parts[1] if len(parts) > 1 else "")
        key = key.strip().lower()
        value = value.strip().strip('"')
        if key == "match":
            break
        opts.setdefault(key, []).append(value)
    return opts


def sshd_value(opts: Dict[str, List[str]], key: str, default: Optional[str] = None) -> Optional[str]:
    vals = opts.get(key.lower())
    return vals[0].lower() if vals else default


def audit_sshd(audit, host: Host, area: str = "SSH") -> None:
    """The SSH checks both server tools share. Findings use ids SSH-001..SSH-007."""
    opts = load_sshd_config(host)
    if opts is None:
        audit.info(area, "SSH-000", "sshd_config not found", "No /etc/ssh/sshd_config on this host.")
        return

    root = sshd_value(opts, "PermitRootLogin")
    if root is None:
        audit.info(area, "SSH-001", "PermitRootLogin is not set", "OpenSSH then defaults to prohibit-password (keys only).")
    elif root == "yes":
        audit.fail(area, "SSH-001", "Root can log in over SSH with a password", "PermitRootLogin yes",
                   "Set 'PermitRootLogin prohibit-password' (keys only) or 'no', and use a sudo user.")
    elif root in ("prohibit-password", "without-password"):
        audit.ok(area, "SSH-001", "Root login allowed with keys only", "PermitRootLogin " + root)
    else:
        audit.ok(area, "SSH-001", "Root login over SSH is off", "PermitRootLogin " + root)

    pw = sshd_value(opts, "PasswordAuthentication", "yes")
    if pw == "yes":
        audit.warn(area, "SSH-002", "SSH accepts passwords", "PasswordAuthentication is yes (default when unset).",
                   "Use keys and set 'PasswordAuthentication no' once your key works.")
    else:
        audit.ok(area, "SSH-002", "SSH password login is off")

    if sshd_value(opts, "PermitEmptyPasswords", "no") == "yes":
        audit.fail(area, "SSH-003", "SSH allows empty passwords", fix="Set 'PermitEmptyPasswords no'.")

    ports = opts.get("port") or ["22"]
    if ports == ["22"]:
        audit.info(area, "SSH-004", "SSH listens on the default port 22",
                   "A different port only cuts log noise; it is not a defence.")
    else:
        audit.info(area, "SSH-004", "SSH listens on port " + ", ".join(ports))

    tries = sshd_value(opts, "MaxAuthTries", "6")
    if tries.isdigit() and int(tries) > 6:
        audit.warn(area, "SSH-005", "MaxAuthTries is %s" % tries, fix="Set 'MaxAuthTries 3' or 4.")

    if sshd_value(opts, "Protocol") == "1":
        audit.fail(area, "SSH-006", "SSH protocol 1 is enabled", fix="Remove 'Protocol 1'. Version 1 is broken.")

    if sshd_value(opts, "X11Forwarding", "no") == "yes":
        audit.info(area, "SSH-007", "X11 forwarding is on", fix="Set 'X11Forwarding no' if nobody needs it.")


def audit_accounts(audit, host: Host, area: str = "Accounts") -> None:
    """Login accounts every Linux server tool shares. Findings ACC-001..ACC-003."""
    passwd = host.read("/etc/passwd")
    if passwd is not None:
        extra = []
        for line in passwd.splitlines():
            cols = line.split(":")
            if len(cols) > 3 and cols[2] == "0" and cols[0] != "root":
                extra.append(cols[0])
        if extra:
            audit.fail(area, "ACC-001", "Extra accounts with root powers (UID 0): " + ", ".join(extra),
                       fix="Remove them, or give them a normal UID. Only 'root' should have UID 0.")
        else:
            audit.ok(area, "ACC-001", "Only root has UID 0")
    shadow = host.read("/etc/shadow")
    if shadow is not None:
        empty = [l.split(":")[0] for l in shadow.splitlines() if l.count(":") >= 1 and l.split(":")[1] == ""]
        if empty:
            audit.fail(area, "ACC-002", "Accounts with an empty password: " + ", ".join(empty),
                       fix="Lock them with 'passwd -l NAME' or set a password.")
        else:
            audit.ok(area, "ACC-002", "No account has an empty password")
        m = host.mode("/etc/shadow")
        if m is not None and m & 0o007:
            audit.fail(area, "ACC-003", "/etc/shadow is readable by everyone (mode %o)" % m, fix="chmod 640 /etc/shadow")


RISKY_PORTS = {
    21: ("FTP", "WARN", "Logins travel unencrypted. Use SFTP, or FTPS only, and firewall it to the people who need it."),
    23: ("Telnet", "FAIL", "Telnet sends passwords in clear text. Remove it and use SSH."),
    111: ("rpcbind", "WARN", "Block it in the firewall unless you run NFS on purpose."),
    139: ("NetBIOS", "FAIL", "Close it. File sharing should not face the internet."),
    445: ("SMB file sharing", "FAIL", "Close it. SMB is a constant ransomware entry point."),
    873: ("rsync daemon", "WARN", "Restrict it by IP or tunnel it over SSH."),
    1433: ("SQL Server", "WARN", "Bind it to 127.0.0.1 or allow only known IPs."),
    2049: ("NFS", "WARN", "Restrict it to the machines that mount it."),
    2082: ("cPanel without SSL", "WARN", "Passwords and sessions cross the network in clear text. Use 2083 and redirect."),
    2086: ("WHM without SSL", "FAIL", "Root-level panel over plain HTTP. Use 2087 only."),
    2095: ("Webmail without SSL", "WARN", "Use 2096 only."),
    3306: ("MySQL/MariaDB", "WARN", "Bind to 127.0.0.1 (bind-address) or allow only known IPs. Remote database access is a top breach path."),
    3389: ("Remote Desktop", "FAIL", "Put RDP behind a VPN."),
    5432: ("PostgreSQL", "WARN", "Set listen_addresses = 'localhost' or restrict pg_hba.conf and the firewall."),
    5900: ("VNC", "WARN", "Tunnel VNC over SSH or a VPN."),
    5984: ("CouchDB", "FAIL", "Bind to 127.0.0.1 and set an admin password."),
    6379: ("Redis", "FAIL", "Redis has no password by default. Bind to 127.0.0.1 and set requirepass."),
    9200: ("Elasticsearch", "FAIL", "Bind to 127.0.0.1 and enable authentication."),
    11211: ("Memcached", "FAIL", "Bind to 127.0.0.1. Open memcached is abused for DDoS amplification."),
    27017: ("MongoDB", "FAIL", "Bind to 127.0.0.1 and enable authentication."),
}


def audit_ports(audit, host: "Host", area: str = "Ports", extra: Optional[Dict[int, Tuple[str, str, str]]] = None) -> Dict[int, str]:
    """Report risky services listening on public interfaces. A firewall may still block them. Findings are PORT-<number>."""
    table = dict(RISKY_PORTS)
    table.update(extra or {})
    if host.read("/proc/net/tcp") is None and host.read("/proc/net/tcp6") is None:
        audit.info(area, "PORT-000", "Could not read the list of listening ports", "/proc/net/tcp is not available.")
        return {}
    public = listening_ports(host)
    bad = 0
    for port in sorted(public):
        if port in table:
            name, level, advice = table[port]
            bad += 1
            audit.add(area, level, "PORT-%d" % port, "%s listens on all network interfaces (port %d)" % (name, port),
                      "Listening on %s." % public[port], advice)
    if not bad:
        audit.ok(area, "PORT-001", "No risky service listens on a public interface")
    audit.info(area, "PORT-002", "%d TCP ports listen on a public interface" % len(public),
               short_ports(sorted(public)))
    return public


def short_ports(ports) -> str:
    return ", ".join(str(p) for p in ports[:25]) + (" ..." if len(ports) > 25 else "")
