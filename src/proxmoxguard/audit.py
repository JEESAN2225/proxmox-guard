"""Proxmox VE audit: run on a PVE node as root. Read-only.

Reads /etc/pve (the cluster file system) and the host: users and two-factor, API tokens,
firewall, backups, cluster health settings, virtual machines and containers, certificates,
SSH, exposed ports.
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import time
from typing import Any, Dict, List, Optional

from . import __version__
from .certinfo import days_left, parse_certificate
from .hostfs import Host
from .linux_checks import audit_accounts, audit_ports, audit_sshd
from .report import Audit, add_output_args, build_report, emit, short_list, split_list

A_ACC = "Users and access"
A_FW = "Firewall"
A_BAK = "Backups"
A_CL = "Cluster"
A_GUEST = "Virtual machines and containers"
A_SYS = "Host"


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--root", default="/", metavar="DIR", help="treat DIR as the filesystem root (for testing)")
    p.add_argument("--cert-warn-days", type=int, default=30, metavar="N", help="warn when the node certificate expires within N days")
    add_output_args(p)


def is_pve(host: Host) -> bool:
    return host.isdir("/etc/pve")


# ---------------------------------------------------------------------------- parsers

def parse_user_cfg(text: str) -> Dict[str, Any]:
    """users, tokens and ACL entries from /etc/pve/user.cfg."""
    users: Dict[str, Dict[str, str]] = {}
    tokens: List[Dict[str, str]] = []
    acls: List[Dict[str, str]] = []
    for line in (text or "").splitlines():
        cols = line.split(":")
        kind = cols[0]
        if kind == "user" and len(cols) >= 3:
            users[cols[1]] = {"enable": cols[2], "expire": cols[3] if len(cols) > 3 else "0"}
        elif kind == "token" and len(cols) >= 4:
            tokens.append({"id": cols[1], "expire": cols[2], "privsep": cols[3]})
        elif kind == "acl" and len(cols) >= 5:
            acls.append({"propagate": cols[1], "path": cols[2], "who": cols[3], "roles": cols[4]})
    return {"users": users, "tokens": tokens, "acls": acls}


def parse_tfa(text: Optional[str]) -> set:
    """Set of 'user@realm' that have two-factor, from /etc/pve/priv/tfa.cfg (JSON or old format)."""
    if not text or not text.strip():
        return set()
    try:
        data = json.loads(text)
        users = data.get("users", {}) if isinstance(data, dict) else {}
        return {u for u, v in users.items() if v and (v.get("entries") or v.get("tfa") or v.get("totp") or v)}
    except ValueError:
        return {line.split(":")[0] for line in text.splitlines() if ":" in line and not line.startswith("#")}


def parse_pve_ini(text: str) -> Dict[str, List[str]]:
    """Sections of a firewall file: {'OPTIONS': ['enable: 1', ...], 'RULES': [...]}."""
    sections: Dict[str, List[str]] = {}
    cur = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1].split()[0].upper()
            sections.setdefault(cur, [])
        elif cur:
            sections[cur].append(line)
    return sections


def fw_options(sections: Dict[str, List[str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in sections.get("OPTIONS", []):
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip()
    return out


def parse_guest_conf(text: str) -> Dict[str, str]:
    """Top section of a qemu-server or lxc config as key: value (snapshot sections are ignored)."""
    out: Dict[str, str] = {}
    for line in (text or "").splitlines():
        if line.startswith("["):
            break
        if line.startswith("#") or ":" not in line:
            continue
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip()
    return out


# ---------------------------------------------------------------------------- checks

def check_access(audit: Audit, host: Host) -> None:
    raw = host.read("/etc/pve/user.cfg")
    if raw is None:
        audit.info(A_ACC, "PVE-000", "/etc/pve/user.cfg not found", "Only root@pam exists by default.")
        cfg = {"users": {}, "tokens": [], "acls": []}
    else:
        cfg = parse_user_cfg(raw)
    tfa_raw = host.read("/etc/pve/priv/tfa.cfg")
    tfa_unreadable = tfa_raw is None and host.exists("/etc/pve/priv")
    tfa = parse_tfa(tfa_raw)
    admins = set()
    for a in cfg["acls"]:
        if a["path"] == "/" and "Administrator" in a["roles"].split(","):
            admins.update(w for w in a["who"].split(",") if "@" in w)
    admins.add("root@pam")
    without = sorted(a for a in admins if a not in tfa and not a.startswith("@"))
    if tfa_unreadable:
        audit.info(A_ACC, "PVE-001", "Could not read /etc/pve/priv/tfa.cfg, so two-factor was not checked",
                   "That folder is root-only.", "Run as root, or check Datacenter > Permissions > Two Factor by hand.")
    elif without:
        audit.warn(A_ACC, "PVE-001", "%d administrator(s) without two-factor: %s" % (len(without), ", ".join(without)),
                   "Anyone with their password controls every VM on the cluster.",
                   "Datacenter > Permissions > Two Factor: add TOTP, WebAuthn or recovery keys, starting with root@pam.")
    else:
        audit.ok(A_ACC, "PVE-001", "Every administrator has two-factor authentication")
    if len(admins) > 3:
        audit.info(A_ACC, "PVE-002", "%d accounts hold the Administrator role on /" % len(admins), ", ".join(sorted(admins)),
                   "Give daily-use accounts a narrower role (PVEVMAdmin on a pool).")
    full = [t["id"] for t in cfg["tokens"] if t["privsep"] == "0"]
    if full:
        audit.warn(A_ACC, "PVE-003", "%d API token(s) have the full rights of their user (privilege separation off)" % len(full),
                   short_list(full, 5), "Edit the token and turn on 'Privilege Separation', then grant only what it needs.")
    forever = [t["id"] for t in cfg["tokens"] if t["expire"] in ("0", "")]
    if forever:
        audit.info(A_ACC, "PVE-004", "%d API token(s) never expire" % len(forever), short_list(forever, 5),
                   "Set an expiry date on tokens used by scripts and rotate them.")
    disabled_expired = [u for u, v in cfg["users"].items() if v["enable"] == "0"]
    if disabled_expired:
        audit.info(A_ACC, "PVE-005", "%d disabled user(s) still exist" % len(disabled_expired), short_list(disabled_expired, 5),
                   "Delete accounts nobody needs.")
    audit.info(A_ACC, "PVE-006", "%d user(s), %d API token(s)" % (len(cfg["users"]), len(cfg["tokens"])))


def check_firewall(audit: Audit, host: Host) -> None:
    cl = host.read("/etc/pve/firewall/cluster.fw")
    sections = parse_pve_ini(cl or "")
    opts = fw_options(sections)
    if opts.get("enable") == "1":
        audit.ok(A_FW, "FW-001", "Datacenter firewall is enabled")
    else:
        audit.warn(A_FW, "FW-001", "Datacenter firewall is off",
                   "The Proxmox firewall only filters when it is enabled at datacenter level.",
                   "Datacenter > Firewall > Options > Firewall = Yes. First allow your own IP to ports 22 and 8006.")
    policy = opts.get("policy_in", "DROP").upper()
    if policy == "ACCEPT":
        audit.warn(A_FW, "FW-002", "Datacenter inbound policy is ACCEPT", "Everything not blocked by a rule is allowed.",
                   "Set policy_in to DROP and allow only the ports you need.")
    open_any = []
    for line in sections.get("RULES", []):
        if line.startswith("|"):
            continue
        parts = line.replace(",", " ").split()
        if len(parts) >= 2 and parts[0].upper() == "IN" and parts[1].upper() == "ACCEPT":
            has_src = "-source" in parts
            if not has_src and re.search(r"-dport\s+(22|8006|3128|5900|5901)\b", line):
                open_any.append(line)
    if open_any:
        audit.warn(A_FW, "FW-003", "%d rule(s) open a management port to every address" % len(open_any), short_list(open_any, 3),
                   "Add '-source <your IP or network>' to rules for SSH (22) and the web UI (8006).")
    nodes = host.listdir("/etc/pve/nodes")
    off = []
    for n in nodes:
        hs = fw_options(parse_pve_ini(host.read("/etc/pve/nodes/%s/host.fw" % n) or ""))
        if hs.get("enable") == "0":
            off.append(n)
    if off:
        audit.warn(A_FW, "FW-004", "Node firewall is switched off on: " + ", ".join(off),
                   fix="Node > Firewall > Options > Firewall = Yes.")


def check_backups(audit: Audit, host: Host) -> None:
    storage = host.read("/etc/pve/storage.cfg") or ""
    backup_targets = []
    cur = None
    for line in storage.splitlines():
        if line and not line.startswith((" ", "\t")) and ":" in line:
            cur = line.split(":", 1)[1].strip()
        elif cur and re.match(r"\s*content\s+.*\bbackup\b", line):
            backup_targets.append(cur)
    jobs_cfg = host.read("/etc/pve/jobs.cfg") or ""
    jobs = re.findall(r"^vzdump:\s*(\S+)", jobs_cfg, re.M)
    old = host.read("/etc/pve/vzdump.cron") or ""
    if old and re.search(r"^[^#\n]*vzdump", old, re.M):
        jobs.append("vzdump.cron")
    if not backup_targets:
        audit.warn(A_BAK, "BAK-001", "No storage is set up to hold backups",
                   fix="Datacenter > Storage: add a storage with content type 'VZDump backup file' (ideally Proxmox Backup Server on another machine).")
    else:
        audit.ok(A_BAK, "BAK-001", "Backup storage defined: " + ", ".join(backup_targets))
    if not jobs:
        audit.fail(A_BAK, "BAK-002", "No scheduled backup jobs", "Nothing is backed up automatically.",
                   "Datacenter > Backup > Add. Back up all guests daily and keep several copies.")
    else:
        audit.ok(A_BAK, "BAK-002", "%d scheduled backup job(s)" % len(jobs))
        for m in re.finditer(r"^vzdump:\s*(\S+)\n((?:[ \t]+.*\n?)*)", jobs_cfg, re.M):
            if re.search(r"^\s*enabled\s+0\b", m.group(2), re.M):
                audit.warn(A_BAK, "BAK-003", "Backup job %s is disabled" % m.group(1), fix="Enable it or delete it.")
    remote = re.findall(r"^(pbs|nfs|cifs|glusterfs|cephfs):", storage, re.M)
    local_only = backup_targets and all(re.search(r"^(dir|lvm|lvmthin|zfspool):\s*%s\b" % re.escape(t), storage, re.M) for t in backup_targets)
    if local_only and "pbs" not in remote:
        audit.info(A_BAK, "BAK-004", "All backups are stored on this host's own disks",
                   "A failed disk or a ransomware attack on the host takes the backups too.",
                   "Add a Proxmox Backup Server or a network share on a different machine.")


def check_cluster(audit: Audit, host: Host) -> None:
    text = host.read("/etc/pve/corosync.conf")
    if text is None:
        audit.info(A_CL, "CL-000", "Single node (no corosync.conf)")
        return
    nodes = re.findall(r"^\s*name:\s*(\S+)", text, re.M)
    audit.info(A_CL, "CL-001", "Cluster with %d node(s): %s" % (len(nodes), ", ".join(nodes)))
    has_qdevice = re.search(r"^\s*device\s*\{", text, re.M) is not None
    if len(nodes) == 2 and not has_qdevice:
        audit.warn(A_CL, "CL-002", "Two-node cluster without a QDevice",
                   "If one node goes down the other loses quorum and stops managing guests.",
                   "Add a third vote with a QDevice (pvecm qdevice setup).")
    cipher = re.search(r"^\s*crypto_cipher:\s*(\S+)", text, re.M)
    if cipher and cipher.group(1).lower() == "none":
        audit.fail(A_CL, "CL-003", "Cluster traffic is not encrypted (crypto_cipher none)",
                   fix="Set crypto_cipher: aes256 and crypto_hash: sha256 in totem, then raise config_version.")
    if len(nodes) >= 2 and not re.search(r"ring1_addr", text):
        audit.info(A_CL, "CL-004", "Only one cluster network link configured",
                   "A single failed switch cuts the cluster in two.", "Add a second link (ring1_addr) on another network.")


def check_guests(audit: Audit, host: Host) -> None:
    vms = host.glob("/etc/pve/qemu-server/*.conf") + host.glob("/etc/pve/nodes/*/qemu-server/*.conf")
    cts = host.glob("/etc/pve/lxc/*.conf") + host.glob("/etc/pve/nodes/*/lxc/*.conf")
    seen = set()
    vm_list = [p for p in vms if not (p in seen or seen.add(p))]
    ct_list = [p for p in cts if not (p in seen or seen.add(p))]
    if not vm_list and not ct_list:
        audit.info(A_GUEST, "GST-000", "No virtual machines or containers found")
        return
    audit.info(A_GUEST, "GST-001", "%d VM(s), %d container(s)" % (len(vm_list), len(ct_list)))
    priv, unconfined, args_vm, nofw, noback = [], [], [], [], []
    for p in ct_list:
        t = host.read(p) or ""
        c = parse_guest_conf(t)
        name = "CT %s" % p.rsplit("/", 1)[-1][:-5]
        if c.get("unprivileged", "0") != "1":
            priv.append(name)
        if re.search(r"^lxc\.apparmor\.profile\s*[:=]\s*unconfined", t, re.M) or \
                re.search(r"^lxc\.cap\.drop\s*[:=]\s*$", t, re.M) or re.search(r"^lxc\.mount\.auto\s*[:=].*sys:rw", t, re.M):
            unconfined.append(name)
        if c.get("backup") == "0" or re.search(r"(?:^|,)backup=0(?:,|$)", c.get("rootfs", "")):
            noback.append(name)
        if not re.search(r"firewall=1", c.get("net0", "")) and c.get("net0"):
            nofw.append(name)
    for p in vm_list:
        t = host.read(p) or ""
        c = parse_guest_conf(t)
        name = "VM %s" % p.rsplit("/", 1)[-1][:-5]
        if c.get("args"):
            args_vm.append(name)
        if c.get("net0") and "firewall=1" not in c["net0"]:
            nofw.append(name)
        if re.search(r"backup=0", c.get("scsi0", "") + c.get("virtio0", "") + c.get("sata0", "") + c.get("ide0", "")):
            noback.append(name)
    if unconfined:
        audit.fail(A_GUEST, "GST-002", "%d container(s) run without AppArmor confinement" % len(unconfined), short_list(unconfined, 5),
                   "Remove 'lxc.apparmor.profile: unconfined' and raw lxc.* overrides. They make a container escape trivial.")
    if priv:
        audit.warn(A_GUEST, "GST-003", "%d privileged container(s)" % len(priv), short_list(priv, 5),
                   "Root in a privileged container is root on the host if it escapes. Recreate as unprivileged where possible.")
    elif ct_list:
        audit.ok(A_GUEST, "GST-003", "All containers are unprivileged")
    if args_vm:
        audit.warn(A_GUEST, "GST-004", "%d VM(s) pass raw QEMU arguments (args:)" % len(args_vm), short_list(args_vm, 5),
                   "Raw arguments bypass Proxmox's safety defaults. Remove them unless you know why they are there.")
    if nofw:
        audit.info(A_GUEST, "GST-005", "%d guest(s) have a network card without the firewall flag" % len(nofw), short_list(nofw, 5),
                   "Tick 'Firewall' on the network device so datacenter and guest rules apply.")
    if noback:
        audit.info(A_GUEST, "GST-006", "%d guest(s) have a disk excluded from backups" % len(noback), short_list(noback, 5),
                   "Check that is intended.")


def check_certs(audit: Audit, host: Host, warn_days: int) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    for path, label in (("/etc/pve/local/pve-ssl.pem", "node certificate"),
                        ("/etc/pve/pve-root-ca.pem", "cluster CA certificate")):
        pem = host.read(path)
        cert = parse_certificate(pem or "")
        if not cert:
            continue
        left = days_left(cert["not_after"], now)
        if left < 0:
            audit.fail(A_SYS, "CRT-001", "The %s expired %d days ago" % (label, -left), path,
                       "Run: pvecm updatecerts --force   then   systemctl restart pveproxy")
        elif left <= warn_days:
            audit.warn(A_SYS, "CRT-002", "The %s expires in %d days" % (label, left), path,
                       "Run: pvecm updatecerts --force   or install a Let's Encrypt (ACME) certificate.")
        else:
            audit.ok(A_SYS, "CRT-001", "The %s is valid for %d more days" % (label, left))
    if host.exists("/etc/pve/local/pveproxy-ssl.pem"):
        audit.info(A_SYS, "CRT-003", "A custom web UI certificate is installed")
    else:
        audit.info(A_SYS, "CRT-003", "The web UI uses the self-signed Proxmox certificate",
                   "Browsers warn and users learn to click through.", "Datacenter > ACME: use Let's Encrypt for a trusted certificate.")


def check_host(audit: Audit, host: Host) -> None:
    ver = host.run(["pveversion"])
    if ver:
        audit.info(A_SYS, "SYS-000", ver.strip().splitlines()[0])
    src = "\n".join(host.read(p) or "" for p in
                    ["/etc/apt/sources.list"] + host.glob("/etc/apt/sources.list.d/*.list") + host.glob("/etc/apt/sources.list.d/*.sources"))
    enterprise = re.search(r"^[^#\n]*enterprise\.proxmox\.com/debian/pve", src, re.M) is not None
    nosub = re.search(r"^[^#\n]*download\.proxmox\.com/debian/pve", src, re.M) is not None
    if nosub and not enterprise:
        audit.info(A_SYS, "SYS-001", "Updates come from the no-subscription repository",
                   "It gets less testing than the enterprise repository.", "For production, buy a subscription and use the enterprise repository.")
    elif not nosub and not enterprise and src.strip():
        audit.warn(A_SYS, "SYS-001", "No Proxmox update repository is configured", fix="Add the pve-no-subscription or enterprise repository.")
    if host.exists("/etc/apt/apt.conf.d/20auto-upgrades") and 'Unattended-Upgrade "1"' in (host.read("/etc/apt/apt.conf.d/20auto-upgrades") or ""):
        audit.info(A_SYS, "SYS-002", "Unattended upgrades are on", "Fine for Debian security fixes; test Proxmox upgrades by hand.")
    else:
        audit.info(A_SYS, "SYS-002", "Updates are manual", fix="Check 'apt update && apt list --upgradable' weekly and subscribe to Proxmox security news.")
    mail = host.read("/etc/postfix/main.cf")
    if mail is not None and not re.search(r"^relayhost\s*=\s*\S+", mail, re.M):
        audit.info(A_SYS, "SYS-003", "No mail relay is set in Postfix",
                   "Proxmox sends backup failures and HA alerts by email, which may never leave this host.",
                   "Set a relayhost, and a notification target in Datacenter > Notifications.")


PVE_PORTS = {
    111: ("rpcbind", "WARN", "Proxmox installs rpcbind. Block 111 in the firewall unless you mount NFS exports."),
}


def run(args: argparse.Namespace) -> int:
    started = time.time()
    host = Host(args.root)
    audit = Audit(split_list(args.ignore))
    if not is_pve(host):
        audit.warn(A_SYS, "PVE-100", "This does not look like a Proxmox VE node", "/etc/pve does not exist.",
                   "Run it on the node as root, or pass --root DIR with a copy of /etc/pve.")
    else:
        check_access(audit, host)
        check_firewall(audit, host)
        check_backups(audit, host)
        check_cluster(audit, host)
        check_guests(audit, host)
        check_certs(audit, host, args.cert_warn_days)
    check_host(audit, host)
    audit_sshd(audit, host)
    audit_accounts(audit, host)
    public = audit_ports(audit, host, extra=PVE_PORTS)
    if 8006 in public:
        audit.info("Ports", "PORT-8006", "The Proxmox web UI (8006) listens on all interfaces",
                   "Normal for Proxmox, but it should not face the internet.",
                   "Allow 8006 only from your management network in the Proxmox firewall, or put it behind a VPN.")
    report = build_report("proxmox-guard", __version__, audit, args.root if not host.live else "this node", started)
    return emit(report, args)
