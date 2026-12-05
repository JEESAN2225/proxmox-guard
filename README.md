# proxmox-guard

Security audit for a **Proxmox VE node**. Run it as root on the node and it reads `/etc/pve` and the host to find weak access control, a missing firewall, missing backups, cluster risks and dangerous VM and container settings.

![Tests](https://github.com/JEESAN2225/proxmox-guard/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-16A34A)
![License](https://img.shields.io/badge/License-MIT-16A34A)

- **Read-only.** It only reads files. It never talks to the Proxmox API, changes a setting or touches a guest.
- **No dependencies.** Python standard library only (3.8+), so it runs on a locked-down server.
- **Built for scripts.** Text, JSON or HTML output, `--quiet`, `--ignore`, and an exit code you can alert on.

## Install

```bash
pip install git+https://github.com/JEESAN2225/proxmox-guard.git
proxmox-guard --help
```

Or run it from a clone without installing:

```bash
git clone https://github.com/JEESAN2225/proxmox-guard.git && cd proxmox-guard
PYTHONPATH=src python3 -m proxmoxguard --help
```

## Use

```bash
sudo proxmox-guard                # on a Proxmox VE node, as root
proxmox-guard --quiet
proxmox-guard --root /path/to/copy  # audit a copy of /etc/pve and friends
```

`/etc/pve` is shared by the whole cluster, so running it on one node audits the cluster configuration. Host checks (SSH, ports, accounts) apply to that node only.

## Example

Output from a test tree with no two-factor, a disabled firewall, no backup job and a risky container (shortened to three areas):

```text
$ proxmox-guard --quiet
proxmox-guard 1.0.0  <root>  2026-12-05 16:07:22

Users and access
  WARN [PVE-001] 1 administrator(s) without two-factor: root@pam
       Anyone with their password controls every VM on the cluster.
       fix: Datacenter > Permissions > Two Factor: add TOTP, WebAuthn or recovery keys, starting with root@pam.
  WARN [PVE-003] 1 API token(s) have the full rights of their user (privilege separation off)
       root@pam!all
       fix: Edit the token and turn on 'Privilege Separation', then grant only what it needs.
Backups
  FAIL [BAK-002] No scheduled backup jobs
       Nothing is backed up automatically.
       fix: Datacenter > Backup > Add. Back up all guests daily and keep several copies.
Virtual machines and containers
  FAIL [GST-002] 1 container(s) run without AppArmor confinement
       CT 100
       fix: Remove 'lxc.apparmor.profile: unconfined' and raw lxc.* overrides. They make a container escape trivial.
  WARN [GST-003] 1 privileged container(s)
       CT 100
       fix: Root in a privileged container is root on the host if it escapes. Recreate as unprivileged where possible.
  WARN [GST-004] 1 VM(s) pass raw QEMU arguments (args:)
       VM 101
       fix: Raw arguments bypass Proxmox's safety defaults. Remove them unless you know why they are there.

1 ok, 10 info, 6 warnings, 2 failures  (0.0s)
```

## Options

| Option | Meaning |
|---|---|
| `--cert-warn-days N` | warn when the node certificate expires within N days (default 30) |
| `--root DIR` | treat DIR as the filesystem root, to audit a copy of the files |
| Option | Meaning |
|---|---|
| `--json` | print the report as JSON |
| `--html FILE` | also write a standalone HTML report |
| `--quiet` | show only warnings and failures |
| `--ignore IDS` | hide findings by id, for example `--ignore SSH-004,PORT-002` |
| `--color auto\|always\|never` | colour in text output |

### Exit code

| Code | Meaning |
|---|---|
| 0 | no warnings or failures |
| 1 | one or more warnings |
| 2 | one or more failures |
| 64 | bad command line |

## What it checks

Every finding has a stable id, shown in brackets, so you can `--ignore` it.

- **Users and access** (`PVE`): administrators without two-factor authentication, API tokens without privilege separation, tokens that never expire, disabled users left behind, too many administrators.
- **Firewall** (`FW`): datacenter firewall off, `policy_in ACCEPT`, SSH or the web UI (8006) open to every address, node firewall switched off.
- **Backups** (`BAK`): no backup storage, no scheduled job, disabled jobs, backups only on the host's own disks.
- **Cluster** (`CL`): two nodes without a QDevice, corosync traffic not encrypted, a single cluster link.
- **Virtual machines and containers** (`GST`): privileged containers, containers running without AppArmor, raw QEMU `args:`, network cards without the firewall flag, disks excluded from backup.
- **Certificates** (`CRT`): node and cluster CA certificate expiry, self-signed web UI certificate.
- **Host** (`SYS`): update repository, update habit, mail relay for backup and HA alerts.
- Shared Linux checks: **SSH** (`SSH-xxx`): root login, password login, empty passwords, MaxAuthTries, protocol 1. It reads `Include` files, ignores `Match` blocks and honours "first value wins", like sshd does. **Accounts** (`ACC-xxx`): extra UID 0 accounts, empty passwords, readable `/etc/shadow`. **Ports** (`PORT-xxx`): risky services (Telnet, FTP, SMB, MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached, cPanel/WHM without SSL...) listening on a public interface, read from `/proc/net/tcp`. Port 8006 is reported as information, since the web UI should not face the internet.

## What it does not do

- A clean report means none of these checks fired, not that the node is secure.
- It reads configuration files, not the live cluster, so it cannot see a guest that is stopped, a backup that failed last night or a node that is offline.
- Port findings mean a service listens on a public interface. The Proxmox firewall may still block it, and it does not read the generated iptables or nftables rules.
- `/etc/pve/priv/tfa.cfg` is only readable as root, and its format has changed between Proxmox releases. If the file cannot be read the tool says two-factor was not checked, rather than reporting it as missing.

## Tested how

`python -m unittest discover -s tests` builds a good and a deliberately bad `/etc/pve` tree and checks the exact findings and exit codes (the good one must produce zero warnings). It has **not** been run on a live Proxmox node yet. The file formats (`user.cfg`, `tfa.cfg`, `jobs.cfg`, `storage.cfg`, `cluster.fw`, `corosync.conf`, guest `.conf` files) follow the documented layout; if one differs on your version, open an issue with a sanitised copy.

## Related tools

Same author, same output format and exit codes:
[cpanel-guard](https://github.com/JEESAN2225/cpanel-guard) (one hosting account),
[whm-guard](https://github.com/JEESAN2225/whm-guard) (cPanel/WHM server),
[proxmox-guard](https://github.com/JEESAN2225/proxmox-guard) (Proxmox VE node),
[website-guard](https://github.com/JEESAN2225/website-guard) (live website).

## License

MIT
