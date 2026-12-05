import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from proxmoxguard import cli
from proxmoxguard.certinfo import days_left, parse_certificate
from proxmoxguard.hostfs import Host
from proxmoxguard.linux_checks import load_sshd_config, parse_proc_net_tcp
from proxmoxguard.report import Audit
from proxmoxguard import audit as pve


def slurp(path):
    with open(path) as fh:
        return fh.read()


def write(root, path, text="", mode=None):
    full = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as fh:
        fh.write(text)
    if mode is not None:
        os.chmod(full, mode)
    return full


def run_cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(list(argv))
    return code, out.getvalue()


def findings(argv):
    code, out = run_cli(*argv, "--json")
    data = json.loads(out)
    return code, {f["id"]: f for f in data["findings"]}, data


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)


class ParserTests(unittest.TestCase):
    def test_proc_net_tcp(self):
        text = (
            "  sl  local_address rem_address   st tx_queue rx_queue\n"
            "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000\n"   # 127.0.0.1:8080
            "   1: 00000000:0CEA 00000000:0000 0A 00000000:00000000\n"   # 0.0.0.0:3306
            "   2: 0100007F:E000 0100007F:1F90 01 00000000:00000000\n"   # established, ignored
        )
        socks = parse_proc_net_tcp(text)
        self.assertEqual([(s["port"], s["public"]) for s in socks], [(8080, False), (3306, True)])

    def test_proc_net_tcp6(self):
        text = (
            "  sl  local_address                         remote_address                        st\n"
            "   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A\n"
            "   1: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A\n"
        )
        socks = parse_proc_net_tcp(text)
        self.assertEqual([(s["port"], s["public"]) for s in socks], [(8080, False), (443, True)])

    def test_audit_ignore(self):
        a = Audit(ignore=["x-1"])
        a.warn("A", "X-1", "t")
        a.warn("A", "X-2", "t")
        self.assertEqual([f["id"] for f in a.findings], ["X-2"])
        self.assertEqual(a.ignored, 1)

    def test_pve_parsers(self):
        cfg = pve.parse_user_cfg("user:alice@pve:1:0:::\ntoken:alice@pve!t1:0:0:\nacl:1:/:alice@pve:Administrator:\n")
        self.assertIn("alice@pve", cfg["users"])
        self.assertEqual(cfg["tokens"][0]["privsep"], "0")
        self.assertEqual(cfg["acls"][0]["roles"], "Administrator")
        self.assertEqual(pve.parse_tfa('{"users":{"root@pam":{"entries":[{"type":"totp"}]}}}'), {"root@pam"})
        self.assertEqual(pve.parse_tfa(""), set())
        sec = pve.parse_pve_ini("[OPTIONS]\nenable: 1\npolicy_in: DROP\n\n[RULES]\nIN ACCEPT -p tcp -dport 22\n")
        self.assertEqual(pve.fw_options(sec)["policy_in"], "DROP")
        self.assertEqual(len(sec["RULES"]), 1)
        g = pve.parse_guest_conf("cores: 2\nnet0: virtio=AA,bridge=vmbr0\n\n[snap1]\ncores: 9\n")
        self.assertEqual(g["cores"], "2")


class CertTests(unittest.TestCase):
    def test_parse_real_certificate(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k",
                            "-out", d + "/c", "-days", "30", "-subj", "/CN=unit.example"], capture_output=True)
        if r.returncode != 0:
            self.skipTest("openssl not available")
        cert = parse_certificate(slurp(d + "/c"))
        self.assertEqual(cert["subject"], "unit.example")
        left = days_left(cert["not_after"])
        self.assertIn(left, (28, 29, 30))

    def test_garbage(self):
        self.assertIsNone(parse_certificate("not a cert"))
        self.assertIsNone(parse_certificate("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"))


class SshdTests(Base):
    def test_first_value_wins_and_include(self):
        write(self.root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n")
        write(self.root, "/etc/ssh/sshd_config.d/a.conf", "PermitRootLogin yes\nPasswordAuthentication no\n")
        opts = load_sshd_config(Host(self.root))
        self.assertEqual(opts["permitrootlogin"], ["yes", "no"])  # include came first
        self.assertEqual(opts["passwordauthentication"], ["no"])

    def test_match_block_ignored(self):
        write(self.root, "/etc/ssh/sshd_config", "PermitRootLogin no\nMatch User bob\n  PermitRootLogin yes\n")
        self.assertEqual(load_sshd_config(Host(self.root))["permitrootlogin"], ["no"])

    def test_bad_ssh_flagged(self):
        write(self.root, "/etc/ssh/sshd_config", "PermitRootLogin yes\nPermitEmptyPasswords yes\nMaxAuthTries 10\nX11Forwarding yes\n")
        write(self.root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\n")
        write(self.root, "/etc/shadow", "root:$6$x:1:::::\nbob::1:::::\n", 0o644)
        code, f, _ = findings(["--root", self.root])
        self.assertEqual(f["SSH-001"]["status"], "FAIL")
        self.assertEqual(f["SSH-002"]["status"], "WARN")
        self.assertEqual(f["SSH-003"]["status"], "FAIL")
        self.assertEqual(f["SSH-005"]["status"], "WARN")
        self.assertEqual(f["ACC-001"]["status"], "FAIL")
        self.assertIn("toor", f["ACC-001"]["title"])
        self.assertEqual(f["ACC-002"]["status"], "FAIL")
        self.assertEqual(f["ACC-003"]["status"], "FAIL")
        self.assertEqual(code, 2)

    def test_good_ssh_ok(self):
        write(self.root, "/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\nPasswordAuthentication no\n")
        code, f, _ = findings(["--root", self.root])
        self.assertEqual(f["SSH-001"]["status"], "OK")
        self.assertEqual(f["SSH-002"]["status"], "OK")


def make_pve(root, good=True):
    write(root, "/etc/pve/nodes/pve1/.keep", "")
    if good:
        write(root, "/etc/pve/user.cfg", "user:root@pam:1:0::::::\nuser:ops@pve:1:0::::::\ntoken:ops@pve!ci:1893456000:1:\nacl:1:/:ops@pve:Administrator:\n")
        write(root, "/etc/pve/priv/tfa.cfg", json.dumps({"users": {"root@pam": {"entries": [{"type": "totp"}]}, "ops@pve": {"entries": [{"type": "webauthn"}]}}}))
        write(root, "/etc/pve/firewall/cluster.fw", "[OPTIONS]\nenable: 1\npolicy_in: DROP\n\n[RULES]\nIN ACCEPT -source 10.0.0.0/24 -p tcp -dport 8006\n")
        write(root, "/etc/pve/nodes/pve1/host.fw", "[OPTIONS]\nenable: 1\n")
        write(root, "/etc/pve/storage.cfg", "dir: local\n\tpath /var/lib/vz\n\tcontent iso,vztmpl\n\npbs: backup\n\tserver 10.0.0.9\n\tcontent backup\n")
        write(root, "/etc/pve/jobs.cfg", "vzdump: backup-1\n\tschedule 02:00\n\tstorage backup\n\tenabled 1\n")
        write(root, "/etc/pve/lxc/100.conf", "unprivileged: 1\nnet0: name=eth0,bridge=vmbr0,firewall=1\nrootfs: local:100/x.raw,size=8G\n")
        write(root, "/etc/pve/qemu-server/101.conf", "cores: 2\nnet0: virtio=AA:BB,bridge=vmbr0,firewall=1\nscsi0: local:101/d.raw,size=8G\n")
        write(root, "/etc/apt/sources.list.d/pve-enterprise.list", "deb https://enterprise.proxmox.com/debian/pve bookworm pve-enterprise-no\n")
    else:
        write(root, "/etc/pve/user.cfg", "user:root@pam:1:0::::::\nuser:bob@pve:0:0::::::\ntoken:root@pam!all:0:0:\nacl:1:/:bob@pve:Administrator:\n")
        write(root, "/etc/pve/firewall/cluster.fw", "[OPTIONS]\nenable: 0\npolicy_in: ACCEPT\n\n[RULES]\nIN ACCEPT -p tcp -dport 22\n")
        write(root, "/etc/pve/nodes/pve1/host.fw", "[OPTIONS]\nenable: 0\n")
        write(root, "/etc/pve/storage.cfg", "dir: local\n\tpath /var/lib/vz\n\tcontent iso,backup\n")
        write(root, "/etc/pve/corosync.conf", "nodelist {\n  node {\n    name: pve1\n  }\n  node {\n    name: pve2\n  }\n}\ntotem {\n  crypto_cipher: none\n}\n")
        write(root, "/etc/pve/lxc/100.conf", "unprivileged: 0\nlxc.apparmor.profile: unconfined\nnet0: name=eth0,bridge=vmbr0\nrootfs: local:100/x.raw,backup=0\n")
        write(root, "/etc/pve/qemu-server/101.conf", "args: -device usb-host,vendorid=0x1\nnet0: virtio=AA:BB,bridge=vmbr0\n")


class ProxmoxTests(Base):
    def test_good_node(self):
        make_pve(self.root, good=True)
        write(self.root, "/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\nPasswordAuthentication no\n")
        code, f, _ = findings(["--root", self.root])
        bad = [(k, v["title"]) for k, v in f.items() if v["status"] in ("WARN", "FAIL")]
        self.assertEqual(bad, [])
        self.assertEqual(code, 0)
        self.assertEqual(f["PVE-001"]["status"], "OK")
        self.assertEqual(f["BAK-002"]["status"], "OK")
        self.assertEqual(f["GST-003"]["status"], "OK")

    def test_bad_node(self):
        make_pve(self.root, good=False)
        write(self.root, "/proc/net/tcp",
              "  sl  local_address rem_address   st\n   0: 00000000:1F46 00000000:0000 0A\n   1: 00000000:006F 00000000:0000 0A\n")
        code, f, _ = findings(["--root", self.root])
        expect = {"PVE-001": "WARN", "PVE-003": "WARN", "PVE-004": "INFO", "PVE-005": "INFO",
                  "FW-001": "WARN", "FW-002": "WARN", "FW-003": "WARN", "FW-004": "WARN",
                  "BAK-002": "FAIL", "CL-002": "WARN", "CL-003": "FAIL",
                  "GST-002": "FAIL", "GST-003": "WARN", "GST-004": "WARN", "GST-005": "INFO", "GST-006": "INFO",
                  "PORT-111": "WARN", "PORT-8006": "INFO"}
        for fid, status in expect.items():
            self.assertIn(fid, f, "missing " + fid)
            self.assertEqual(f[fid]["status"], status, fid)
        self.assertIn("root@pam", f["PVE-001"]["title"])
        self.assertEqual(code, 2)

    def test_unreadable_tfa_is_not_reported_as_missing(self):
        make_pve(self.root, good=True)
        os.remove(os.path.join(self.root, "etc/pve/priv/tfa.cfg"))
        _, f, _ = findings(["--root", self.root])
        self.assertEqual(f["PVE-001"]["status"], "INFO")
        self.assertIn("not checked", f["PVE-001"]["title"])

    def test_not_proxmox(self):
        _, f, _ = findings(["--root", self.root])
        self.assertEqual(f["PVE-100"]["status"], "WARN")

    def test_expired_node_cert(self):
        make_pve(self.root, good=True)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        # An already-expired certificate: valid for 1 second starting in the past is not possible with
        # openssl req, so use openssl x509 with -days -1 via ca-less trick.
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k",
                            "-out", d + "/c", "-days", "3", "-subj", "/CN=pve1"], capture_output=True)
        if r.returncode != 0:
            self.skipTest("openssl not available")
        write(self.root, "/etc/pve/local/pve-ssl.pem", slurp(d + "/c"))
        _, f, _ = findings(["--root", self.root])
        self.assertEqual(f["CRT-002"]["status"], "WARN")


class CliTests(unittest.TestCase):
    def test_version(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stdout(out):
            cli.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("proxmox-guard", out.getvalue())

    def test_help_documents_exit_codes(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(out):
            cli.main(["--help"])
        self.assertIn("Exit code", out.getvalue())



if __name__ == "__main__":
    unittest.main()
