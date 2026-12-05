"""Read a Linux host's files, optionally under a fake root.

Every path a check reads goes through ``Host`` so a test can point ``--root`` at a
folder of sample files. Commands only run on a live host, never against a fake root,
because their output would describe this machine.
"""
from __future__ import annotations

import glob as _glob
import os
import subprocess
from typing import Dict, List, Optional


class Host:
    def __init__(self, root: str = "/") -> None:
        self.root = os.path.abspath(root)

    @property
    def live(self) -> bool:
        return self.root == os.path.abspath(os.sep)

    def p(self, path: str) -> str:
        if self.live:
            return path
        return os.path.join(self.root, path.lstrip("/"))

    def read(self, path: str, limit: int = 2000000) -> Optional[str]:
        try:
            with open(self.p(path), "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(limit)
        except OSError:
            return None

    def exists(self, path: str) -> bool:
        return os.path.exists(self.p(path))

    def isdir(self, path: str) -> bool:
        return os.path.isdir(self.p(path))

    def listdir(self, path: str) -> List[str]:
        try:
            return sorted(os.listdir(self.p(path)))
        except OSError:
            return []

    def glob(self, pattern: str) -> List[str]:
        """Glob a virtual path; results are virtual paths again."""
        found = _glob.glob(self.p(pattern))
        if self.live:
            return sorted(found)
        prefix = self.root.rstrip(os.sep)
        return sorted(f[len(prefix):] if f.startswith(prefix) else f for f in found)

    def mode(self, path: str) -> Optional[int]:
        try:
            return os.stat(self.p(path)).st_mode & 0o7777
        except OSError:
            return None

    def run(self, cmd: List[str], timeout: float = 10.0) -> Optional[str]:
        """Run a command, only on a live host. None when it cannot run."""
        if not self.live:
            return None
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
        except (OSError, subprocess.SubprocessError):
            return None
        return proc.stdout.decode("utf-8", "replace")


def parse_keyvalue(text: str, sep: str = "=") -> Dict[str, str]:
    """``key=value`` lines (cpanel.config, csf.conf style). Last one wins. Quotes are stripped."""
    out: Dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or sep not in line:
            continue
        key, _, value = line.partition(sep)
        value = value.strip()
        if "#" in value and not value.startswith(("'", '"')):
            value = value.split("#", 1)[0].strip()
        out[key.strip()] = value.strip("'\"")
    return out
