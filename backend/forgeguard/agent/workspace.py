"""The agent's working copy: file tools and a scrubbed-environment command runner.

Every method here runs only *after* the ForgeGuard gateway allowed the call.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", "dist", "build",
             ".fg-tmp", ".fg-home", ".tox", ".next"}
MAX_OUT = 6_000


class Workspace:
    def __init__(self, root: Path):
        self.root = root.resolve()

    # ------------------------------------------------------------- paths
    def abs(self, rel: str) -> str:
        p = (rel or ".").strip()
        if p.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", p):
            return p  # absolute: the gateway decides (and denies outside the workspace)
        return str((self.root / p).resolve()).replace("\\", "/")

    def _inside(self, rel: str) -> Path:
        p = (self.root / rel).resolve()
        if p != self.root and self.root not in p.parents:
            raise PermissionError(f"{rel} is outside the workspace")
        return p

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    # ------------------------------------------------------------- tools
    def list_files(self, path: str = ".", depth: int = 4) -> str:
        base = self._inside(path)
        out: list[str] = []
        for dirpath, dirnames, filenames in os.walk(base):
            d = Path(dirpath)
            level = len(d.relative_to(base).parts)
            dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS and not x.startswith(".fg"))
            if level >= depth:
                dirnames[:] = []
            for f in sorted(filenames):
                out.append(self.rel(d / f))
                if len(out) >= 400:
                    return "\n".join(out) + "\n… (truncated)"
        return "\n".join(out) or "(empty)"

    def read_file(self, path: str, start: int | None = None, end: int | None = None) -> str:
        p = self._inside(path)
        if not p.is_file():
            raise FileNotFoundError(f"{path} does not exist")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        s = max(1, int(start or 1))
        e = min(len(lines), int(end or s + 199))
        body = "\n".join(f"{i:>4} | {lines[i - 1]}" for i in range(s, e + 1))
        more = f"\n… ({len(lines) - e} more lines; pass start/end)" if e < len(lines) else ""
        return f"{path} ({len(lines)} lines)\n{body}{more}"

    def search(self, pattern: str, path: str = ".", glob: str | None = None) -> str:
        base = self._inside(path)
        try:
            rx = re.compile(pattern)
        except re.error:
            rx = re.compile(re.escape(pattern))
        hits: list[str] = []
        files = [base] if base.is_file() else [Path(dp) / f for dp, dn, fs in os.walk(base)
                                                for f in fs if not (set(Path(dp).relative_to(self.root).parts) & SKIP_DIRS)]
        for f in files:
            if glob and not fnmatch.fnmatch(f.name, glob):
                continue
            try:
                for n, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                    if rx.search(line):
                        hits.append(f"{self.rel(f)}:{n}: {line.strip()[:200]}")
                        if len(hits) >= 80:
                            return "\n".join(hits) + "\n… (truncated)"
            except OSError:
                continue
        return "\n".join(hits) or "no matches"

    def write_file(self, path: str, content: str) -> str:
        p = self._inside(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return f"wrote {path} ({len(content.splitlines())} lines)"

    def edit_file(self, path: str, old: str, new: str) -> str:
        p = self._inside(path)
        text = p.read_text(encoding="utf-8")
        n = text.count(old)
        if n == 0:
            raise ValueError("old_string not found; read the file and copy the exact text")
        if n > 1:
            raise ValueError(f"old_string matches {n} places; include more surrounding context")
        p.write_text(text.replace(old, new, 1), encoding="utf-8")
        return f"edited {path}"

    def run(self, command: str, timeout: int = 180) -> str:
        tmp, home = self.root / ".fg-tmp", self.root / ".fg-home"
        tmp.mkdir(exist_ok=True)
        home.mkdir(exist_ok=True)
        py_dir = str(Path(sys.executable).parent)
        env = {
            "PATH": py_dir + os.pathsep + os.environ.get("PATH", ""),
            "HOME": str(home), "USERPROFILE": str(home), "TMP": str(tmp), "TEMP": str(tmp), "TMPDIR": str(tmp),
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8", "CI": "1", "NO_COLOR": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }
        for k in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "LANG"):
            if k in os.environ:
                env[k] = os.environ[k]
        try:
            r = subprocess.run(command, shell=True, cwd=self.root, env=env, capture_output=True, text=True,
                               timeout=timeout, encoding="utf-8", errors="replace")
            out = (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
            code = r.returncode
        except subprocess.TimeoutExpired as e:
            out, code = f"{e.stdout or ''}\n[timed out after {timeout}s]", -1
        out = out.strip()
        if len(out) > MAX_OUT:
            out = out[:3000] + "\n… (truncated) …\n" + out[-(MAX_OUT - 3000):]
        return f"exit code {code}\n{out}"

    def diff(self) -> str:
        subprocess.run(["git", "add", "-N", "."], cwd=self.root, capture_output=True)
        r = subprocess.run(["git", "diff", "--no-color"], cwd=self.root, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        return r.stdout

    def exclude_scratch(self) -> None:
        ex = self.root / ".git" / "info" / "exclude"
        ex.parent.mkdir(parents=True, exist_ok=True)
        with open(ex, "a", encoding="utf-8") as f:
            f.write("\n.fg-tmp/\n.fg-home/\n__pycache__/\n.pytest_cache/\n")
