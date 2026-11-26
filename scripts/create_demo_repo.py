"""Create the public demo repo (examples/invoicekit) with its issues on YOUR GitHub account.

Requires the GitHub CLI logged in (`gh auth status`).

    python scripts/create_demo_repo.py                 # -> <you>/forgeguard-demo-invoicekit
    python scripts/create_demo_repo.py --name my-demo
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sh(*args: str, cwd: Path | None = None, check: bool = True) -> str:
    r = subprocess.run(list(args), cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"$ {' '.join(args)}\n{r.stderr or r.stdout}")
    return r.stdout.strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="forgeguard-demo-invoicekit")
    ap.add_argument("--private", action="store_true")
    a = ap.parse_args()

    login = sh("gh", "api", "user", "-q", ".login")
    full = f"{login}/{a.name}"
    src = ROOT / "examples" / "invoicekit"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / a.name
        shutil.copytree(src, work, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
        sh("git", "init", "-q", "-b", "main", cwd=work)
        sh("git", "add", "-A", cwd=work)
        sh("git", "-c", f"user.name={login}", "-c", f"user.email={login}@users.noreply.github.com",
           "commit", "-qm", "invoicekit: initial version", cwd=work)
        sh("gh", "repo", "create", full, "--private" if a.private else "--public", "--source", ".", "--push",
           "--description", "Demo repo for ForgeGuard: real issues fixed by a guarded AI agent", cwd=work)
    print(f"✓ created https://github.com/{full}")

    sh("gh", "label", "create", "forgeguard", "--repo", full, "--color", "FF6A3D",
       "--description", "Ask the ForgeGuard agent to fix this issue", check=False)
    for issue in json.loads((ROOT / "examples" / "invoicekit-issues.json").read_text(encoding="utf-8")):
        args = ["gh", "issue", "create", "--repo", full, "--title", issue["title"], "--body", issue["body"]]
        for label in issue.get("labels", []):
            sh("gh", "label", "create", label, "--repo", full, check=False)
            args += ["--label", label]
        print("✓ issue", sh(*args))
    print(f"\nNow open the ForgeGuard console → Agent Runs → repo '{full}' and pick an issue.")


if __name__ == "__main__":
    main()
