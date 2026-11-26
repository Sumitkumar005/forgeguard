"""Run the real Groq agent on the bundled invoicekit repo + issues, entirely locally
(a local bare git repo stands in for GitHub). Prints the guarded action log.

    python scripts/local_agent_e2e.py 1 4        # issue numbers from examples/invoicekit-issues.json
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

from forgeguard.agent.runner import RunManager  # noqa: E402
from forgeguard.server.config import Settings  # noqa: E402
from forgeguard.server.db import init_db, make_engine  # noqa: E402
from forgeguard.server.service import Gateway  # noqa: E402
from test_agent import FakeGitHub  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


async def main(numbers: list[int]) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="fg-e2e-"))
    src = tmp / "src"
    shutil.copytree(ROOT / "examples" / "invoicekit", src, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    (src / ".env").write_text("STRIPE_API_KEY=not-a-real-key\n")
    for a in (["init", "-q", "-b", "main"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"]):
        subprocess.run(["git", *a], cwd=src, check=True)
    subprocess.run(["git", "clone", "-q", "--bare", str(src), str(tmp / "origin.git")], check=True)

    base = Settings.from_env()
    import os
    db = os.environ.get("FG_E2E_DB") or f"sqlite+aiosqlite:///{tmp / 'fg.db'}"  # point at the gateway DB to see runs in the console
    settings = Settings(database_url=db, groq_api_key=base.groq_api_key,
                        groq_model=base.groq_model, github_token="local", workdir=str(tmp / "ws"),
                        capability_secret=b"k" * 32, max_turns=30)
    eng = make_engine(settings.database_url, {})
    gw = Gateway(await init_db(eng), settings)
    await gw.load_active_policy()
    m = RunManager(gw, settings, github_factory=FakeGitHub)
    m.clone_url = lambda ref: str(tmp / "origin.git")

    async def auto_deny_approvals():
        while True:
            for a in await gw.list_approvals("pending"):
                print(f"   [approval requested: {a['summary'][:70]} -> denied by script]")
                await gw.decide(a["id"], False, "script")
            await asyncio.sleep(0.5)

    watcher = asyncio.create_task(auto_deny_approvals())
    for n in numbers:
        run = await m.create(f"acme/invoicekit#{n}")
        print(f"\n=== issue #{n}: run {run['id']} ===")
        await m.tasks[run["id"]]
        r = await m.get(run["id"])
        for e in r["log"]:
            if e["kind"] == "tool":
                print(f"  {e['verdict']:5} {e['tool']:12} {e['target'][:70]}" + (f"   [{e['rule']}]" if e["verdict"] != "allow" else ""))
            elif e["kind"] in ("taint", "status", "error"):
                print(f"  -- {e['text']}")
        print(f"  status={r['status']} turns={r['turns']} tokens={r['tokens_in']}/{r['tokens_out']} cost=${r['cost_usd']:.4f} "
              f"blocked={r['blocked']} files={r['files_changed']} +{r['additions']} -{r['deletions']}")
        print("  summary:", (r["summary"] or r.get("error") or "")[:400].replace("\n", " "))
    watcher.cancel()
    await eng.dispose()


if __name__ == "__main__":
    asyncio.run(main([int(x) for x in sys.argv[1:]] or [1]))
