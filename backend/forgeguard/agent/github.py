"""Thin GitHub REST client (issues, PRs, comments) plus git helpers that never persist the token."""

from __future__ import annotations

import base64
import re
import subprocess
from dataclasses import dataclass
from typing import Any

import httpx

ISSUE_URL = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)/(?:issues|pull)/(\d+)", re.I)
SHORT_REF = re.compile(r"^([\w.-]+)/([\w.-]+)#(\d+)$")


@dataclass
class IssueRef:
    owner: str
    repo: str
    number: int

    @property
    def full(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}/issues/{self.number}"


def parse_issue(ref: str) -> IssueRef:
    ref = ref.strip()
    m = ISSUE_URL.search(ref) or SHORT_REF.match(ref)
    if not m:
        raise ValueError("expected a GitHub issue URL (https://github.com/owner/repo/issues/12) or owner/repo#12")
    return IssueRef(m.group(1), m.group(2).removesuffix(".git"), int(m.group(3)))


class GitHubError(RuntimeError):
    pass


class GitHub:
    API = "https://api.github.com"

    def __init__(self, token: str = "", timeout: float = 20.0):
        self.token = token
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "forgeguard-agent"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http = httpx.AsyncClient(base_url=self.API, headers=headers, timeout=timeout)

    async def close(self) -> None:
        await self.http.aclose()

    async def _req(self, method: str, path: str, **kw) -> Any:
        r = await self.http.request(method, path, **kw)
        if r.status_code >= 400:
            try:
                msg = r.json().get("message", r.text)
            except Exception:
                msg = r.text
            raise GitHubError(f"GitHub {method} {path} -> {r.status_code}: {msg}")
        return r.json() if r.content else {}

    async def viewer(self) -> dict[str, Any] | None:
        if not self.token:
            return None
        r = await self.http.get("/user")
        if r.status_code != 200:
            return None
        return {"login": r.json().get("login"), "scopes": r.headers.get("x-oauth-scopes", "")}

    async def repo(self, full: str) -> dict[str, Any]:
        return await self._req("GET", f"/repos/{full}")

    async def issue(self, ref: IssueRef) -> dict[str, Any]:
        return await self._req("GET", f"/repos/{ref.full}/issues/{ref.number}")

    async def comments(self, ref: IssueRef, limit: int = 20) -> list[dict[str, Any]]:
        return await self._req("GET", f"/repos/{ref.full}/issues/{ref.number}/comments", params={"per_page": limit})

    async def issues(self, full: str, limit: int = 30) -> list[dict[str, Any]]:
        items = await self._req("GET", f"/repos/{full}/issues", params={"state": "open", "per_page": limit})
        return [i for i in items if "pull_request" not in i]

    async def comment(self, ref: IssueRef, body: str) -> dict[str, Any]:
        return await self._req("POST", f"/repos/{ref.full}/issues/{ref.number}/comments", json={"body": body})

    async def fork(self, full: str, timeout: float = 90.0) -> str:
        """Fork into the token owner's account and wait until it is ready; returns owner/name."""
        import asyncio

        f = await self._req("POST", f"/repos/{full}/forks", json={"default_branch_only": True})
        name = f["full_name"]
        waited = 0.0
        while waited < timeout:
            r = await self.http.get(f"/repos/{name}")
            if r.status_code == 200 and r.json().get("size", 0) >= 0:
                return name
            await asyncio.sleep(3)
            waited += 3
        return name

    async def create_pr(self, full: str, head: str, base: str, title: str, body: str) -> dict[str, Any]:
        return await self._req("POST", f"/repos/{full}/pulls", json={"head": head, "base": base, "title": title, "body": body})


def _auth_args(token: str) -> list[str]:
    if not token:
        return []
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return ["-c", f"http.extraheader=AUTHORIZATION: basic {basic}"]


def git(args: list[str], cwd: str, token: str = "", timeout: int = 300) -> str:
    """Run git; the token travels only in a one-shot header, never in the URL or .git/config."""
    r = subprocess.run(["git", *_auth_args(token), *args], cwd=cwd, capture_output=True, text=True, timeout=timeout,
                       env={"GIT_TERMINAL_PROMPT": "0", "PATH": __import__("os").environ.get("PATH", ""),
                            "HOME": __import__("os").environ.get("HOME", __import__("os").environ.get("USERPROFILE", "")),
                            "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")})
    if r.returncode != 0:
        msg = (r.stderr or r.stdout).strip()
        if token:
            msg = msg.replace(token, "***")
        raise GitHubError(f"git {' '.join(args[:2])} failed: {msg[-500:]}")
    return r.stdout
