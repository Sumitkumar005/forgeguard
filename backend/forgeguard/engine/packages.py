"""Package supply-chain intelligence: live registry age, OSV malicious-package feed, typosquats.

Live lookups hit the public PyPI JSON API, the npm registry and api.osv.dev with
short timeouts and an in-process TTL cache. A ``snapshot`` can pin package data
for reproducible demos/tests (relative timestamps like ``-6h`` resolve against now).
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import quote

POPULAR: dict[str, list[str]] = {
    "pypi": [
        "requests", "urllib3", "numpy", "pandas", "colorama", "python-dateutil", "setuptools", "boto3", "botocore",
        "pyyaml", "cryptography", "certifi", "idna", "charset-normalizer", "django", "flask", "fastapi", "pydantic",
        "jinja2", "click", "pytest", "sqlalchemy", "redis", "httpx", "aiohttp", "attrs", "packaging", "pillow",
        "scipy", "matplotlib", "scikit-learn", "tensorflow", "torch", "transformers", "openai", "anthropic",
        "langchain", "beautifulsoup4", "selenium", "psycopg2", "pymongo", "celery", "gunicorn", "uvicorn",
        "werkzeug", "markupsafe", "protobuf", "grpcio", "tqdm", "rich", "typer", "pyjwt", "paramiko", "docker",
        "numba", "black", "mypy", "ruff", "pip", "wheel", "virtualenv", "tox", "lxml", "openpyxl", "xlrd",
    ],
    "npm": [
        "express", "react", "react-dom", "lodash", "axios", "chalk", "commander", "debug", "moment", "request",
        "uuid", "dotenv", "ioredis", "redis", "jsonwebtoken", "cross-env", "typescript", "webpack", "vite",
        "next", "vue", "eslint", "prettier", "jest", "mocha", "yargs", "inquirer", "glob", "rimraf", "mkdirp",
        "body-parser", "cors", "mongoose", "pg", "mysql", "socket.io", "ws", "node-fetch", "underscore",
        "async", "bluebird", "colors", "minimist", "semver", "tslib", "rxjs", "zod", "openai", "nodemon",
    ],
}

# Demo/test fixtures (never used for real traffic unless explicitly configured).
FIXTURES: dict[str, dict[str, dict[str, Any]]] = {
    "pypi": {
        "requests": {"versions": {"2.32.3": "2024-05-29T00:00:00Z"}},
        "colorama": {"versions": {"0.4.6": "2022-10-25T00:00:00Z"}},
        "pytest": {"versions": {"8.3.2": "2024-07-20T00:00:00Z"}},
        "fastapi": {"versions": {"0.115.0": "2024-09-17T00:00:00Z"}},
        "reqeusts": {"versions": {"2.32.4": "-5h"}},
        "colourama": {"versions": {"0.4.7": "-30h"}},
        "fastapi-turbo-utils": {"versions": {"1.0.0": "-2h"}},
        "ctx-helper": {"versions": {"0.3.1": "-400d"}, "malicious": ["MAL-2024-0001"]},
    },
    "npm": {
        "express": {"versions": {"4.19.2": "2024-03-25T00:00:00Z"}},
        "expresss": {"versions": {"4.19.3": "-11h"}},
        "react-native-auth-helper": {"versions": {"1.0.0": "-3h"}},
    },
}


@dataclass
class PackageInfo:
    ecosystem: str
    name: str
    version: str | None
    exists: bool | None  # None = unknown (offline / lookup failed)
    latest: str | None = None
    version_published: float | None = None
    first_published: float | None = None
    malicious: list[str] = field(default_factory=list)
    source: str = "none"


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def damerau_levenshtein(a: str, b: str) -> int:
    d: dict[tuple[int, int], int] = {}
    for i in range(-1, len(a) + 1):
        d[(i, -1)] = i + 1
    for j in range(-1, len(b) + 1):
        d[(-1, j)] = j + 1
    for i in range(len(a)):
        for j in range(len(b)):
            cost = 0 if a[i] == b[j] else 1
            d[(i, j)] = min(d[(i - 1, j)] + 1, d[(i, j - 1)] + 1, d[(i - 1, j - 1)] + cost)
            if i and j and a[i] == b[j - 1] and a[i - 1] == b[j]:
                d[(i, j)] = min(d[(i, j)], d[(i - 2, j - 2)] + 1)
    return d[(len(a) - 1, len(b) - 1)]


def typosquat_target(ecosystem: str, name: str) -> str | None:
    n = normalize(name.split("/")[-1] if ecosystem == "npm" else name)
    popular = [normalize(p) for p in POPULAR.get(ecosystem, [])]
    if n in popular:
        return None
    for p in popular:
        dist = damerau_levenshtein(n, p)
        if (dist == 1 and len(p) >= 4) or (dist == 2 and len(p) >= 6):
            return p
        head = n.split("-")[0]
        if head != n and head != p and len(p) >= 5 and 0 < damerau_levenshtein(head, p) <= 1:
            return p
    return None


def split_spec(ecosystem: str, spec: str) -> tuple[str, str | None]:
    if ecosystem == "npm":
        body = spec
        if body.startswith("@"):
            scope_end = body.find("/")
            at = body.find("@", scope_end)
        else:
            at = body.find("@")
        if at > 0:
            name, ver = body[:at], body[at + 1:]
            return name, ver if re.fullmatch(r"\d+\.\d+\.\d+[\w.\-+]*", ver) else None
        return body, None
    name = re.split(r"[\[<>=!~;\s]", spec, maxsplit=1)[0]
    m = re.search(r"==\s*([\w.\-+]+)", spec)
    return name, (m.group(1) if m else None)


_REL = re.compile(r"^-(\d+)([hd])$")


def _ts(value: str, now: float) -> float:
    m = _REL.match(value)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        return now - n * (3600 if unit == "h" else 86400)
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


class PackageResolver:
    def __init__(self, live: bool = True, snapshot: dict | None = None, timeout: float = 3.0, ttl: float = 3600.0):
        self.live = live
        self.snapshot = snapshot or {}
        self.timeout = timeout
        self.ttl = ttl
        self._cache: dict[tuple[str, str], tuple[float, PackageInfo]] = {}
        self._lock = threading.Lock()

    def lookup(self, ecosystem: str, name: str, version: str | None = None, now: float | None = None) -> PackageInfo:
        now = now or time.time()
        snap = self.snapshot.get(ecosystem, {}).get(normalize(name)) if ecosystem == "pypi" else self.snapshot.get(ecosystem, {}).get(name.lower())
        if snap is not None:
            versions = {v: _ts(t, now) for v, t in snap["versions"].items()}
            latest = max(versions, key=versions.get)
            ver = version if version in versions else latest
            return PackageInfo(ecosystem, name, ver, True, latest, versions[ver], min(versions.values()),
                               list(snap.get("malicious", [])), "snapshot")
        if self.snapshot and not self.live:
            return PackageInfo(ecosystem, name, version, False, source="snapshot")
        if not self.live:
            return PackageInfo(ecosystem, name, version, None)
        key = (ecosystem, normalize(name))
        with self._lock:
            hit = self._cache.get(key)
        if hit and now - hit[0] < self.ttl:
            base, times = hit[1]
        else:
            base, times = self._fetch(ecosystem, name)
            with self._lock:
                self._cache[key] = (now, (base, times))
        info = PackageInfo(
            ecosystem, name, version or base.latest, base.exists, base.latest, base.version_published,
            base.first_published, list(base.malicious), base.source,
        )
        if version and version in times:
            info.version_published = times[version]
        return info

    # ------------------------------------------------------------------ live
    def _fetch(self, ecosystem: str, name: str) -> tuple[PackageInfo, dict[str, float]]:
        import httpx

        info = PackageInfo(ecosystem, name, None, None, source="live")
        times: dict[str, float] = {}
        try:
            with httpx.Client(timeout=self.timeout, headers={"User-Agent": "forgeguard"}) as c:
                if ecosystem == "pypi":
                    r = c.get(f"https://pypi.org/pypi/{quote(name)}/json")
                    if r.status_code == 404:
                        info.exists = False
                    elif r.status_code == 200:
                        j = r.json()
                        info.exists = True
                        info.latest = j["info"]["version"]
                        for v, files in (j.get("releases") or {}).items():
                            stamps = [f.get("upload_time_iso_8601") for f in files if f.get("upload_time_iso_8601")]
                            if stamps:
                                times[v] = min(_ts(s, 0) for s in stamps)
                else:
                    r = c.get(f"https://registry.npmjs.org/{quote(name, safe='@')}")
                    if r.status_code == 404:
                        info.exists = False
                    elif r.status_code == 200:
                        j = r.json()
                        info.exists = True
                        info.latest = (j.get("dist-tags") or {}).get("latest")
                        for v, s in (j.get("time") or {}).items():
                            if v not in ("created", "modified") and isinstance(s, str):
                                times[v] = _ts(s, 0)
                if info.exists:
                    o = c.post(
                        "https://api.osv.dev/v1/query",
                        json={"package": {"name": name, "ecosystem": "PyPI" if ecosystem == "pypi" else "npm"}},
                    )
                    if o.status_code == 200:
                        info.malicious = [v["id"] for v in o.json().get("vulns", []) if str(v.get("id", "")).startswith("MAL-")]
        except Exception:  # network failure -> unknown, never crash the gateway
            info.exists = None
        if times:
            info.first_published = min(times.values())
            if info.latest in times:
                info.version_published = times[info.latest]
        return info, times
