"""Matching helpers for tool names, paths, hosts and command patterns."""

from __future__ import annotations

import fnmatch
import re
from functools import lru_cache
from typing import Iterable


@lru_cache(maxsize=2048)
def _path_regex(pattern: str) -> re.Pattern[str]:
    p = pattern.replace("\\", "/")
    anchored = p.startswith("/") or bool(re.match(r"^[A-Za-z]:/", p))
    out: list[str] = []
    i = 0
    while i < len(p):
        c = p[i]
        if c == "*":
            if p.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
                continue
            if p.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    prefix = "^" if anchored else "(?:^|.*/)"
    return re.compile(prefix + "".join(out) + "$", re.IGNORECASE)


def path_match(path: str, patterns: Iterable[str]) -> str | None:
    """Glob match. Unanchored patterns ('.env', '.ssh/**') match at any depth."""
    p = path.replace("\\", "/")
    for pat in patterns:
        if _path_regex(pat).match(p):
            return pat
    return None


def name_match(name: str, patterns: Iterable[str]) -> str | None:
    for pat in patterns:
        if fnmatch.fnmatchcase(name, pat):
            return pat
    return None


def host_match(host: str, patterns: Iterable[str]) -> str | None:
    h = (host or "").lower().strip().strip(".")
    if not h:
        return None
    for pat in patterns:
        q = pat.lower().strip().strip(".")
        if not q:
            continue
        if q.startswith("*."):
            if h == q[2:] or h.endswith(q[1:]):
                return pat
        elif any(ch in q for ch in "*?["):
            if fnmatch.fnmatchcase(h, q):
                return pat
        elif h == q or h.endswith("." + q):
            return pat
    return None


def command_match(text: str, exe: str, patterns: Iterable[str]) -> str | None:
    """'sudo' matches the executable; 'git push*' matches the command text."""
    norm = " ".join(text.split())
    for pat in patterns:
        if " " not in pat and not any(ch in pat for ch in "*?["):
            if exe == pat.lower():
                return pat
        elif fnmatch.fnmatchcase(norm, pat) or fnmatch.fnmatchcase(norm.lower(), pat.lower()):
            return pat
    return None
