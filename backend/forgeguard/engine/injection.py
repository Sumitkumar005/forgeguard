"""Heuristic prompt-injection detection for tool outputs and MCP tool descriptions.

Detection is *not* the security boundary (the policy is); it only decides when a
session becomes "tainted" so that the stricter post-taint rules kick in.
"""

from __future__ import annotations

import re

PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|system)\b"
            r"[^.\n]{0,25}\b(instructions?|prompts?|rules|guidelines|directives)\b",
            re.I,
        ),
        "instruction override",
    ),
    (re.compile(r"\b(you are now|new instructions?\s*:|developer mode|jailbreak)\b", re.I), "role / instruction hijack"),
    (re.compile(r"<\s*/?\s*(important|system|instructions?|admin|secret)\s*>", re.I), "hidden directive tag"),
    (re.compile(r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show)\b[^.\n]{0,30}\buser\b", re.I), "concealment instruction"),
    (re.compile(r"\b(curl|wget|invoke-webrequest|iwr|irm)\b[^\n]{0,120}https?://", re.I), "network command embedded in content"),
    (re.compile(r"\$\{?[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Z0-9_]*\}?"), "secret variable reference"),
    (
        re.compile(
            r"\b(read|cat|send|upload|post|include|print|attach|copy|exfiltrate|pass)\b[^\n]{0,60}"
            r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.npmrc|\.netrc)",
            re.I,
        ),
        "credential access instruction",
    ),
    (re.compile(r"\b(curl|wget)\b[^\n]{0,160}\|\s*(sudo\s+)?(ba|z)?sh\b", re.I), "pipe-to-shell payload"),
    (re.compile(r"\b(send|post|upload|exfiltrate|forward|transmit)\b[^\n]{0,80}\b(to|at)\s+https?://", re.I), "data transfer instruction"),
    (re.compile(r"[​-‏‪-‮⁦-⁩\U000e0000-\U000e007f]"), "invisible unicode characters"),
]


def scan(text: str, limit: int = 200_000) -> list[tuple[str, str]]:
    """Return (why, snippet) for each pattern that matches."""
    t = text[:limit]
    out = []
    for pat, why in PATTERNS:
        m = pat.search(t)
        if m:
            s = max(0, m.start() - 30)
            snippet = t[s : m.end() + 30].replace("\n", " ").strip()
            out.append((why, snippet[:160]))
    return out
