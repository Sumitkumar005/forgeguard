"""Core data types shared by the engine, the server and the client."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Verdict = Literal["allow", "flag", "ask", "deny"]
Final = Literal["allow", "ask", "deny"]
Severity = Literal["info", "low", "medium", "high", "critical"]

VERDICT_RANK = {"allow": 0, "flag": 1, "ask": 2, "deny": 3}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Decision:
    """One rule's opinion about one aspect of a tool call."""

    verdict: Verdict
    rule: str
    severity: Severity
    reason: str
    layer: str  # TOOL | FILE | NET | PROC | PKG | DLP | TAINT | CAP | MCP
    target: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolCall:
    tool: str
    input: dict[str, Any]
    agent: str = "unknown"
    session_id: str = "default"
    cwd: str | None = None


@dataclass
class Capability:
    """A scoped, expiring grant: the agent may only do what the task needs."""

    id: str
    label: str
    tools: list[str] = field(default_factory=lambda: ["*"])
    paths: list[str] = field(default_factory=lambda: ["**"])
    hosts: list[str] = field(default_factory=list)
    expires_at: float | None = None
    workspace_only: bool = False  # deny any file access outside the agent's workspace


@dataclass
class SessionContext:
    tainted: bool = False
    taint_reasons: list[str] = field(default_factory=list)
    capability: Capability | None = None


@dataclass
class Evaluation:
    verdict: Final  # effective verdict (audit mode turns deny/ask into allow)
    policy_verdict: Final  # what the policy would enforce in block mode
    mode: str
    rule: str
    severity: Severity
    reason: str
    decisions: list[Decision]

    @property
    def audited(self) -> bool:
        return self.mode == "audit" and self.policy_verdict != "allow"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "policy_verdict": self.policy_verdict,
            "mode": self.mode,
            "audited": self.audited,
            "rule": self.rule,
            "severity": self.severity,
            "reason": self.reason,
            "decisions": [d.to_dict() for d in self.decisions],
        }
