"""Policy-as-code: a versioned YAML document validated with pydantic."""

from __future__ import annotations

from importlib import resources
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

Tri = Literal["allow", "ask", "deny"]


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolsPolicy(_M):
    default: Tri = "allow"
    allow: list[str] = Field(default_factory=list)
    ask: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)


class FilesystemPolicy(_M):
    secrets: list[str] = Field(default_factory=list)
    secret_exceptions: list[str] = Field(default_factory=list)
    readonly: list[str] = Field(default_factory=list)
    outside_workspace_read: Tri = "allow"
    outside_workspace_write: Tri = "ask"


class NetworkPolicy(_M):
    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)
    default: Tri = "ask"


class CommandsPolicy(_M):
    deny: list[str] = Field(default_factory=list)
    ask: list[str] = Field(default_factory=list)


class PackagesPolicy(_M):
    enabled: bool = True
    cooldown_hours: int = Field(default=72, ge=0, le=24 * 365)
    block_typosquats: bool = True
    block_malicious: bool = True
    block_unknown: bool = False
    live_lookup: bool = True
    allow: list[str] = Field(default_factory=list)


class DlpPolicy(_M):
    enabled: bool = True


class TaintActions(_M):
    egress_unlisted: Tri = "deny"
    shell_network: Tri = "ask"
    ask: list[str] = Field(default_factory=list)


class TaintPolicy(_M):
    sources: list[str] = Field(default_factory=list)
    scan_outputs: bool = True
    on_taint: TaintActions = Field(default_factory=TaintActions)


class ApprovalsPolicy(_M):
    channel: Literal["dashboard", "agent"] = "dashboard"
    timeout_seconds: int = Field(default=120, ge=5, le=3600)
    on_timeout: Literal["deny", "allow"] = "deny"


class Policy(_M):
    version: Literal[1] = 1
    name: str = "default"
    mode: Literal["block", "audit"] = "block"
    tools: ToolsPolicy = Field(default_factory=ToolsPolicy)
    filesystem: FilesystemPolicy = Field(default_factory=FilesystemPolicy)
    network: NetworkPolicy = Field(default_factory=NetworkPolicy)
    commands: CommandsPolicy = Field(default_factory=CommandsPolicy)
    packages: PackagesPolicy = Field(default_factory=PackagesPolicy)
    dlp: DlpPolicy = Field(default_factory=DlpPolicy)
    taint: TaintPolicy = Field(default_factory=TaintPolicy)
    approvals: ApprovalsPolicy = Field(default_factory=ApprovalsPolicy)


class PolicyError(ValueError):
    pass


def default_policy_yaml() -> str:
    return resources.files("forgeguard").joinpath("data/default-policy.yaml").read_text(encoding="utf-8")


def load_policy(text: str) -> Policy:
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise PolicyError(f"invalid YAML: {e}") from e
    if not isinstance(data, dict):
        raise PolicyError("policy must be a YAML mapping")
    try:
        return Policy.model_validate(data)
    except ValidationError as e:
        msgs = []
        for err in e.errors():
            loc = ".".join(str(x) for x in err["loc"])
            msgs.append(f"{loc}: {err['msg']}")
        raise PolicyError("; ".join(msgs)) from e


def default_policy() -> Policy:
    return load_policy(default_policy_yaml())


def dump_policy(policy: Policy) -> str:
    return yaml.safe_dump(policy.model_dump(mode="json"), sort_keys=False, default_flow_style=False)
