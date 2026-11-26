"""LLM adapter: Groq chat-completions with tool calling (default openai/gpt-oss-120b)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

PRICES = {  # USD per 1M tokens (input, output)
    "openai/gpt-oss-120b": (0.15, 0.60),
    "openai/gpt-oss-20b": (0.075, 0.30),
}


@dataclass
class ToolCallReq:
    id: str
    name: str
    arguments: str


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCallReq] = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    malformed: bool = False


class ContextTooLarge(RuntimeError):
    """A single request exceeds the provider's per-minute token limit; the caller must shrink context."""

    def __init__(self, limit: int, requested: int):
        super().__init__(f"request of {requested} tokens exceeds the {limit} tokens/minute limit")
        self.limit, self.requested = limit, requested


class LLM(Protocol):
    model: str

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse: ...


def cost(model: str, tin: int, tout: int) -> float:
    pin, pout = PRICES.get(model, (0.15, 0.60))
    return round(tin / 1e6 * pin + tout / 1e6 * pout, 6)


class GroqLLM:
    def __init__(self, api_key: str, model: str = "openai/gpt-oss-120b", effort: str = "medium"):
        from groq import AsyncGroq

        self.client = AsyncGroq(api_key=api_key, max_retries=3)
        self.model = model
        self.effort = effort

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse:
        import asyncio
        import re

        import groq

        for attempt in range(8):
            try:
                resp = await self.client.chat.completions.create(
                    model=self.model, messages=messages, tools=tools, tool_choice="auto",
                    reasoning_effort=self.effort, max_completion_tokens=4096,
                )
                break
            except groq.APIStatusError as e:
                text = str(e)
                if e.status_code in (413, 429) and "rate_limit" in text:
                    m = re.search(r"Limit (\d+), Requested (\d+)", text)
                    if m and int(m.group(2)) > int(m.group(1)):
                        raise ContextTooLarge(int(m.group(1)), int(m.group(2))) from e
                    w = re.search(r"try again in ([\d.]+)s", text)
                    await asyncio.sleep(min(60.0, float(w.group(1)) + 1 if w else 15.0 + attempt * 5))
                    continue
                if isinstance(e, groq.BadRequestError) and "tool_use_failed" in text:
                    return LLMResponse("", malformed=True)
                raise RuntimeError(f"Groq API error {e.status_code}: {e.message}") from e
            except groq.APIConnectionError as e:
                raise RuntimeError(f"Groq unreachable: {e}") from e
        else:
            raise RuntimeError("Groq rate limit: gave up after repeated retries")
        msg = resp.choices[0].message
        calls = [ToolCallReq(c.id, c.function.name, c.function.arguments or "{}") for c in (msg.tool_calls or [])]
        u = resp.usage
        return LLMResponse(msg.content or "", calls, (u.prompt_tokens or 0) if u else 0, (u.completion_tokens or 0) if u else 0)
