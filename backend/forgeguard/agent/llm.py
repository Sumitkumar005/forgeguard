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
    def __init__(self, api_key: str, model: str = "openai/gpt-oss-120b", effort: str = "low"):
        from groq import AsyncGroq

        # We handle rate limits ourselves (and report the wait to the UI), so no hidden SDK retries.
        self.client = AsyncGroq(api_key=api_key, max_retries=1, timeout=90)
        self.model = model
        self.effort = effort
        self.on_wait = None  # optional async callback(seconds) for "waiting on rate limit" updates

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse:
        import asyncio
        import re

        import groq

        for attempt in range(10):
            try:
                resp = await self.client.chat.completions.create(
                    model=self.model, messages=messages, tools=tools, tool_choice="auto",
                    reasoning_effort=self.effort, max_completion_tokens=2048,
                )
                break
            except groq.APIStatusError as e:
                text = str(e)
                if e.status_code in (413, 429) and "rate_limit" in text:
                    m = re.search(r"Limit (\d+), Requested (\d+)", text)
                    if m and int(m.group(2)) > int(m.group(1)):
                        raise ContextTooLarge(int(m.group(1)), int(m.group(2))) from e
                    ra = e.response.headers.get("retry-after") if getattr(e, "response", None) is not None else None
                    w = re.search(r"try again in (?:(\d+)m)?([\d.]+)s", text)
                    if ra and ra.replace(".", "", 1).isdigit():
                        wait = float(ra) + 0.5
                    elif w:
                        wait = int(w.group(1) or 0) * 60 + float(w.group(2)) + 0.5
                    else:
                        wait = 10.0 + attempt * 5
                    if wait > 120:
                        raise RuntimeError("Groq daily token limit reached for this key; try again later or use another key") from e
                    if self.on_wait:
                        await self.on_wait(wait)
                    await asyncio.sleep(wait)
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
