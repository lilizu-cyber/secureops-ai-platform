"""Provider-agnostic free-text LLM completion.

Unlike triage.py (which expects a strict JSON runbook), agents like the
Restructuring Recommendation Agent need a long-form Markdown document. This
module exposes a single `complete()` that picks the active provider and returns
the raw text plus the engine used.

Supported: Anthropic Claude, NVIDIA NIM (OpenAI-compatible), OpenAI.
"""

from __future__ import annotations

import logging

from openai import OpenAI

from app.config import settings

logger = logging.getLogger(__name__)


def _openai_client(*, api_key: str, base_url: str | None = None) -> OpenAI:
    kwargs: dict = {"api_key": api_key}
    if base_url and base_url.strip():
        kwargs["base_url"] = base_url.strip().rstrip("/")
    return OpenAI(**kwargs)


def _claude_complete(system: str, user: str, max_tokens: int) -> str | None:
    try:
        from anthropic import Anthropic
    except Exception as exc:  # pragma: no cover - import/env issue
        logger.warning("Anthropic SDK unavailable: %s", exc)
        return None
    try:
        client = Anthropic(api_key=settings.anthropic_api_key)
        msg = client.messages.create(
            model=settings.anthropic_model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return "".join(b.text for b in msg.content if b.type == "text") or None
    except Exception as exc:
        logger.error("Claude completion failed: %s", exc)
        return None


def _openai_complete(system: str, user: str, max_tokens: int) -> str | None:
    try:
        client = _openai_client(
            api_key=settings.openai_api_key,
            base_url=settings.openai_base_url or None,
        )
        resp = client.chat.completions.create(
            model=settings.openai_model,
            max_tokens=max_tokens,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return (resp.choices[0].message.content or "").strip() or None
    except Exception as exc:
        logger.error("OpenAI completion failed: %s", exc)
        return None


def _nvidia_system_prompt(system: str) -> str:
    """Nemotron Super defaults to chain-of-thought in `reasoning`, leaving content null."""
    if settings.nvidia_no_think:
        prefix = "/no_think"
        if system.strip():
            return f"{prefix}\n\n{system}"
        return prefix
    return system


def _nvidia_message_text(message) -> str | None:
    content = (getattr(message, "content", None) or "").strip()
    if content:
        return content
    for attr in ("reasoning_content", "reasoning"):
        text = getattr(message, attr, None)
        if text and str(text).strip():
            return str(text).strip()
    return None


def _nvidia_complete(system: str, user: str, max_tokens: int) -> str | None:
    try:
        client = _openai_client(
            api_key=settings.nvidia_api_key,
            base_url=settings.nvidia_base_url,
        )
        resp = client.chat.completions.create(
            model=settings.nvidia_model,
            max_tokens=max_tokens,
            temperature=settings.nvidia_temperature,
            top_p=settings.nvidia_top_p,
            messages=[
                {"role": "system", "content": _nvidia_system_prompt(system)},
                {"role": "user", "content": user},
            ],
        )
        return _nvidia_message_text(resp.choices[0].message)
    except Exception as exc:
        logger.error("NVIDIA NIM completion failed: %s", exc)
        return None


def _try_providers(order: list[str], system: str, user: str, max_tokens: int) -> tuple[str | None, str]:
    runners = {
        "claude": (_claude_complete, settings.claude_enabled),
        "nvidia": (_nvidia_complete, settings.nvidia_enabled),
        "openai": (_openai_complete, settings.openai_enabled),
    }
    for name in order:
        fn, enabled = runners.get(name, (None, False))
        if not enabled or fn is None:
            continue
        text = fn(system, user, max_tokens)
        if text:
            return text, name
    return None, "fallback"


def _provider_order() -> list[str]:
    pref = settings.llm_provider.strip().lower()
    if pref in ("claude", "nvidia", "openai"):
        return [pref]
    return ["claude", "nvidia", "openai"]


def complete(system: str, user: str, max_tokens: int = 4000) -> tuple[str | None, str]:
    """Return (text, engine). engine is 'claude' | 'nvidia' | 'openai' | 'fallback'."""
    return _try_providers(_provider_order(), system, user, max_tokens)
