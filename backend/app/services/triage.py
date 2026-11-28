"""AI alert triage.

Takes an identity event plus graph context (risk score + blast radius) and produces a
plain-English runbook: what happened, why it matters, blast radius, and remediation steps.

Uses Claude when ANTHROPIC_API_KEY is configured; otherwise falls back to a deterministic,
domain-aware template generator so the demo runs fully offline.
"""

from __future__ import annotations

import json

from app.config import settings
from app.models import IdentityEvent, Runbook, Severity
from app.services.risk import compute_risk

# Domain knowledge: AD-specific threat context keyed by event type.
_THREAT_CONTEXT: dict[str, dict] = {
    "privilege_escalation": {
        "base_severity": Severity.high,
        "why": "Group membership granting elevated rights changed outside a change window, "
        "with no associated ticket — a common precursor to domain takeover.",
        "steps": [
            "Confirm whether the membership change maps to an approved change request.",
            "Identify who initiated the change and from which host/session.",
            "If unauthorised, remove the added membership and disable the actor account.",
            "Review recent authentications by the actor for lateral movement.",
        ],
    },
    "dcsync": {
        "base_severity": Severity.critical,
        "why": "An account requested domain replication rights (DS-Replication-Get-Changes). "
        "This is the signature of a DCSync credential-dumping attack.",
        "steps": [
            "Isolate the requesting host from the network immediately.",
            "Reset krbtgt twice and rotate privileged credentials.",
            "Audit replication ACLs on the domain head; remove unexpected grants.",
            "Hunt for Golden Ticket usage following the replication request.",
        ],
    },

    "golden_ticket": {
        "base_severity": Severity.critical,
        "why": "A Kerberos TGT with an abnormal lifetime or forged PAC was detected, indicating"
        "an attacker has compromised the krbrgt hash and can mint tickets for any identity.",
        "steps": [
            "Reset the krbtgt account password twice (with a delay) to invalidate forged tickets.",
            "Identify and isolate the host that presented the forged ticket.",
            "Rotate all privileged credentials; assume full domain compromise",
            "Review DC severety logs for the ticket's originating authentication."

        ],
    },
    "kerberoasting": {
        "base_severity": Severity.high,
        "why": "SPN enumeration followed by service-ticket requests indicates offline cracking "
        "of service-account credentials.",
        "steps": [
            "Identify targeted service accounts; force long, random password rotation.",
            "Move service accounts to gMSA where possible.",
            "Review the enumerating account for compromise.",
        ],
    },
    "impossible_travel": {
        "base_severity": Severity.medium,
        "why": "Authentications from geographically impossible locations within a short window "
        "suggest credential theft or token replay.",
        "steps": [
            "Challenge the session with step-up MFA.",
            "Review device and IP reputation for both locations.",
            "If unverified, revoke sessions and reset credentials.",
        ],
    },
    "brute_force": {
        "base_severity": Severity.medium,
        "why": "A burst of failed authentications against one account indicates password "
        "spraying or brute-force credential guessing.",
        "steps": [
            "Confirm whether the source IP/host is expected for this account.",
            "Check for a subsequent successful logon (4624) — a possible compromise.",
            "Lock or step-up the account and block the source if unrecognised.",
            "Review other accounts targeted from the same source.",
        ],
    },
}

_DEFAULT_CONTEXT = {
    "base_severity": Severity.medium,
    "why": "Anomalous identity activity that deviates from the established baseline.",
    "steps": [
        "Correlate with surrounding events from the same actor.",
        "Validate against approved change activity.",
        "Escalate to the identity security team if unexplained.",
    ],
}


def _escalate(base: Severity, risk_score: int) -> Severity:
    order = [Severity.info, Severity.low, Severity.medium, Severity.high, Severity.critical]
    idx = order.index(base)
    if risk_score >= 80 and idx < len(order) - 1:
        idx += 1
    return order[idx]


def _fallback_runbook(event: IdentityEvent, risk, severity: Severity) -> Runbook:
    ctx = _THREAT_CONTEXT.get(event.event_type, _DEFAULT_CONTEXT)
    blast = (
        f"{event.actor} can reach {risk.blast_radius_size} objects, "
        f"{risk.sensitive_reachable} of them sensitive. "
        + ("; ".join(risk.factors[:2]) if risk.factors else "")
    )
    return Runbook(
        summary=f"{event.event_type.replace('_', ' ').title()} involving {event.actor}"
        + (f" targeting {event.target}" if event.target else "")
        + f". Risk score {risk.score}/100.",
        why_it_matters=ctx["why"],
        blast_radius_summary=blast,
        steps=list(ctx["steps"]),
    )


def _build_prompt(event: IdentityEvent, risk) -> str:
    context = {
        "event": event.model_dump(mode="json"),
        "risk_score": risk.score,
        "risk_factors": risk.factors,
        "blast_radius_size": risk.blast_radius_size,
        "sensitive_reachable": risk.sensitive_reachable,
    }
    return (
        "You are a senior identity-security analyst for an Active Directory / Okta "
        "environment. Given this event and its identity-graph context, produce a concise "
        "triage runbook. Respond ONLY with JSON matching this schema: "
        '{"summary": str, "why_it_matters": str, "blast_radius_summary": str, '
        '"steps": [str, ...]}.\n\n'
        f"Context:\n{json.dumps(context, indent=2)}"
    )


def _parse_runbook(text: str) -> Runbook | None:
    try:
        text = text[text.find("{") : text.rfind("}") + 1]
        return Runbook(**json.loads(text))
    except Exception:
        return None


def _claude_runbook(event: IdentityEvent, risk) -> Runbook | None:
    try:
        from anthropic import Anthropic
    except Exception:
        return None

    try:
        client = Anthropic(api_key=settings.anthropic_api_key)
        msg = client.messages.create(
            model=settings.anthropic_model,
            max_tokens=900,
            messages=[{"role": "user", "content": _build_prompt(event, risk)}],
        )
        text = "".join(block.text for block in msg.content if block.type == "text")
        return _parse_runbook(text)
    except Exception:
        return None


def _chat_runbook(
    event: IdentityEvent,
    risk,
    *,
    api_key: str,
    model: str,
    base_url: str | None,
    json_mode: bool,
) -> Runbook | None:
    try:
        from openai import OpenAI
    except Exception:
        return None

    try:
        kwargs: dict = {"api_key": api_key}
        if base_url and base_url.strip():
            kwargs["base_url"] = base_url.strip().rstrip("/")
        client = OpenAI(**kwargs)
        create_kwargs: dict = {
            "model": model,
            "max_tokens": 900,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a senior identity-security analyst. Always reply with valid JSON.",
                },
                {"role": "user", "content": _build_prompt(event, risk)},
            ],
        }
        if json_mode:
            create_kwargs["response_format"] = {"type": "json_object"}
        resp = client.chat.completions.create(**create_kwargs)
        text = resp.choices[0].message.content or ""
        return _parse_runbook(text)
    except Exception:
        return None


def _openai_runbook(event: IdentityEvent, risk) -> Runbook | None:
    return _chat_runbook(
        event,
        risk,
        api_key=settings.openai_api_key,
        model=settings.openai_model,
        base_url=settings.openai_base_url or None,
        json_mode=True,
    )


def _nvidia_runbook(event: IdentityEvent, risk) -> Runbook | None:
    try:
        from openai import OpenAI
        from app.services.llm import _nvidia_message_text, _nvidia_system_prompt
    except Exception:
        return None

    try:
        client = OpenAI(
            api_key=settings.nvidia_api_key,
            base_url=settings.nvidia_base_url.strip().rstrip("/"),
        )
        resp = client.chat.completions.create(
            model=settings.nvidia_model,
            max_tokens=900,
            temperature=settings.nvidia_temperature,
            top_p=settings.nvidia_top_p,
            messages=[
                {
                    "role": "system",
                    "content": _nvidia_system_prompt(
                        "You are a senior identity-security analyst. Always reply with valid JSON."
                    ),
                },
                {"role": "user", "content": _build_prompt(event, risk)},
            ],
        )
        text = _nvidia_message_text(resp.choices[0].message) or ""
        return _parse_runbook(text)
    except Exception:
        return None


def triage_event(event: IdentityEvent) -> tuple[Runbook, Severity, int, str]:
    """Returns (runbook, severity, risk_score, engine)."""
    risk = compute_risk(event.actor)
    base = _THREAT_CONTEXT.get(event.event_type, _DEFAULT_CONTEXT)["base_severity"]
    severity = _escalate(base, risk.score)

    runbook: Runbook | None = None
    engine = "fallback"

    order = (
        [settings.llm_provider.strip().lower()]
        if settings.llm_provider.strip().lower() in ("claude", "nvidia", "openai")
        else ["claude", "nvidia", "openai"]
    )
    runners = {
        "claude": (_claude_runbook, settings.claude_enabled),
        "nvidia": (_nvidia_runbook, settings.nvidia_enabled),
        "openai": (_openai_runbook, settings.openai_enabled),
    }
    for name in order:
        fn, enabled = runners.get(name, (None, False))
        if not enabled or fn is None:
            continue
        runbook = fn(event, risk)
        if runbook is not None:
            engine = name
            break

    if runbook is None:
        runbook = _fallback_runbook(event, risk, severity)

    return runbook, severity, risk.score, engine
