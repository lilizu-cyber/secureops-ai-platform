"""Pure helpers for interpreting raw Active Directory attributes.

Kept free of any LDAP/network dependency so they can be unit-tested offline and
reused by other collectors (Entra ID, etc.). Everything here maps raw directory
values onto the account-attribute shape the IAM rubric and Agent 2 expect
(see app/services/rubric.py and app/seed/synthetic_ad.py::USER_ATTRS).
"""

from __future__ import annotations

from datetime import datetime, timezone

# userAccountControl bit flags (subset relevant to risk/governance).
# https://learn.microsoft.com/windows/win32/adschema/a-useraccountcontrol
UAC_ACCOUNTDISABLE = 0x0002
UAC_LOCKOUT = 0x0010
UAC_NORMAL_ACCOUNT = 0x0200
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000          # unconstrained delegation
UAC_NOT_DELEGATED = 0x100000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000  # constrained w/ protocol transition

# Difference in 100ns ticks between the Windows FILETIME epoch (1601-01-01)
# and the Unix epoch (1970-01-01).
_FILETIME_EPOCH_DIFF_100NS = 116444736000000000
_TICKS_PER_SECOND = 10_000_000


def uac_flag(uac: int | None, flag: int) -> bool:
    if not uac:
        return False
    return bool(int(uac) & flag)


def is_enabled(uac: int | None) -> bool:
    """Account is enabled when the ACCOUNTDISABLE bit is NOT set."""
    return not uac_flag(uac, UAC_ACCOUNTDISABLE)


def password_never_expires(uac: int | None) -> bool:
    return uac_flag(uac, UAC_DONT_EXPIRE_PASSWORD)


def unconstrained_delegation(uac: int | None) -> bool:
    return uac_flag(uac, UAC_TRUSTED_FOR_DELEGATION)


def filetime_to_datetime(value: object) -> datetime | None:
    """Convert an AD FILETIME (int ticks, or a datetime ldap3 already parsed) to UTC datetime.

    Returns None for the sentinels AD uses for "never" (0 or 0x7FFFFFFFFFFFFFFF).
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        ticks = int(value)
    except (TypeError, ValueError):
        return None
    if ticks <= 0 or ticks == 0x7FFFFFFFFFFFFFFF:
        return None
    unix_seconds = (ticks - _FILETIME_EPOCH_DIFF_100NS) / _TICKS_PER_SECOND
    if unix_seconds <= 0:
        return None
    try:
        return datetime.fromtimestamp(unix_seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def days_since(value: object, *, now: datetime | None = None) -> int | None:
    """Whole days between an AD timestamp and now. None when unknown/never."""
    dt = filetime_to_datetime(value)
    if dt is None:
        return None
    now = now or datetime.now(timezone.utc)
    delta = now - dt
    return max(delta.days, 0)


def constrained_delegation(uac: int | None, allowed_to_delegate_to: object) -> bool:
    """Constrained delegation: SPN targets configured, or protocol-transition bit set."""
    if uac_flag(uac, UAC_TRUSTED_TO_AUTH_FOR_DELEGATION):
        return True
    return bool(allowed_to_delegate_to)


def spn_count(service_principal_names: object) -> int:
    if not service_principal_names:
        return 0
    if isinstance(service_principal_names, (list, tuple, set)):
        return len([s for s in service_principal_names if s])
    return 1


def is_service_account(service_principal_names: object, sam: str | None) -> bool:
    """Heuristic: has SPNs, or the account name follows a service-account convention."""
    if spn_count(service_principal_names) > 0:
        return True
    if not sam:
        return False
    lowered = sam.lower()
    return lowered.startswith(("svc", "svc_", "svc-", "sa-", "sa_")) or "service" in lowered
