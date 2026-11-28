"""Group Policy link parsing (Wave 2).

Parses the `gPLink` attribute on organizational units, domains, and sites.
Each link references a GPO under CN=Policies,CN=System,{base_dn}.

gPLink format (multi-valued string):
  [LDAP://cn={GUID},cn=policies,cn=system,DC=corp,DC=local;0]
  [LDAP://cn={GUID},cn=policies,cn=system,DC=corp,DC=local;2]

Trailing flag: 0=linked, 1=disabled, 2=enforced (may combine with 1 in practice).
"""

from __future__ import annotations

import re
from typing import Any

_GPLINK_RE = re.compile(
    r"\[LDAP://(?P<path>[^;\]]+);(?P<flags>\d+)\]",
    re.IGNORECASE,
)


def parse_gplink(value: str | None) -> list[dict]:
    """Parse a gPLink string into structured link records."""
    if not value or not str(value).strip():
        return []
    links: list[dict] = []
    for match in _GPLINK_RE.finditer(str(value)):
        path = match.group("path").strip()
        flags = int(match.group("flags"))
        guid = _extract_gpo_guid(path)
        links.append(
            {
                "gpo_dn": path,
                "gpo_guid": guid,
                "flags": flags,
                "disabled": bool(flags & 1),
                "enforced": bool(flags & 2),
            }
        )
    return links


def _extract_gpo_guid(gpo_dn: str) -> str | None:
    """Extract GUID from cn={GUID},cn=policies,... (case-insensitive)."""
    upper = gpo_dn.upper()
    marker = "CN="
    idx = upper.find(marker)
    if idx < 0:
        return None
    rest = gpo_dn[idx + 3 :]
    guid_part = rest.split(",", 1)[0].strip("{}")
    return guid_part.lower() if guid_part else None


def normalize_gpo(dn: str, attrs: dict) -> dict:
    display = _first(attrs.get("displayName")) or _first(attrs.get("name"))
    guid = _extract_gpo_guid(dn)
    return {
        "dn": dn,
        "guid": guid,
        "display_name": display or guid or dn,
        "name": display or guid or dn,
    }


def normalize_ou(dn: str, attrs: dict) -> dict:
    ou_name = _first(attrs.get("ou")) or _first(attrs.get("name")) or dn
    gplink_raw = _first(attrs.get("gPLink"))
    gpopts = int(_first(attrs.get("gPOptions")) or 0)
    links = parse_gplink(gplink_raw)
    return {
        "dn": dn,
        "name": str(ou_name),
        "gplink_raw": gplink_raw,
        "gpo_options": gpopts,
        "gpo_links": links,
        "block_inheritance": bool(gpopts & 1),
    }


def expand_gpo_links(ous: list[dict]) -> list[dict]:
    """Flatten OU gPLink entries into edge rows for the loader."""
    rows: list[dict] = []
    for ou in ous:
        for link in ou.get("gpo_links") or []:
            rows.append(
                {
                    "container_dn": ou["dn"],
                    "container_name": ou["name"],
                    "gpo_dn": link["gpo_dn"],
                    "gpo_guid": link.get("gpo_guid"),
                    "disabled": link.get("disabled", False),
                    "enforced": link.get("enforced", False),
                }
            )
    return rows


def dn_under_container(object_dn: str, container_dn: str) -> bool:
    """True if object_dn is the container or a child under container_dn."""
    if not object_dn or not container_dn:
        return False
    od = object_dn.lower()
    cd = container_dn.lower()
    return od == cd or od.endswith("," + cd)


def _first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value
