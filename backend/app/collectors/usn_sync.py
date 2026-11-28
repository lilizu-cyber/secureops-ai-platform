"""USN delta sync state (Wave 2).

Tracks the last synchronized uSNChanged value per domain in Neo4j so incremental
LDAP collects can use (uSNChanged>=last_usn) filters instead of full scans.
"""

from __future__ import annotations

from datetime import datetime, timezone

from typing import Any

from app.db.neo4j_client import run_query

_SYNC_ID = "default"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def get_sync_state() -> dict | None:
    rows = run_query(
        """
        MATCH (s:AdSyncState {id: $id})
        RETURN s.last_usn AS last_usn, s.domain AS domain,
               s.updated_at AS updated_at, s.highest_usn AS highest_usn
        """,
        {"id": _SYNC_ID},
    )
    if not rows:
        return None
    row = rows[0]
    if row.get("last_usn") is None:
        return None
    return {
        "last_usn": int(row["last_usn"]),
        "domain": row.get("domain") or "",
        "updated_at": row.get("updated_at"),
        "highest_usn": int(row["highest_usn"]) if row.get("highest_usn") is not None else None,
    }


def save_sync_state(*, last_usn: int, domain: str, highest_usn: int | None = None) -> None:
    run_query(
        """
        MERGE (s:AdSyncState {id: $id})
        SET s.last_usn = $last_usn,
            s.domain = $domain,
            s.highest_usn = $highest_usn,
            s.updated_at = datetime($updated_at)
        """,
        {
            "id": _SYNC_ID,
            "last_usn": int(last_usn),
            "domain": domain,
            "highest_usn": highest_usn,
            "updated_at": _utcnow().isoformat(),
        },
    )


def clear_sync_state() -> None:
    run_query("MATCH (s:AdSyncState {id: $id}) DETACH DELETE s", {"id": _SYNC_ID})


def delta_filter(base_filter: str, last_usn: int) -> str:
    """Wrap an LDAP filter with uSNChanged >= last_usn."""
    inner = base_filter.strip()
    if not (inner.startswith("(") and inner.endswith(")")):
        inner = f"({inner})"
    return f"(&{inner}(uSNChanged>={int(last_usn)}))"


def read_root_dse_usn(conn) -> dict:
    """Read highestCommittedUSN and naming context from RootDSE."""
    conn.search("", "(objectClass=*)", search_scope="BASE",
                attributes=["highestCommittedUSN", "defaultNamingContext", "dsServiceName"])
    if not conn.entries:
        raise RuntimeError("RootDSE query returned no entries")
    attrs = conn.entries[0].entry_attributes_as_dict
    usn_raw = _first(attrs.get("highestCommittedUSN"))
    base = _first(attrs.get("defaultNamingContext"))
    domain = _first(attrs.get("dsServiceName")) or base
    return {
        "highest_committed_usn": int(usn_raw) if usn_raw is not None else 0,
        "base_dn": str(base) if base else "",
        "domain": str(domain) if domain else "",
    }


def _first(value) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value
