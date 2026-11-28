"""CLI for the Active Directory collector.

Usage (from backend/, venv active):

  # Connect to AD, print a summary WITHOUT writing to Neo4j:
  python -m app.collectors.run_collector --dry-run

  # Collect and replace the identity graph in Neo4j:
  python -m app.collectors.run_collector

  # Collect and MERGE without clearing existing nodes first:
  python -m app.collectors.run_collector --no-replace

  # Force full LDAP scan (OUs, GPOs, all objects):
  python -m app.collectors.run_collector --full

  # Incremental USN delta (requires prior full collect):
  python -m app.collectors.run_collector --delta

Configure the connection in backend/.env (see .env.example, AD_* keys).
If AD is not configured, use the synthetic seeder instead:
  python -m app.seed.seed_graph
"""

from __future__ import annotations

import argparse
import json
import sys

from app.collectors import loader
from app.collectors.ad_ldap import ADCollectorError, collect
from app.config import settings
from app.db.neo4j_client import close_driver, verify_connectivity


def _print_sample(snapshot) -> None:
    print(f"\nBase DN: {snapshot.base_dn}")
    print(f"Collected at: {snapshot.collected_at}")
    print(f"Sync mode: {getattr(snapshot, 'sync_mode', 'full')}")
    if getattr(snapshot, "changed_dns", None):
        print(f"Changed DNs: {len(snapshot.changed_dns)}")
    print("\nCounts:")
    for k, v in snapshot.counts().items():
        print(f"  {k:18} {v}")

    privileged = [u for u in snapshot.users if u.get("privileged_via")]
    if privileged:
        print(f"\nUsers reaching privileged groups (direct memberOf): {len(privileged)}")
        for u in privileged[:10]:
            print(f"  {u['sAMAccountName']:24} enabled={u['enabled']} "
                  f"adminCount={u['admin_count']} spn={u['spn_count']} "
                  f"unconstrained_deleg={u['unconstrained_delegation']}")

    if snapshot.users:
        print("\nSample normalized user:")
        print(json.dumps(snapshot.users[0], indent=2, default=str))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecureOps AD/LDAP collector")
    parser.add_argument("--dry-run", action="store_true",
                        help="Collect and summarize without writing to Neo4j.")
    parser.add_argument("--no-replace", action="store_true",
                        help="Merge into the existing graph instead of clearing it first.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--full", action="store_true",
                      help="Force a full LDAP scan (ignore USN watermark).")
    mode.add_argument("--delta", action="store_true",
                      help="Incremental collect using uSNChanged (requires prior --full).")
    args = parser.parse_args(argv)

    collect_mode = "full" if args.full else ("delta" if args.delta else "auto")

    if not settings.ad_configured:
        print("Active Directory is not configured (AD_SERVER / AD_BIND_DN empty).",
              file=sys.stderr)
        print("Set the AD_* keys in backend/.env (see .env.example), or run the "
              "synthetic seeder: python -m app.seed.seed_graph", file=sys.stderr)
        return 2

    print(f"Connecting to {settings.ad_server}:{settings.ad_effective_port} "
          f"(ssl={settings.ad_use_ssl}) as {settings.ad_bind_dn} ...")
    try:
        snapshot = collect(mode=collect_mode)
    except ADCollectorError as exc:
        print(f"Collection failed: {exc}", file=sys.stderr)
        return 1

    _print_sample(snapshot)

    if args.dry_run:
        print("\n[dry-run] Nothing written to Neo4j.")
        return 0

    if not verify_connectivity():
        print("\nCannot reach Neo4j. Start infra (docker compose up -d) and check .env.",
              file=sys.stderr)
        return 1

    is_delta = getattr(snapshot, "sync_mode", "full") == "delta"
    replace = not is_delta and not args.no_replace
    print("\nLoading snapshot into Neo4j "
          f"({'delta merge' if is_delta else 'merge' if not replace else 'replace'}) ...")
    loaded = loader.load_snapshot(snapshot, replace=replace, snapshot_source="ldap")
    print("Loaded:")
    for k, v in loaded.items():
        print(f"  {k:14} {v}")
    close_driver()
    print("\nDone. Open the dashboard or query /agents/restructuring/proposal.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
