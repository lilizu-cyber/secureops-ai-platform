"""Data collectors that populate the identity graph from real sources.

Wave 1 ships the Active Directory / LDAP collector (`ad_ldap`), which replaces
the synthetic seeder (`app.seed.seed_graph`) with live directory data while
preserving the exact graph model the rest of the platform reasons over:

    (:User)-[:MEMBER_OF]->(:Group)-[:MEMBER_OF]->(:Group)   nested groups
    (:User|:Group)-[:ADMIN_OF]->(:Computer)

Collectors normalize their source into plain dicts (see `ad_ldap.ADSnapshot`)
and hand them to `loader.load_snapshot()` for upserting into Neo4j.
"""
