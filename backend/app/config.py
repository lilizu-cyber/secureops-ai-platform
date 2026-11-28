"""Application configuration, loaded from environment / .env."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Neo4j
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "secureops123"

    # Anthropic / Claude
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-20250514"

    # OpenAI
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = ""  # optional; e.g. Azure or other OpenAI-compatible proxy

    # NVIDIA NIM (OpenAI-compatible — https://integrate.api.nvidia.com/v1)
    nvidia_api_key: str = ""
    nvidia_model: str = "nvidia/llama-3.3-nemotron-super-49b-v1.5"
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    # Nemotron reasoning models: set true to use /no_think (direct answers in content)
    nvidia_no_think: bool = True
    nvidia_temperature: float = 0.0   # 0 when no_think; 0.6 if you disable no_think
    nvidia_top_p: float = 0.95

    # Which LLM to prefer when multiple keys are set: auto | claude | nvidia | openai
    llm_provider: str = "auto"

    # Feature flags — read-first MVP defaults (Wave 1). Enable deferred features
    # explicitly for Wave 4 development or integration testing.
    features_broker_enabled: bool = False
    features_certification_enabled: bool = False
    features_role_mining_enabled: bool = False

    # Active Directory / LDAP collector (Wave 1 — MVP discovery)
    ad_server: str = ""            # e.g. "ldaps://dc01.corp.local" or "dc01.corp.local"
    ad_port: int = 0               # 0 = default (636 for LDAPS, 389 for LDAP)
    ad_use_ssl: bool = True        # LDAPS strongly recommended
    ad_bind_dn: str = ""           # e.g. "CORP\\svc-collector" or "svc-collector@corp.local"
    ad_bind_password: str = ""
    ad_base_dn: str = ""           # e.g. "DC=corp,DC=local"; empty = auto-detect from RootDSE
    ad_page_size: int = 500
    ad_privileged_groups: str = (  # comma-separated names treated as privileged (Tier 0)
        "Domain Admins,Enterprise Admins,Schema Admins,Administrators,"
        "Account Operators,Server Operators,Backup Operators,Print Operators,"
        "DnsAdmins,Group Policy Creator Owners"
    )
    ad_tier1_groups: str = (  # crown-jewel app/business groups (Tier 1), not domain-tier
        "Trading-Approvers,SWIFT-Operators,Clinical-Staff"
    )
    ad_tier1_host_patterns: str = (  # substring match on computer sAMAccountName / dNSHostName
        "SWIFT,EPIC,CERNER,TRADING"
    )

    # JIT access broker (Wave 4 — deferred; enable FEATURES_BROKER_ENABLED)
    # Break-glass accounts NEVER go through the broker (RULE-01): they keep
    # standing access and JIT requests for them are denied by policy.
    broker_break_glass_accounts: str = "break-glass-01,break-glass-02"
    # Comma-separated groups the broker is allowed to manage as JIT (the request
    # catalog). Empty = every privileged group discovered in the graph.
    broker_managed_groups: str = ""
    # Auto-approve grants only when requester rubric band is at/below this and the
    # target is not Tier 0. Otherwise the request needs a human approver.
    broker_auto_approve_max_band: str = "MEDIUM"   # LOW | MEDIUM | HIGH | CRITICAL
    broker_default_ttl_minutes: int = 60
    broker_max_ttl_minutes: int = 480              # cap for non-Tier 0 grants
    broker_tier0_max_ttl_minutes: int = 60         # tighter cap for Tier 0 groups
    broker_require_mfa: bool = True                # deny if requester has no MFA
    broker_change_freeze: bool = False             # global freeze: deny all grants
    # Write-back: how a grant is enforced. "simulate" = graph only (default, safe
    # for demos/offline). "ldap" = also add/remove the member on a live DC using
    # the AD_* connection (the bind account then needs WRITE on managed groups).
    broker_writeback_mode: str = "simulate"        # simulate | ldap
    # Use AD expiring links (PAM optional feature) so the directory enforces the
    # TTL itself. Requires the PAM optional feature enabled in the forest.
    broker_writeback_use_ttl: bool = False

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Reserved for Wave 2+ (timeline snapshots, event queue)
    postgres_uri: str = ""
    redis_url: str = ""

    @property
    def mvp_mode(self) -> str:
        """read-only when deferred write/action features are off."""
        if self.features_broker_enabled or self.features_certification_enabled:
            return "extended"
        return "read-only"

    @property
    def features_public(self) -> dict[str, bool]:
        return {
            "governance_restructuring": True,
            "role_mining": self.features_role_mining_enabled,
            "broker": self.features_broker_enabled,
            "certification": self.features_certification_enabled,
        }

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def ad_privileged_group_set(self) -> set[str]:
        return {g.strip() for g in self.ad_privileged_groups.split(",") if g.strip()}

    @property
    def ad_tier1_group_set(self) -> set[str]:
        return {g.strip() for g in self.ad_tier1_groups.split(",") if g.strip()}

    @property
    def ad_tier1_host_pattern_set(self) -> set[str]:
        return {p.strip() for p in self.ad_tier1_host_patterns.split(",") if p.strip()}

    @property
    def broker_break_glass_set(self) -> set[str]:
        return {a.strip() for a in self.broker_break_glass_accounts.split(",") if a.strip()}

    @property
    def broker_managed_group_set(self) -> set[str]:
        return {g.strip() for g in self.broker_managed_groups.split(",") if g.strip()}

    @property
    def broker_writeback_ldap(self) -> bool:
        return self.broker_writeback_mode.strip().lower() == "ldap"

    @property
    def ad_configured(self) -> bool:
        return bool(self.ad_server.strip() and self.ad_bind_dn.strip())

    @property
    def ad_effective_port(self) -> int:
        if self.ad_port:
            return self.ad_port
        return 636 if self.ad_use_ssl else 389

    @property
    def claude_enabled(self) -> bool:
        return bool(self.anthropic_api_key.strip())

    @property
    def openai_enabled(self) -> bool:
        return bool(self.openai_api_key.strip())

    @property
    def nvidia_enabled(self) -> bool:
        return bool(self.nvidia_api_key.strip() and self.nvidia_model.strip())

    @property
    def active_llm_provider(self) -> str:
        """Primary engine for health/triage when configured: claude, nvidia, openai, or fallback."""
        pref = self.llm_provider.strip().lower()
        if pref == "claude" and self.claude_enabled:
            return "claude"
        if pref == "nvidia" and self.nvidia_enabled:
            return "nvidia"
        if pref == "openai" and self.openai_enabled:
            return "openai"
        if pref != "auto":
            return "fallback"
        if self.claude_enabled:
            return "claude"
        if self.nvidia_enabled:
            return "nvidia"
        if self.openai_enabled:
            return "openai"
        return "fallback"


settings = Settings()
