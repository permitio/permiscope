"""Application settings.

Security-relevant values have no defaults. A missing value stops the process at
start-up instead of letting it run with a development secret.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import timedelta


class ConfigurationError(RuntimeError):
    """A required setting is missing or invalid."""


def _require(name: str) -> str:
    value = os.environ.get(name)
    if value is None or not value.strip():
        raise ConfigurationError(f"Environment variable {name} must be set")
    return value.strip()


def _origins(name: str) -> list[str]:
    origins = [item.strip() for item in _require(name).split(",") if item.strip()]
    if any(origin == "*" or not origin.startswith("https://") for origin in origins):
        raise ConfigurationError(f"{name} must list explicit https:// origins")
    return origins


def _ttl(name: str, default_seconds: int, *, maximum: int) -> timedelta:
    seconds = int(os.getenv(name, str(default_seconds)))
    if not 60 <= seconds <= maximum:
        raise ConfigurationError(f"{name} must be between 60 and {maximum} seconds")
    return timedelta(seconds=seconds)


@dataclass(frozen=True)
class Settings:
    database_url: str
    jwt_private_key: str
    jwt_public_key: str
    jwt_issuer: str
    jwt_audience: str
    access_token_ttl: timedelta
    partner_sso_jwks_url: str
    partner_sso_issuer: str
    partner_sso_audience: str
    lab_service_url: str
    lab_service_token: str
    lab_api_key: str
    lab_ca_bundle: str | None
    s3_bucket: str
    aws_region: str
    cors_allowed_origins: list[str]
    app_name: str = "Acme Health Portal API"


def load_settings() -> Settings:
    return Settings(
        database_url=_require("DATABASE_URL"),
        jwt_private_key=_require("JWT_PRIVATE_KEY"),
        jwt_public_key=_require("JWT_PUBLIC_KEY"),
        jwt_issuer=_require("JWT_ISSUER"),
        jwt_audience=_require("JWT_AUDIENCE"),
        access_token_ttl=_ttl("ACCESS_TOKEN_TTL_SECONDS", 900, maximum=3600),
        partner_sso_jwks_url=_require("PARTNER_SSO_JWKS_URL"),
        partner_sso_issuer=_require("PARTNER_SSO_ISSUER"),
        partner_sso_audience=_require("PARTNER_SSO_AUDIENCE"),
        lab_service_url=_require("LAB_SERVICE_URL"),
        lab_service_token=_require("LAB_SERVICE_TOKEN"),
        lab_api_key=_require("LAB_API_KEY"),
        lab_ca_bundle=os.getenv("LAB_CA_BUNDLE"),
        s3_bucket=_require("S3_BUCKET"),
        aws_region=os.getenv("AWS_REGION", "us-east-1"),
        cors_allowed_origins=_origins("CORS_ALLOWED_ORIGINS"),
    )


@dataclass(frozen=True)
class McpSettings:
    oauth_issuer: str
    oauth_jwks_url: str
    resource_url: str
    allowed_origins: list[str]


def load_mcp_settings() -> McpSettings:
    return McpSettings(
        oauth_issuer=_require("MCP_OAUTH_ISSUER"),
        oauth_jwks_url=_require("MCP_OAUTH_JWKS_URL"),
        resource_url=_require("MCP_RESOURCE_URL"),
        allowed_origins=_origins("MCP_ALLOWED_ORIGINS"),
    )


@dataclass(frozen=True)
class AgentSettings:
    stripe_refunds_key: str
    portal_api_url: str


def load_agent_settings() -> AgentSettings:
    refunds_key = _require("STRIPE_REFUNDS_RESTRICTED_KEY")
    if not refunds_key.startswith("rk_"):
        raise ConfigurationError("STRIPE_REFUNDS_RESTRICTED_KEY must be a restricted key (rk_...)")
    return AgentSettings(
        stripe_refunds_key=refunds_key,
        portal_api_url=_require("PORTAL_API_URL"),
    )


settings = load_settings()
