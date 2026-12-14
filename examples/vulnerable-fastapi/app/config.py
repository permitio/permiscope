"""Application settings.

Values are read from the environment when the module is imported. Defaults are
chosen so the API starts locally with no extra setup.
"""

from __future__ import annotations

import os


class Settings:
    APP_NAME: str = "Acme Health Portal API"
    ENVIRONMENT: str = os.getenv("APP_ENV", "development")
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    PUBLIC_BASE_URL: str = os.getenv("PUBLIC_BASE_URL", "https://api.acme-health.example")

    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./acme_health.db")

    # Access tokens issued by this API
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-secret")

    # Partner Clinics Network SSO
    PARTNER_SSO_ISSUER: str = os.getenv("PARTNER_SSO_ISSUER", "https://sso.partner-clinics.example")
    PARTNER_SSO_AUDIENCE: str = os.getenv("PARTNER_SSO_AUDIENCE", "https://api.acme-health.example")
    JWT_PUBLIC_KEY: str | None = os.getenv("PARTNER_SSO_PUBLIC_KEY")

    # Lab-results service
    LAB_SERVICE_URL: str = os.getenv("LAB_SERVICE_URL", "https://lab-results.internal.acme-health.net")
    LAB_SERVICE_TOKEN: str | None = os.getenv("LAB_SERVICE_TOKEN")
    LAB_API_KEY: str | None = os.getenv("LAB_API_KEY")

    # Patient document uploads
    S3_BUCKET: str = os.getenv("S3_BUCKET", "acme-health-patient-documents")
    AWS_REGION: str = os.getenv("AWS_REGION", "us-east-1")
    AWS_ACCESS_KEY_ID: str = "AKIAIOSFODNN7EXAMPLE"
    AWS_SECRET_ACCESS_KEY: str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    # Outbound email
    SMTP_HOST: str = os.getenv("SMTP_HOST", "smtp.acme-health.example")
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER: str | None = os.getenv("SMTP_USER")
    SMTP_PASSWORD: str | None = os.getenv("SMTP_PASSWORD")
    SMTP_FROM: str = os.getenv("SMTP_FROM", "Acme Health <no-reply@acme-health.example>")


settings = Settings()
