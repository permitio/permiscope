import os


def _origins(value: str) -> list:
    return [o.strip() for o in value.split(",") if o.strip()]


class Config:
    # Required: the app refuses to start without it, so no deployment signs sessions with a known key.
    SECRET_KEY = os.environ["SECRET_KEY"]
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///expenses.db")

    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = True
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_DURATION = 60 * 60 * 24 * 14

    # The dashboard and the mobile app send the token from GET /auth/csrf in the X-CSRFToken header.
    WTF_CSRF_TIME_LIMIT = 60 * 60 * 8
    CORS_ORIGINS = _origins(os.environ.get("CORS_ORIGINS", "https://finance.acme.test"))
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")

    PAGE_SIZE = 50
    RECEIPTS_DIR = os.environ.get("RECEIPTS_DIR", "/var/lib/acme-expenses/receipts")
    OPA_URL = os.environ.get("OPA_URL", "http://localhost:8181")
    SSO_ISSUER = os.environ.get("SSO_ISSUER", "https://login.acme.test")
    SSO_JWKS_URL = os.environ.get("SSO_JWKS_URL", "https://login.acme.test/oauth2/keys")
    SSO_CLIENT_IDS = _origins(os.environ.get("SSO_CLIENT_IDS", "acme-expenses-web,acme-expenses-mobile"))
