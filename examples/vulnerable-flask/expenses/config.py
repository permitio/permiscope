import os


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "acme-expenses-dev")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///expenses.db")

    SESSION_COOKIE_SECURE = False
    SESSION_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_DURATION = 60 * 60 * 24 * 30
    # JSON API only: the dashboard and the mobile app do not render forms.
    WTF_CSRF_ENABLED = False

    RECEIPTS_DIR = os.environ.get("RECEIPTS_DIR", "/var/lib/acme-expenses/receipts")
    OPA_URL = os.environ.get("OPA_URL", "http://localhost:8181")
    SSO_TOKEN_URL = os.environ.get("SSO_TOKEN_URL", "https://login.acme.test/oauth2/token")
    SSO_USERINFO_URL = os.environ.get("SSO_USERINFO_URL", "https://login.acme.test/oauth2/userinfo")
    SSO_CLIENT_ID = os.environ.get("SSO_CLIENT_ID", "acme-expenses-mobile")
    SSO_CLIENT_SECRET = os.environ.get("SSO_CLIENT_SECRET", "")
    ENTRA_TENANT_ID = os.environ.get("ENTRA_TENANT_ID", "organizations")
    ENTRA_CLIENT_ID = os.environ.get("ENTRA_CLIENT_ID", "")
    ENTRA_CLIENT_SECRET = os.environ.get("ENTRA_CLIENT_SECRET", "")
