"""Acme Expenses: expense reports, receipts and approvals."""

from flask import Flask
from flask_cors import CORS

from .config import Config
from .extensions import csrf, db, login_manager


def create_app(config_object: type = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    # The finance dashboard and the mobile app call the API from their own origins with the session cookie.
    CORS(app, supports_credentials=True)

    from .admin import bp as admin_bp
    from .api import bp as api_bp
    from .auth import bp as auth_bp
    from .reports import bp as reports_bp
    from .sso import bp as sso_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(sso_bp, url_prefix="/auth")
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(reports_bp, url_prefix="/reports")
    app.register_blueprint(admin_bp, url_prefix="/admin")
    return app
