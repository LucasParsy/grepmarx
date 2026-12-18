"""
Copyright (c) 2019 - present AppSeed.us
Copyright (c) 2021 - present Orange Cyberdefense
"""

import os
from importlib import import_module

from celery import Celery
from flask import Flask
from flask_ldap3_login import LDAP3LoginManager
from flask_login import LoginManager
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy

# load the extension

db = SQLAlchemy()
login_manager = LoginManager()
ldap_manager = LDAP3LoginManager()

# Instantiate Celery
celery = Celery(__name__)


def register_extensions(app):
    db.init_app(app)
    login_manager.init_app(app)
    # LDAP servers come from the database configuration, at login time (see configure_ldap)
    app.config.setdefault("LDAP_ADD_SERVER", False)
    ldap_manager.init_app(app)


def register_blueprints(app):
    for module_name in ("base", "administration", "analysis", "rules", "projects"):
        module = import_module(f"app.{module_name}.routes")
        app.register_blueprint(module.blueprint)


# Alembic scripts, next to the app package
MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), os.pardir, "migrations")


def configure_database(app: Flask) -> None:
    """Set up the session teardown and Flask-Migrate."""
    Migrate(app=app, db=db, directory=MIGRATIONS_DIR, compare_type=True)

    @app.teardown_request
    def shutdown_session(exception=None):
        db.session.remove()


def create_app(config):

    # Init app and config
    app = Flask(__name__, static_folder="base/static")
    app.config.from_object(config)

    # Configure Celery
    celery.config_from_object(config)
    celery.conf.update(app.config)
    # Register modules
    register_extensions(app)
    register_blueprints(app)

    # Configure DB
    configure_database(app)

    # Script tags of the frontend bundles (Vite build)
    from app.base.vite import vite_asset

    app.jinja_env.globals["vite_asset"] = vite_asset

    return app
