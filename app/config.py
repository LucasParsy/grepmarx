# -*- encoding: utf-8 -*-
"""
Copyright (c) 2019 - present AppSeed.us
Copyright (c) 2021 - present Orange Cyberdefense
"""

import os

from decouple import config


def db_engine_with_driver(engine: str) -> str:
    """Name the database driver in the SQLAlchemy URL scheme when it is left out.

    SQLAlchemy 2.1 uses psycopg (version 3) for a bare ``postgresql`` scheme, but grepmarx
    ships psycopg2: with psycopg 3, PostgreSQL rejects the string-vs-integer comparisons
    made in many queries. ``DB_ENGINE=postgresql`` in existing configurations keeps working.
    """
    return "postgresql+psycopg2" if engine == "postgresql" else engine


class Config(object):

    SECRET_KEY = config("SECRET_KEY")

    # Celery
    broker_url = config("CELERY_BROKER_URL", default="redis://localhost:6379/0")
    result_backend = config("RESULT_BACKEND", default="redis://localhost:6379/0")
    # Scans go to the "scans" queue, consumed by the worker started with `-Q scans`
    task_routes = {"grepmarx-scan": {"queue": "scans"}}

    SQLALCHEMY_TRACK_MODIFICATIONS = False


class ProductionConfig(Config):
    DEBUG = False

    # Security
    SESSION_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_DURATION = 3600

    # PostgreSQL database for Production (DATABASE_URL takes precedence if set)
    SQLALCHEMY_DATABASE_URI = config("DATABASE_URL", default=None) or "{}://{}:{}@{}:{}/{}".format(
        db_engine_with_driver(config("DB_ENGINE", default="postgresql")),
        config("DB_USERNAME", default="grepmarx"),
        config("DB_PASS", default="changeme"),
        config("DB_HOST", default="localhost"),
        config("DB_PORT", default=5432),
        config("DB_NAME", default="grepmarx"),
    )


class DebugConfig(Config):
    DEBUG = True
    # SQLITE database for Debug (this will create a file in <app> FOLDER)
    basedir = os.path.abspath(os.path.dirname(__file__))
    SQLALCHEMY_DATABASE_URI = config(
        "DATABASE_URL", default="sqlite:///" + os.path.join(basedir, "db.sqlite3")
    )


# Load all possible configurations
config_dict = {"Production": ProductionConfig, "Debug": DebugConfig}
