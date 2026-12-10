#!/usr/bin/env bash

export FLASK_APP=run.py

# Creates the schema on an empty database, upgrades it otherwise.
flask db upgrade

/usr/bin/supervisord