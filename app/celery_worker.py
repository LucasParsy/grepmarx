from sys import exit

from decouple import config

from app import celery, create_app
from app.config import config_dict

DEBUG = config("DEBUG", default=True, cast=bool)
get_config_mode = "Debug" if DEBUG else "Production"
try:
    app_config = config_dict[get_config_mode]
except KeyError:
    exit("Error: Invalid <config_mode>. Expected values [Debug, Production] ")

app = create_app(app_config)
app.app_context().push()

# `celery -A app.celery_worker.celery worker`: this module creates the Flask app (the tasks
# need its context), and exposes the Celery instance that create_app() configured.
__all__ = ["app", "celery"]
