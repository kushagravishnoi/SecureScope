import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:

    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    DATABASE_PATH = os.path.join(
        BASE_DIR,
        "database",
        "securescope.db"
    )

    REPORT_DIR = os.path.join(
        BASE_DIR,
        "reports",
        "generated"
    )

    DEBUG = True