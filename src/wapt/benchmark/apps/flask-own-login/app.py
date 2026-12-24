import os

from flask import Flask
from pydantic import ValidationError

from club.account import account_routes
from club.books import book_routes
from club.db import Database
from club.limits import limiter


def create_app(path: str = "club.db") -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ["SECRET_KEY"],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=True,
        MAX_CONTENT_LENGTH=20_000,
    )
    limiter.init_app(app)
    db = Database(path)
    app.register_blueprint(account_routes(db), url_prefix="/api")
    app.register_blueprint(book_routes(db), url_prefix="/api")

    @app.errorhandler(ValidationError)
    def invalid(error):
        return {"error": "Check what you entered."}, 400

    return app
