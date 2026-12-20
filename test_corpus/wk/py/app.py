"""weak_signing_keys lab: the real Flask, Django and PyJWT, one small site per port (nginx/wk.conf).
Lab network only. The keys are the published ones the check knows, or throwaway lab keys."""

from __future__ import annotations

import secrets
import threading
import warnings
from wsgiref.simple_server import WSGIRequestHandler, make_server

import django
import jwt
from django.conf import settings
from django.core import signing
from django.core.wsgi import get_wsgi_application
from django.http import HttpResponse
from django.urls import path
from flask import Flask, Response, session

warnings.simplefilter("ignore")  # PyJWT warns about short keys: that is the point here
FLAGS = {"secure": True, "httponly": True, "samesite": "Lax"}
PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Notes</title></head><body><h1>Notes</h1>{}</body></html>'
LOGIN = '<a href="/account/login">Sign in</a>'
OWN = secrets.token_hex(32)  # a key of the site's own


def flask_site(key: str, *, on_login: bool = False) -> Flask:
    app = Flask(f"lab{len(key)}{on_login}")
    app.config.update(SECRET_KEY=key, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")

    @app.get("/")
    def home() -> str:
        if not on_login:
            session["visitor"] = 7
        return PAGE.format(LOGIN if on_login else "")

    @app.get("/account/login")
    def login() -> str:
        session["next"] = "/"
        return PAGE.format("<p>Sign in</p>")

    return app


def jwt_site(key: str, alg: str) -> Flask:
    app = Flask(f"jwt{alg}")

    @app.get("/")
    def home() -> Response:
        r = Response(PAGE.format(""))
        r.set_cookie("access_token", jwt.encode({"sub": "guest"}, key, algorithm=alg), **FLAGS)
        return r

    return app


def safe_site() -> Flask:
    """The same formats, signed with the site's own key, on the home page and the login page."""
    app = flask_site(OWN, on_login=True)

    @app.after_request
    def more(r: Response) -> Response:
        salt = "django.contrib.sessions.backends.signed_cookies"
        r.set_cookie("access_token", jwt.encode({"sub": "guest"}, OWN, algorithm="HS256"), **FLAGS)
        r.set_cookie("sessionid", signing.dumps({"visitor": 7}, key=OWN, salt=salt, compress=True), **FLAGS)
        return r

    return app


def docs_site() -> Flask:
    """A tutorial that prints tokens signed with published keys. None of them is the site's own."""
    app = Flask("docs")
    token = jwt.encode({"sub": "1234567890", "name": "John Doe"}, "your-256-bit-secret", algorithm="HS256")

    @app.get("/")
    def home() -> str:
        return PAGE.format(f"<pre>{token}\nSet-Cookie: token={token}</pre>")

    return app


def django_site(key: str):  # noqa: ANN201 (a WSGI application)
    def home(request):  # noqa: ANN001, ANN202
        request.session["visitor"] = 7
        return HttpResponse(PAGE.format(""))

    settings.configure(
        SECRET_KEY=key,
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF=type("urls", (), {"urlpatterns": [path("", home)]}),
        MIDDLEWARE=["django.contrib.sessions.middleware.SessionMiddleware"],
        SESSION_ENGINE="django.contrib.sessions.backends.signed_cookies",
        SESSION_COOKIE_SECURE=True,
    )
    django.setup()
    return get_wsgi_application()


class Quiet(WSGIRequestHandler):
    def log_message(self, *args: object) -> None:
        pass


SITES = {
    8001: flask_site("dev"),
    8002: flask_site("192b9bdd22ab9ed4d12e236c78afcb9a393ec15f71bbf5dc987d54727823bcbf", on_login=True),
    8003: django_site("changeme"),
    8004: jwt_site("secret", "HS256"),
    8005: jwt_site("your-256-bit-secret", "HS384"),
    8006: jwt_site("super-secret-jwt-token-with-at-least-32-characters-long", "HS512"),
    8007: safe_site(),
    8008: docs_site(),
}

if __name__ == "__main__":
    servers = [make_server("0.0.0.0", port, app, handler_class=Quiet) for port, app in SITES.items()]  # noqa: S104
    threads = [threading.Thread(target=s.serve_forever) for s in servers]
    for t in threads:
        t.start()
