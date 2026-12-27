import importlib
import secrets

import pytest

from services import Bank, Server


@pytest.fixture
def serve(tmp_path):
    """serve("main") or serve("fixed", secret="...") starts a real server.

    Anything else you pass becomes an environment variable, such as REGISTER_LIMIT="2".
    """
    running = []

    def start(module, secret=None, **settings):
        server = Server(module, tmp_path, secret, **settings)
        running.append(server)
        server.wait_until_up()
        return server

    yield start
    for server in running:
        server.stop()


@pytest.fixture
def load(tmp_path, monkeypatch):
    """load("fixed") imports the service from scratch, with an empty database.

    It gets a strong JWT_SECRET unless you pass another one. None leaves it unset.
    """
    def start(module, secret=secrets.token_urlsafe(48)):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("DB_FILE", str(tmp_path / "securepay.db"))
        if secret is None:
            monkeypatch.delenv("JWT_SECRET", raising=False)
        else:
            monkeypatch.setenv("JWT_SECRET", secret)
        return Bank(importlib.reload(importlib.import_module(f"app.{module}")))
    return start


@pytest.fixture
def bank(load):
    return load("fixed")
