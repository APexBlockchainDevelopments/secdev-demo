"""Two ways to run the services: as a real server, or inside the test process."""
import os
import pathlib
import socket
import sqlite3
import subprocess
import sys
import time

import httpx
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read(database, sql):
    conn = sqlite3.connect(database)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


class Server:
    """main.py or fixed.py behind uvicorn, in its own empty folder."""

    def __init__(self, module, folder, secret=None, **settings):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        # main.py ignores DB_FILE and always uses this name in the current folder.
        self.database = folder / "securepay.db"
        env = {k: v for k, v in os.environ.items() if k not in ("JWT_SECRET", "SECUREPAY_URL")}
        env.update(settings, DB_FILE=str(self.database))
        if secret:
            env["JWT_SECRET"] = secret
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", f"app.{module}:app", "--app-dir", str(ROOT),
             "--port", str(port), "--log-level", "warning", "--no-proxy-headers", "--http", "h11"],
            cwd=folder, env=env)

    def wait_until_up(self):
        for _ in range(200):
            if self.process.poll() is not None:
                raise RuntimeError(f"the server stopped with exit code {self.process.returncode}")
            try:
                httpx.get(f"{self.url}/openapi.json", timeout=1).raise_for_status()
                return
            except httpx.HTTPError:
                time.sleep(0.1)
        raise RuntimeError("the server never came up")

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=20)


class Bank:
    """A customer's view of the service. It talks to a Server, or straight to a module."""

    def __init__(self, target):
        if isinstance(target, Server):
            self.database = target.database
            self.http = httpx.Client(base_url=target.url, timeout=60)
        else:
            self.module, self.database = target, target.DB
            self.http = TestClient(target.app, raise_server_exceptions=False)

    def sign_up(self, name, **headers):
        return self.http.post("/register", headers=headers,
                              json={"username": name, "password": "correct horse"})

    def register(self, name):
        r = self.sign_up(name)
        assert r.status_code == 200, r.text
        return r.json()["user_id"], {"Authorization": f"Bearer {r.json()['token']}"}

    def balance(self, account, headers):
        return self.http.get(f"/accounts/{account}", headers=headers).json()["balance"]

    def transfer(self, source, dest, amount, headers, key=None):
        if key:
            headers = {**headers, "Idempotency-Key": key}
        body = {"source_id": source, "dest_id": dest, "amount": amount}
        return self.http.post("/transfers", json=body, headers=headers).status_code

    def read(self, sql):
        return read(self.database, sql)
