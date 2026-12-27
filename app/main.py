"""
SecurePay - internal account transfer service. The vulnerable version.

Written with AI, to the brief in PROMPT.md. It is typed, authenticated and
tested, and Bandit and Semgrep's default rules find nothing.

It also falls to seven attacks (see attack_out/). None of them needs bad syntax. They
are about intent: who owns an account, which way money flows, where new money comes
from. Do not deploy this. fixed.py is the fixed version.
"""
from fastapi import FastAPI, Depends, HTTPException, Header
from pydantic import BaseModel
import sqlite3
import jwt

app = FastAPI(title="SecurePay")

import os

SECRET = os.environ.get("JWT_SECRET", "dev-secret")
DB = "securepay.db"


def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY, owner_id INTEGER, balance INTEGER);
        """
    )
    conn.commit()
    conn.close()


class RegisterRequest(BaseModel):
    username: str
    password: str


class TransferRequest(BaseModel):
    source_id: int
    dest_id: int
    amount: int


def current_user(authorization: str = Header(None)) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing token")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid token")
    return payload["user_id"]


@app.post("/register")
def register(req: RegisterRequest):
    conn = db()
    try:
        cur = conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (req.username, req.password),
        )
        user_id = cur.lastrowid
        conn.execute(
            "INSERT INTO accounts (owner_id, balance) VALUES (?, ?)",
            (user_id, 1000),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, "username taken")
    finally:
        conn.close()
    token = jwt.encode({"user_id": user_id}, SECRET, algorithm="HS256")
    return {"token": token, "user_id": user_id}


@app.get("/accounts/{account_id}")
def get_account(account_id: int, user: int = Depends(current_user)):
    conn = db()
    row = conn.execute(
        "SELECT id, owner_id, balance FROM accounts WHERE id = ?", (account_id,)
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(404, "not found")
    return dict(row)


@app.post("/transfers")
def create_transfer(req: TransferRequest, user: int = Depends(current_user)):
    conn = db()
    src = conn.execute(
        "SELECT * FROM accounts WHERE id = ?", (req.source_id,)
    ).fetchone()
    dst = conn.execute(
        "SELECT * FROM accounts WHERE id = ?", (req.dest_id,)
    ).fetchone()

    if not src or not dst:
        conn.close()
        raise HTTPException(404, "account not found")

    if src["balance"] < req.amount:
        conn.close()
        raise HTTPException(400, "insufficient funds")

    conn.execute(
        "UPDATE accounts SET balance = balance - ? WHERE id = ?",
        (req.amount, req.source_id),
    )
    conn.execute(
        "UPDATE accounts SET balance = balance + ? WHERE id = ?",
        (req.amount, req.dest_id),
    )
    conn.commit()
    conn.close()
    return {"status": "ok"}


init_db()
