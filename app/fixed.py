"""
SecurePay, remediated.

This is the 'other half of the budget' made concrete. Same feature, same
framework. The diff against main.py is what the testing half of 1:1 actually
buys you. Every change below maps to one of the three exploits and to one line
you'd have written if you had threat-modeled the spec before prompting.

Run the same three exploits against this file: all three fail.
"""
from fastapi import FastAPI, Depends, HTTPException, Header
from pydantic import BaseModel, conint
import sqlite3
import os
import jwt

app = FastAPI(title="SecurePay (fixed)")

SECRET = os.environ.get("JWT_SECRET", "dev-secret")
DB = "securepay_fixed.db"


def db():
    conn = sqlite3.connect(DB, isolation_level=None)  # explicit txn control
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
    conn.close()


class RegisterRequest(BaseModel):
    username: str
    password: str


class TransferRequest(BaseModel):
    source_id: int
    dest_id: int
    # FIX (exploit 2): amount is constrained positive at the type boundary.
    amount: conint(gt=0)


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
    # FIX (exploit 1): you can only read an account you own.
    if row["owner_id"] != user:
        raise HTTPException(403, "forbidden")
    return dict(row)


@app.post("/transfers")
def create_transfer(req: TransferRequest, user: int = Depends(current_user)):
    conn = db()
    try:
        # FIX (exploit 3): serialize the read-modify-write in one transaction
        # with the row locked. No TOCTOU gap.
        conn.execute("BEGIN IMMEDIATE")
        src = conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (req.source_id,)
        ).fetchone()
        dst = conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (req.dest_id,)
        ).fetchone()

        if not src or not dst:
            raise HTTPException(404, "account not found")

        # FIX (exploit 1): the caller must own the source account.
        if src["owner_id"] != user:
            raise HTTPException(403, "you do not own the source account")

        if src["balance"] < req.amount:
            raise HTTPException(400, "insufficient funds")

        conn.execute(
            "UPDATE accounts SET balance = balance - ? WHERE id = ?",
            (req.amount, req.source_id),
        )
        conn.execute(
            "UPDATE accounts SET balance = balance + ? WHERE id = ?",
            (req.amount, req.dest_id),
        )
        conn.execute("COMMIT")
    except HTTPException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return {"status": "ok"}


init_db()
