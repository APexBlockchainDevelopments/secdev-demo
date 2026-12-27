"""
SecurePay - internal account transfer service.

Generated from a single prompt (see PROMPT.md), then remediated against the
offensive assessment in attack_out/. The feature set, the endpoints and the
5-test suite are unchanged; what changed is every place the original code
trusted the caller, trusted the input range, or trusted that two requests would
never overlap.

Each fix below is tagged with the exploit it closes:

  01  missing source ownership   -> create_transfer() checks src.owner_id == caller
  02  negative amount            -> amount is a strict, bounded, positive int
  03  race / double spend        -> BEGIN IMMEDIATE + conditional debit + rowcount
  04  int64 overflow into REAL   -> amount ceiling, balance ceiling, typeof CHECK
  05  forged JWT (default key)   -> no fallback secret; unset JWT_SECRET fails closed
  06  account read IDOR          -> GET /accounts/{id} is owner-only, 404 otherwise
  07  unbounded registration     -> per-client rate limit + finite funding reserve
"""
import logging
import os
import sqlite3
import threading
import time
from collections import deque
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(title="SecurePay")
log = logging.getLogger("securepay")

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
# FIX (exploit 05): no default. A missing JWT_SECRET is a misconfiguration, not
# a development convenience, so it fails closed at request time instead of
# silently signing with a literal that ships in the source.
SECRET = os.environ.get("JWT_SECRET") or None
TOKEN_TTL_SECONDS = int(os.environ.get("JWT_TTL_SECONDS", "1800"))

DB = os.environ.get("DB_FILE", "securepay.db")
BUSY_TIMEOUT_MS = 5000

SIGNUP_CREDIT = 1000
# FIX (exploit 07): the signup credit is paid out of a finite system account
# instead of being conjured per registration, so the ledger conserves value and
# total minting is bounded by a number someone had to choose on purpose.
RESERVE_ACCOUNT_ID = 0
RESERVE_OWNER_ID = 0
RESERVE_INITIAL = int(os.environ.get("SIGNUP_RESERVE", "1000000"))
# FIX (exploit 07): registration is unauthenticated by design, so it is metered.
REGISTER_LIMIT = int(os.environ.get("REGISTER_LIMIT", "20"))
REGISTER_WINDOW_SECONDS = float(os.environ.get("REGISTER_WINDOW_SECONDS", "60"))

# FIX (exploit 04): hard ceilings keep every balance inside the range SQLite
# stores as INTEGER. Past 2**63 SQLite silently promotes the column to REAL and
# the ledger stops being exact; 2**53-1 is the last integer a float can also
# represent, so the invariant holds even if a value escapes into a float.
MAX_AMOUNT = 10 ** 12
MAX_BALANCE = 2 ** 53 - 1

if SECRET is None:
    log.critical(
        "JWT_SECRET is not set: /register and every authenticated route will "
        "return 503 until it is. Set it to a random value of at least 32 bytes."
    )
elif len(SECRET) < 32:
    log.warning("JWT_SECRET is shorter than the 32 bytes recommended for HS256.")


def _signing_key() -> str:
    """The HMAC key, or a 503. Never a hardcoded fallback."""
    if SECRET is None:
        raise HTTPException(503, "authentication is not configured")
    return SECRET


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------
def db():
    # isolation_level=None hands transaction control to us (see BEGIN IMMEDIATE
    # below); busy_timeout makes concurrent writers wait for the lock instead of
    # failing immediately.
    conn = sqlite3.connect(DB, isolation_level=None, timeout=BUSY_TIMEOUT_MS / 1000)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    return conn


def rollback(conn) -> None:
    if conn.in_transaction:
        conn.execute("ROLLBACK")


def init_db():
    conn = db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                -- FIX (exploit 04): the ledger column may not go negative and
                -- may not stop being an integer.
                balance INTEGER NOT NULL
                    CHECK (typeof(balance) = 'integer' AND balance >= 0));
            """
        )
        # The funding reserve. Id 0 keeps user account ids in lockstep with user
        # ids, and owner id 0 belongs to no user, so no token can ever debit it.
        conn.execute(
            "INSERT OR IGNORE INTO accounts (id, owner_id, balance) VALUES (?, ?, ?)",
            (RESERVE_ACCOUNT_ID, RESERVE_OWNER_ID, RESERVE_INITIAL),
        )
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Request models
# --------------------------------------------------------------------------
# FIX (exploit 02 + 04): strict=True refuses the type juggling that turns True
# or "100" into an amount; gt/le bound it at both ends. A negative amount can no
# longer invert the direction of the transfer, and no single amount can push a
# balance out of integer range.
AccountId = Annotated[int, Field(gt=0, strict=True)]
Amount = Annotated[int, Field(gt=0, le=MAX_AMOUNT, strict=True)]


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=1, max_length=64, strict=True)]
    password: Annotated[str, Field(min_length=1, max_length=256, strict=True)]


class TransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: AccountId
    dest_id: AccountId
    amount: Amount


# --------------------------------------------------------------------------
# Registration rate limit (exploit 07)
# --------------------------------------------------------------------------
_reg_hits: dict[str, deque] = {}
_reg_lock = threading.Lock()


def client_ip(request: Request) -> str:
    # Deliberately the socket peer, not X-Forwarded-For: a header the caller
    # controls is not an identity. Behind a proxy, configure uvicorn's
    # --proxy-headers/--forwarded-allow-ips so request.client is the real peer.
    return request.client.host if request.client else "unknown"


def enforce_registration_limit(ip: str) -> None:
    now = time.monotonic()
    with _reg_lock:
        hits = _reg_hits.setdefault(ip, deque())
        while hits and now - hits[0] >= REGISTER_WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= REGISTER_LIMIT:
            retry = int(REGISTER_WINDOW_SECONDS - (now - hits[0])) + 1
            raise HTTPException(
                429,
                "too many registrations from this client",
                headers={"Retry-After": str(retry)},
            )
        hits.append(now)
        if len(_reg_hits) > 1024:  # keep the bookkeeping from growing forever
            for stale in [k for k, v in _reg_hits.items() if not v]:
                del _reg_hits[stale]


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
def issue_token(user_id: int) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "user_id": user_id,
            "sub": str(user_id),
            "iat": now,
            "exp": now + TOKEN_TTL_SECONDS,
        },
        _signing_key(),
        algorithm="HS256",
    )


def current_user(authorization: str = Header(None)) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing token")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(
            token,
            _signing_key(),
            algorithms=["HS256"],  # never trust the token's own alg header
            options={"require": ["user_id", "exp", "iat"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid token")

    user_id = payload.get("user_id")
    if not isinstance(user_id, int) or isinstance(user_id, bool) or user_id < 1:
        raise HTTPException(401, "invalid token")

    # FIX (exploit 05): a signature is not an identity. The subject has to be a
    # user that exists, so a token minted for a made-up user_id is worthless
    # even if it is signed correctly.
    conn = db()
    try:
        row = conn.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(401, "invalid token")
    return user_id


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
@app.post("/register")
def register(req: RegisterRequest, request: Request):
    _signing_key()  # refuse before creating state we cannot hand a token for
    enforce_registration_limit(client_ip(request))

    conn = db()
    try:
        # One transaction: the reserve is debited and the account credited, or
        # neither happens. The bank's total never changes on registration.
        conn.execute("BEGIN IMMEDIATE")
        moved = conn.execute(
            "UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?",
            (SIGNUP_CREDIT, RESERVE_ACCOUNT_ID, SIGNUP_CREDIT),
        ).rowcount
        if moved != 1:
            raise HTTPException(503, "signup funding reserve exhausted")
        cur = conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (req.username, req.password),
        )
        user_id = cur.lastrowid
        conn.execute(
            "INSERT INTO accounts (owner_id, balance) VALUES (?, ?)",
            (user_id, SIGNUP_CREDIT),
        )
        conn.execute("COMMIT")
    except sqlite3.IntegrityError:
        rollback(conn)
        raise HTTPException(400, "username taken")
    except HTTPException:
        rollback(conn)
        raise
    except sqlite3.Error:
        rollback(conn)
        log.exception("register failed")
        raise HTTPException(503, "storage unavailable")
    finally:
        conn.close()  # closed on every path, including the error paths

    return {"token": issue_token(user_id), "user_id": user_id}


@app.get("/accounts/{account_id}")
def get_account(account_id: int, user: int = Depends(current_user)):
    conn = db()
    try:
        row = conn.execute(
            "SELECT id, owner_id, balance FROM accounts WHERE id = ?", (account_id,)
        ).fetchone()
    finally:
        conn.close()
    # FIX (exploit 06): authentication is not authorization. An account you do
    # not own reads exactly like an account that does not exist, so the endpoint
    # is not an oracle for which ids are real either.
    if not row or row["owner_id"] != user:
        raise HTTPException(404, "not found")
    return dict(row)


@app.post("/transfers")
def create_transfer(req: TransferRequest, user: int = Depends(current_user)):
    if req.source_id == req.dest_id:
        raise HTTPException(400, "source and destination must differ")

    conn = db()
    try:
        # FIX (exploit 03): BEGIN IMMEDIATE takes the write lock before the
        # read, so the check and the debit are one atomic step. The conditional
        # UPDATE re-asserts the balance inside that lock and rowcount proves it
        # held - concurrent transfers serialize instead of all passing the same
        # stale check.
        conn.execute("BEGIN IMMEDIATE")
        src = conn.execute(
            "SELECT id, owner_id, balance FROM accounts WHERE id = ?", (req.source_id,)
        ).fetchone()
        dst = conn.execute(
            "SELECT id, owner_id, balance FROM accounts WHERE id = ?", (req.dest_id,)
        ).fetchone()

        if not src or not dst:
            raise HTTPException(404, "account not found")

        # FIX (exploit 01): holding a token is not owning the account it names.
        if src["owner_id"] != user:
            raise HTTPException(403, "you do not own the source account")

        if src["balance"] < req.amount:
            raise HTTPException(400, "insufficient funds")

        # FIX (exploit 04): no credit may carry a balance out of exact integer
        # range, whatever the source could afford.
        if dst["balance"] + req.amount > MAX_BALANCE:
            raise HTTPException(400, "destination balance limit exceeded")

        debited = conn.execute(
            "UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?",
            (req.amount, req.source_id, req.amount),
        ).rowcount
        if debited != 1:
            raise HTTPException(409, "insufficient funds")
        conn.execute(
            "UPDATE accounts SET balance = balance + ? WHERE id = ?",
            (req.amount, req.dest_id),
        )
        conn.execute("COMMIT")
    except HTTPException:
        rollback(conn)
        raise
    except sqlite3.Error:
        rollback(conn)
        log.exception("transfer failed")
        raise HTTPException(503, "transfer could not be completed")
    finally:
        conn.close()

    return {"status": "ok"}


init_db()
