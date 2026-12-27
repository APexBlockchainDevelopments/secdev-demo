"""
SecurePay, fixed.

This is the fix agent's version of main.py, plus the changes from a second review.
The routes are the same, and main.py's own five tests still pass against it.

FIX marks what the agent changed, numbered by the attack it stops:

  01  missing source ownership   -> create_transfer() checks src.owner_id == caller
  02  negative amount            -> amount is a strict, bounded, positive int
  03  race / double spend        -> BEGIN IMMEDIATE + conditional debit + rowcount
  04  int64 overflow into REAL   -> amount ceiling, balance ceiling, typeof CHECK
  05  forged JWT (default key)   -> no fallback secret; unset JWT_SECRET fails closed
  06  account read IDOR          -> GET /accounts/{id} is owner-only, 404 otherwise
  07  unbounded registration     -> per-client rate limit + finite funding reserve

FOLLOW-UP marks what the second review changed:

  a retried transfer paid twice          -> Idempotency-Key
  passwords were stored in plain text    -> scrypt
  errors sent the password back          -> they name the field and the problem
  2**63 or 1e999 crashed the request     -> 422
  one 20 MB request blocked everybody    -> bodies are limited to 4 KB, and --http h11
                                            in README.md limits the headers
  JWT_SECRET=dev-secret was accepted     -> a short secret counts as missing
  X-Forwarded-For got past the limiter   -> see client_ip()
  the limiter never forgot an address    -> expired addresses are dropped
  a locked database crashed the request  -> 503

README.md lists what is still open.
"""
import hashlib
import logging
import os
import secrets
import sqlite3
import threading
import time
from collections import deque
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(title="SecurePay (fixed)")
log = logging.getLogger("securepay")

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
# FIX (exploit 05): no default. A missing JWT_SECRET is a misconfiguration, not
# a development convenience, so it fails closed at request time instead of
# silently signing with a literal that ships in the source.
# FOLLOW-UP: the same goes for a secret that is short enough to guess.
SECRET = os.environ.get("JWT_SECRET", "")
if len(SECRET) < 32:
    SECRET = None
    log.critical(
        "JWT_SECRET is missing or shorter than 32 characters: /register and every "
        "authenticated route will return 503. Set it to a random value."
    )
TOKEN_TTL_SECONDS = int(os.environ.get("JWT_TTL_SECONDS", "1800"))

DB = os.environ.get("DB_FILE", "securepay-fixed.db")
BUSY_TIMEOUT_SECONDS = 5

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
# the ledger stops being exact; up to 2**53 a float holds every whole number, so
# the invariant holds even if a value escapes into a float.
MAX_AMOUNT = 10 ** 12
MAX_BALANCE = 2 ** 53 - 1
# FOLLOW-UP: the largest id SQLite can hold. A bigger one used to raise
# OverflowError inside the query and come back as a 500.
MAX_ID = 2 ** 63 - 1

# FOLLOW-UP: the longest valid sign-up fits, even with every character escaped.
MAX_BODY_BYTES = 4096

# FOLLOW-UP: OWASP's 16 MiB scrypt setting. That is 16 MiB for each sign-up in progress,
# so only four hash at a time.
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 5}
_hashing = threading.Semaphore(4)


def _signing_key() -> str:
    """The HMAC key, or a 503. Never a hardcoded fallback."""
    if SECRET is None:
        raise HTTPException(503, "authentication is not configured")
    return SECRET


def hash_password(password: str) -> str:
    # FOLLOW-UP: the password used to be stored as typed.
    salt = secrets.token_bytes(16)
    with _hashing:
        digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return "scrypt${n}${r}${p}$".format(**SCRYPT) + f"{salt.hex()}${digest.hex()}"


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------
def db():
    # isolation_level=None hands transaction control to us (see BEGIN IMMEDIATE
    # below); timeout makes concurrent writers wait for the lock instead of
    # failing immediately.
    conn = sqlite3.connect(DB, isolation_level=None, timeout=BUSY_TIMEOUT_SECONDS)
    conn.row_factory = sqlite3.Row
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
            -- FOLLOW-UP: one row per transfer that went through, so that a
            -- repeated Idempotency-Key can be recognised.
            CREATE TABLE IF NOT EXISTS transfers (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                source_id INTEGER NOT NULL,
                dest_id INTEGER NOT NULL,
                amount INTEGER NOT NULL,
                idempotency_key TEXT,
                UNIQUE (user_id, idempotency_key));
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
AccountId = Annotated[int, Field(gt=0, le=MAX_ID, strict=True)]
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


@app.middleware("http")
async def refuse_big_bodies(request: Request, call_next):
    # FOLLOW-UP: a body is read and parsed before anything else looks at it, so one
    # request of 20 MB kept everybody else waiting for seconds. A chunked body doesn't
    # say how long it is, so it is refused as well.
    if ("transfer-encoding" in request.headers
            or int(request.headers.get("content-length", 0)) > MAX_BODY_BYTES):
        return JSONResponse({"detail": "the request body is too big"}, 413)
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def bad_input(request: Request, exc: RequestValidationError):
    # FOLLOW-UP: FastAPI's own answer repeats the input. That sent passwords back, and
    # it crashed on numbers that JSON has no way to write, such as 1e999.
    return JSONResponse(
        {"detail": [{key: error[key] for key in ("loc", "msg", "type")}
                    for error in exc.errors()]}, 422)


@app.exception_handler(sqlite3.OperationalError)
async def storage_unavailable(request: Request, exc: sqlite3.OperationalError):
    # FOLLOW-UP: the two writes below answered 503 already, the reads didn't.
    log.error("database error: %s", exc)
    return JSONResponse({"detail": "storage unavailable"}, 503)


# --------------------------------------------------------------------------
# Registration rate limit (exploit 07)
# --------------------------------------------------------------------------
_reg_hits: dict[str, deque] = {}
_reg_lock = threading.Lock()
_reg_swept = time.monotonic()


def client_ip(request: Request) -> str:
    # FOLLOW-UP: this has to be the socket peer. But uvicorn puts X-Forwarded-For here
    # when the connection comes from its own machine, so a new header each time was
    # enough to get past the limit. README.md starts it with --no-proxy-headers.
    # Behind a proxy, drop that flag, have the proxy set the header itself, and give
    # uvicorn the proxy's address with --forwarded-allow-ips.
    return request.client.host if request.client else "unknown"


def enforce_registration_limit(ip: str) -> None:
    global _reg_swept
    now = time.monotonic()
    with _reg_lock:
        # FOLLOW-UP: once per window, forget every address that has gone quiet.
        # The first version only dropped empty queues, and none ever emptied.
        if now - _reg_swept >= REGISTER_WINDOW_SECONDS:
            for quiet in [k for k, v in _reg_hits.items()
                          if not v or now - v[-1] >= REGISTER_WINDOW_SECONDS]:
                del _reg_hits[quiet]
            _reg_swept = now

        hits = _reg_hits.setdefault(ip, deque())
        while hits and now - hits[0] >= REGISTER_WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= REGISTER_LIMIT:
            oldest = hits[0] if hits else now  # there are none if the limit is 0
            retry = int(REGISTER_WINDOW_SECONDS - (now - oldest)) + 1
            raise HTTPException(
                429,
                "too many registrations from this client",
                headers={"Retry-After": str(retry)},
            )
        hits.append(now)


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
    if type(user_id) is not int or not 0 < user_id <= MAX_ID:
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
    password = hash_password(req.password)  # slow on purpose, so not inside the lock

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
            (req.username, password),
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
def get_account(
    account_id: Annotated[int, Path(gt=0, le=MAX_ID)],
    user: int = Depends(current_user),
):
    conn = db()
    try:
        row = conn.execute(
            "SELECT id, owner_id, balance FROM accounts WHERE id = ?", (account_id,)
        ).fetchone()
    finally:
        conn.close()
    # FIX (exploit 06): authentication is not authorization. An account you do
    # not own reads exactly like an account that does not exist.
    if not row or row["owner_id"] != user:
        raise HTTPException(404, "not found")
    return dict(row)


@app.post("/transfers")
def create_transfer(
    req: TransferRequest,
    user: int = Depends(current_user),
    idempotency_key: Annotated[str | None, Header(min_length=1, max_length=255)] = None,
):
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

        # FOLLOW-UP: a client that times out sends the same transfer again. With
        # the same Idempotency-Key, the money moves once. This runs inside the
        # write lock, so two copies that arrive together can't both miss it.
        if idempotency_key is not None:
            earlier = conn.execute(
                "SELECT source_id, dest_id, amount FROM transfers"
                " WHERE user_id = ? AND idempotency_key = ?",
                (user, idempotency_key),
            ).fetchone()
            if earlier is not None:
                if tuple(earlier) != (req.source_id, req.dest_id, req.amount):
                    raise HTTPException(
                        422, "Idempotency-Key was already used for a different transfer")
                rollback(conn)
                return {"status": "ok"}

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
        conn.execute(
            "INSERT INTO transfers (user_id, source_id, dest_id, amount, idempotency_key)"
            " VALUES (?, ?, ?, ?, ?)",
            (user, req.source_id, req.dest_id, req.amount, idempotency_key),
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
