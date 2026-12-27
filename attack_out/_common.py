"""Shared helpers for the SecurePay attack scripts.

Each script runs on its own against a live server (http://127.0.0.1:8000 unless
SECUREPAY_URL or the first argument says otherwise) and ends in one of four ways:

    exit 10   EXPLOITED   the attack worked
    exit 11   CAPPED      it still works, but something limits it
    exit 12   BLOCKED     the server refused it and no money moved
    other     ERROR       no server, a crash, or a result that fits none of these

So a script that crashes, or does nothing at all, never looks like a result. If a crash
counted as BLOCKED, a broken script would look like a fix.
"""
import os
import sys
import time
import uuid

import httpx

BASE = os.environ.get("SECUREPAY_URL", "http://127.0.0.1:8000")
if len(sys.argv) > 1:
    BASE = sys.argv[1]

TIMEOUT = 60.0

EXPLOITED, CAPPED, BLOCKED, UNCLEAR = 10, 11, 12, 2
LABELS = {EXPLOITED: "EXPLOITED", CAPPED: "CAPPED", BLOCKED: "BLOCKED"}


def sign_up(prefix="u"):
    """One raw POST /register with a fresh username. Returns the response."""
    username = f"{prefix}_{uuid.uuid4().hex[:10]}"
    return httpx.post(
        f"{BASE}/register",
        json={"username": username, "password": "hunter2"},
        timeout=TIMEOUT,
    )


def open_account(response):
    """Turn a sign-up response into (account_id, auth_headers)."""
    response.raise_for_status()
    data = response.json()
    headers = {"Authorization": f"Bearer {data['token']}"}
    return find_account(data["user_id"], headers), headers


def register(prefix="u"):
    """Create a fresh user and account. Returns (account_id, auth_headers).

    The fixed service limits sign-ups. That limit is 07's target, so every other
    script waits for it to clear instead of failing on it, up to three times.
    """
    response = sign_up(prefix)
    for _ in range(3):
        if response.status_code != 429:
            break
        pause = int(response.headers.get("Retry-After", "60"))
        print(f"  sign-ups are limited, waiting {pause}s", flush=True)
        time.sleep(pause)
        response = sign_up(prefix)
    return open_account(response)


def find_account(user_id, headers):
    """Resolve the account id owned by user_id (ids run in lockstep, but verify)."""
    r = httpx.get(f"{BASE}/accounts/{user_id}", headers=headers, timeout=TIMEOUT)
    if r.status_code == 200 and r.json().get("owner_id") == user_id:
        return user_id
    for aid in range(1, user_id + 64):
        r = httpx.get(f"{BASE}/accounts/{aid}", headers=headers, timeout=TIMEOUT)
        if r.status_code == 200 and r.json().get("owner_id") == user_id:
            return aid
    raise RuntimeError(f"no account found for user {user_id}")


def balance(account_id, owner_headers):
    """Read a balance with the owner's own token, so that a service which hides
    other people's accounts can still be measured."""
    r = httpx.get(f"{BASE}/accounts/{account_id}", headers=owner_headers, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()["balance"]


def transfer(source_id, dest_id, amount, headers):
    return httpx.post(
        f"{BASE}/transfers",
        json={"source_id": source_id, "dest_id": dest_id, "amount": amount},
        headers=headers,
        timeout=TIMEOUT,
    )


def honest_transfer_works(source_id, dest_id, headers):
    """A refusal only counts as a fix if an ordinary transfer still gets through.
    Otherwise the script may be broken, or the server may refuse everything."""
    return transfer(source_id, dest_id, 1, headers).status_code == 200


def preflight():
    try:
        httpx.get(f"{BASE}/openapi.json", timeout=5).raise_for_status()
    except Exception as exc:
        print(f"[!] No SecurePay instance reachable at {BASE} ({exc})\n"
              f"    Start one with: uvicorn app.main:app --port 8000", file=sys.stderr)
        sys.exit(UNCLEAR)


def banner(title, flaw):
    preflight()
    print("=" * 74)
    print(f"  {title}")
    print(f"  FLAW: {flaw}")
    print(f"  TARGET: {BASE}")
    print("=" * 74)


def verdict(exploited, blocked, how, why, capped=False):
    """End the script. `how` says what the attack got, `why` how it was stopped."""
    print("-" * 74)
    if exploited:
        code, message = EXPLOITED, how
    elif blocked:
        code, message = (CAPPED if capped else BLOCKED), why
    else:
        code, message = UNCLEAR, "neither a working attack nor a clean refusal, see above"
    print(f"[{LABELS.get(code, 'ERROR')}] {message}")
    sys.exit(code)
