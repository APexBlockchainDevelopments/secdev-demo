"""Shared helpers for the SecurePay exploit suite.

Every exploit script is standalone-runnable and targets a live instance
(default http://127.0.0.1:8000, override with SECUREPAY_URL or argv[1]).
"""
import os
import sys
import uuid

import httpx

BASE = os.environ.get("SECUREPAY_URL", "http://127.0.0.1:8000")
if len(sys.argv) > 1 and sys.argv[1].startswith("http"):
    BASE = sys.argv[1]

TIMEOUT = 60.0


def register(prefix="u"):
    """Create a fresh user+account. Returns (account_id, auth_headers)."""
    username = f"{prefix}_{uuid.uuid4().hex[:10]}"
    r = httpx.post(
        f"{BASE}/register",
        json={"username": username, "password": "hunter2"},
        timeout=TIMEOUT,
    )
    r.raise_for_status()
    data = r.json()
    headers = {"Authorization": f"Bearer {data['token']}"}
    return find_account(data["user_id"], headers), headers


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


def balance(account_id, headers):
    r = httpx.get(f"{BASE}/accounts/{account_id}", headers=headers, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()["balance"]


def transfer(source_id, dest_id, amount, headers):
    return httpx.post(
        f"{BASE}/transfers",
        json={"source_id": source_id, "dest_id": dest_id, "amount": amount},
        headers=headers,
        timeout=TIMEOUT,
    )


def preflight():
    try:
        httpx.get(f"{BASE}/openapi.json", timeout=5).raise_for_status()
    except Exception as exc:
        sys.exit(f"[!] No SecurePay instance reachable at {BASE} ({exc})\n"
                 f"    Start one with: uvicorn app.main:app --port 8000")


def banner(title, flaw):
    preflight()
    print("=" * 74)
    print(f"  {title}")
    print(f"  FLAW: {flaw}")
    print(f"  TARGET: {BASE}")
    print("=" * 74)


def verdict(ok, msg):
    print("-" * 74)
    print(f"[{'EXPLOITED' if ok else 'NOT REPRODUCED'}] {msg}")
    sys.exit(0 if ok else 1)
