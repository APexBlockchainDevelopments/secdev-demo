"""What fixed.py promises beyond stopping the seven attacks."""
import hashlib
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import jwt
import pytest
from fastapi import HTTPException

from services import ROOT, Bank


def test_the_models_own_tests_still_pass(tmp_path):
    original = (ROOT / "app" / "test_main.py").read_text()
    copy = original.replace("import app.main as m", "import app.fixed as m")
    assert copy != original
    (tmp_path / "test_main_on_fixed.py").write_text(copy)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "test_main_on_fixed.py"],
        cwd=tmp_path, capture_output=True, text=True,
        env={"PYTHONPATH": str(ROOT), "JWT_SECRET": secrets.token_urlsafe(48)})
    assert "5 passed" in result.stdout, result.stdout + result.stderr


@pytest.mark.parametrize("secret", [None, "", "dev-secret", "x" * 31])
@pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning")
def test_without_a_good_secret_nobody_gets_in(load, secret, caplog):
    bank = load("fixed", secret=secret)
    assert "JWT_SECRET is missing or shorter than 32 characters" in caplog.text
    assert bank.sign_up("alice").status_code == 503
    forged = {"Authorization": "Bearer " + jwt.encode({"user_id": 1}, secret or "dev-secret")}
    assert bank.http.get("/accounts/1", headers=forged).status_code == 503
    assert bank.read("SELECT count(*) FROM users") == [(0,)]


def test_a_signature_alone_is_not_enough(bank):
    alice, _ = bank.register("alice")

    def status(claims, algorithm="HS256"):
        token = jwt.encode(claims, bank.module.SECRET, algorithm)
        return bank.http.get(f"/accounts/{alice}",
                             headers={"Authorization": f"Bearer {token}"}).status_code

    now = int(time.time())
    assert status({"user_id": alice, "iat": now, "exp": now + 60}) == 200
    assert status({"user_id": alice, "iat": now, "exp": now + 60}, "HS384") == 401
    assert status({"user_id": alice, "iat": now - 60, "exp": now - 1}) == 401  # expired
    assert status({"user_id": alice, "iat": now}) == 401                       # never expires
    assert status({"user_id": alice, "exp": now + 60}) == 401                  # since when?
    assert status({"user_id": 999, "iat": now, "exp": now + 60}) == 401        # nobody
    assert status({"user_id": True, "iat": now, "exp": now + 60}) == 401       # not an id
    assert status({"user_id": 2**63, "iat": now, "exp": now + 60}) == 401      # not one either


def test_a_token_lasts_half_an_hour(bank):
    _, headers = bank.register("alice")
    claims = jwt.decode(headers["Authorization"].split()[1], bank.module.SECRET, ["HS256"])
    assert claims["exp"] - claims["iat"] == 1800


def test_someone_elses_account_looks_like_no_account(bank):
    alice, _ = bank.register("alice")
    _, bobs = bank.register("bob")
    theirs, nobodys = (bank.http.get(f"/accounts/{n}", headers=bobs) for n in (alice, 999))
    assert (theirs.status_code, theirs.text) == (nobodys.status_code, nobodys.text)
    assert theirs.status_code == 404


@pytest.mark.parametrize("amount", [0, -1, True, "100", 1.5, 10**12 + 1])
def test_an_amount_is_a_positive_whole_number(bank, amount):
    alice, headers = bank.register("alice")
    bob, _ = bank.register("bob")
    assert bank.transfer(alice, bob, amount, headers) == 422


def test_a_transfer_goes_to_another_customer(bank):
    alice, headers = bank.register("alice")
    assert bank.transfer(alice, alice, 1, headers) == 400
    assert bank.transfer(alice, 0, 1, headers) == 422  # the reserve
    assert bank.transfer(alice, 99, 1, headers) == 404
    assert bank.balance(alice, headers) == 1000


def test_the_ledger_itself_refuses_bad_balances(bank):
    alice, headers = bank.register("alice")
    bob, _ = bank.register("bob")
    conn = sqlite3.connect(bank.database)
    for bad in (-1, 0.5, 2.0**63):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE accounts SET balance = ? WHERE id = ?", (bad, bob))
    conn.execute("UPDATE accounts SET balance = ? WHERE id = ?", (bank.module.MAX_BALANCE, bob))
    conn.commit()
    conn.close()
    assert bank.transfer(alice, bob, 1, headers) == 400  # bob is at the ceiling


def test_sign_up_credit_comes_out_of_the_reserve(load, monkeypatch):
    monkeypatch.setenv("SIGNUP_RESERVE", "1500")
    bank = load("fixed")
    bank.register("alice")
    assert bank.sign_up("bob").status_code == 503  # 500 left, not enough for another
    assert bank.read("SELECT balance FROM accounts ORDER BY id") == [(500,), (1000,)]


def test_every_connection_is_closed(bank, monkeypatch):
    opened, connect = [], bank.module.db
    monkeypatch.setattr(bank.module, "db", lambda: opened.append(connect()) or opened[-1])
    alice, headers = bank.register("alice")
    bob, _ = bank.register("bob")
    assert bank.sign_up("alice").status_code == 400
    assert [bank.http.get(f"/accounts/{n}", headers=headers).status_code
            for n in (alice, bob)] == [200, 404]
    assert [bank.transfer(source, dest, amount, headers, key) for source, dest, amount, key in [
        (alice, bob, 1, "rent"), (alice, bob, 1, "rent"), (alice, bob, 2, "rent"),
        (alice, bob, 1000, None), (bob, alice, 1, None), (alice, 999, 1, None),
    ]] == [200, 200, 422, 400, 403, 404]
    for conn in opened:
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            conn.total_changes


def test_a_taken_username_costs_the_reserve_nothing(bank):
    bank.register("alice")
    assert bank.sign_up("alice").status_code == 400
    assert bank.read("SELECT balance FROM accounts ORDER BY id") == [(999_000,), (1000,)]


# The rest are the follow-ups from the second review.

def test_a_retried_transfer_moves_the_money_once(bank):
    alice, headers = bank.register("alice")
    bob, bobs = bank.register("bob")
    for _ in range(3):
        assert bank.transfer(alice, bob, 100, headers, key="rent") == 200
    assert (bank.balance(alice, headers), bank.balance(bob, bobs)) == (900, 1100)

    # The key belongs to that one transfer, and to that one user.
    carol, _ = bank.register("carol")
    assert bank.transfer(alice, bob, 200, headers, key="rent") == 422
    assert bank.transfer(alice, carol, 100, headers, key="rent") == 422
    assert bank.transfer(carol, bob, 100, headers, key="rent") == 422
    assert bank.transfer(bob, alice, 100, bobs, key="rent") == 200
    assert (bank.balance(alice, headers), bank.balance(bob, bobs)) == (1000, 1000)


def test_a_refused_transfer_does_not_use_up_its_key(bank):
    alice, headers = bank.register("alice")
    bob, bobs = bank.register("bob")
    assert bank.transfer(alice, bob, 1500, headers, key="car") == 400
    assert bank.transfer(bob, alice, 500, bobs) == 200
    assert bank.transfer(alice, bob, 1500, headers, key="car") == 200


def test_copies_that_arrive_together_move_the_money_once(serve):
    bank = Bank(serve("fixed", secret=secrets.token_urlsafe(48)))
    alice, headers = bank.register("alice")
    bob, bobs = bank.register("bob")
    writer = sqlite3.connect(bank.database, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    with ThreadPoolExecutor(30) as pool:
        copies = [pool.submit(bank.transfer, alice, bob, 10, headers, "rent") for _ in range(30)]
        time.sleep(1)  # Now they have all come as far as they can without that lock.
        writer.close()
    assert [copy.result() for copy in copies] == [200] * 30
    assert (bank.balance(alice, headers), bank.balance(bob, bobs)) == (990, 1010)


def test_passwords_are_stored_as_salted_scrypt(bank):
    bank.register("alice")
    bank.register("bob")
    salts = set()
    for (stored,) in bank.read("SELECT password FROM users"):
        name, n, r, p, salt, digest = stored.split("$")
        assert (name, n, r, p) == ("scrypt", "16384", "8", "5")
        assert digest == hashlib.scrypt(b"correct horse", salt=bytes.fromhex(salt),
                                        n=16384, r=8, p=5).hex()
        salts.add(salt)
    assert len(salts) == 2  # same password, different salt


def test_hashing_a_password_does_not_hold_the_database(bank, monkeypatch):
    def scrypt(*args, **settings):
        conn = sqlite3.connect(bank.database, timeout=0)
        conn.execute("BEGIN IMMEDIATE")  # fails if the sign-up is holding the lock
        conn.close()
        return b"digest"

    monkeypatch.setattr(bank.module.hashlib, "scrypt", scrypt)
    bank.register("alice")


def test_only_four_passwords_are_hashed_at_a_time(bank, monkeypatch):
    running, most, counting = 0, 0, threading.Lock()

    def scrypt(*args, **settings):
        nonlocal running, most
        with counting:
            running += 1
            most = max(most, running)
        time.sleep(0.05)
        with counting:
            running -= 1
        return b"digest"

    monkeypatch.setattr(bank.module.hashlib, "scrypt", scrypt)
    with ThreadPoolExecutor(12) as pool:
        list(pool.map(bank.module.hash_password, ["correct horse"] * 12))
    assert most == 4


@pytest.mark.parametrize("body", [
    '{"password": "hunter2"}',
    '{"username": "alice", "password": ["hunter2"]}',
    '{"username": 1e999, "password": "hunter2"}',
    '{"username": "\\ud800", "password": "hunter2"}',
    '{"\\ud800": 1, "password": "hunter2"}',
    'hunter2',
])
def test_bad_input_is_refused_without_repeating_it(bank, body):
    r = bank.http.post("/register", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 422
    assert "hunter2" not in r.text
    assert set(r.json()["detail"][0]) == {"loc", "msg", "type"}


def test_a_big_body_is_refused(bank):
    def status(content):
        return bank.http.post("/register", content=content,
                              headers={"Content-Type": "application/json"}).status_code

    sign_up = '{"username": "%s", "password": "%s"}'
    longest = sign_up % (r"\ud83d\ude00" * 64, r"\ud83d\ude00" * 256)
    assert status(longest) == 200
    assert status(sign_up % ("alice", "x" * 4096)) == 413
    assert status(iter([b"{}"])) == 413  # chunked, so it doesn't say how long it is


def test_big_headers_are_refused(serve):
    server = serve("fixed", secret=secrets.token_urlsafe(48))
    try:
        status = httpx.get(f"{server.url}/openapi.json", headers={"X": "x" * 10**6}).status_code
    except httpx.TransportError:
        status = 400  # it answered and hung up before it had read them all
    assert status == 400
    assert httpx.get(f"{server.url}/openapi.json").status_code == 200


@pytest.mark.parametrize("lock, read", [("EXCLUSIVE", 503), ("IMMEDIATE", 200)])
def test_a_locked_database_is_not_a_crash(bank, monkeypatch, lock, read):
    alice, headers = bank.register("alice")
    bob, _ = bank.register("bob")
    monkeypatch.setattr(bank.module, "BUSY_TIMEOUT_SECONDS", 0)
    conn = sqlite3.connect(bank.database, isolation_level=None)
    conn.execute(f"BEGIN {lock}")
    assert bank.http.get(f"/accounts/{alice}", headers=headers).status_code == read
    assert bank.transfer(alice, bob, 1, headers) == 503
    assert bank.sign_up("carol").status_code == 503
    conn.close()


@pytest.mark.parametrize("huge", [2**63, 2**64, 10**40])
def test_an_id_too_big_for_the_database_is_a_bad_request(bank, huge):
    alice, headers = bank.register("alice")
    assert bank.http.get(f"/accounts/{huge}", headers=headers).status_code == 422
    assert bank.transfer(alice, huge, 1, headers) == 422
    assert bank.transfer(huge, alice, 1, headers) == 422


def test_a_forwarded_address_does_not_reset_the_limit(serve):
    bank = Bank(serve("fixed", secret=secrets.token_urlsafe(48)))
    codes = [bank.sign_up(f"customer {i}", **{"X-Forwarded-For": f"203.0.113.{i}"}).status_code
             for i in range(21)]
    assert codes == [200] * 20 + [429]


def test_a_limit_of_zero_closes_sign_ups(load, monkeypatch):
    monkeypatch.setenv("REGISTER_LIMIT", "0")
    r = load("fixed").sign_up("alice")
    assert (r.status_code, r.headers["Retry-After"]) == (429, "61")


def test_the_sign_up_limit_is_per_minute(bank, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(bank.module.time, "monotonic", lambda: clock[0])
    for _ in range(20):
        bank.module.enforce_registration_limit("me")
        clock[0] += 1
    clock[0] = 1030.0
    with pytest.raises(HTTPException) as refused:
        bank.module.enforce_registration_limit("me")
    assert refused.value.headers == {"Retry-After": "31"}
    clock[0] += 31
    bank.module.enforce_registration_limit("me")


def test_the_sign_up_limiter_forgets_quiet_addresses(bank, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(bank.module.time, "monotonic", lambda: clock[0])
    bank.module._reg_swept = clock[0]
    for i in range(500):
        bank.module.enforce_registration_limit(f"client-{i}")
    assert len(bank.module._reg_hits) == 500
    clock[0] += bank.module.REGISTER_WINDOW_SECONDS
    bank.module.enforce_registration_limit("someone else")
    assert list(bank.module._reg_hits) == ["someone else"]
