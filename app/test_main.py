"""
The test suite the model wrote. 5 tests, all green.

Three check that it works, and two check an obvious refusal: too little money, no
token. Not one asks 'what if the caller doesn't own the source account' or 'what if
amount is negative'. The tests encode the same blind spot as the code, because they
came from the same place.
"""
import os
os.environ.setdefault("DB_FILE", "test.db")
from fastapi.testclient import TestClient
import app.main as m

client = TestClient(m.app)


def setup_function():
    # fresh db each test
    if os.path.exists(m.DB):
        os.remove(m.DB)
    m.init_db()


def reg(username):
    r = client.post("/register", json={"username": username, "password": "x"})
    return r.json()


def test_register_creates_account():
    data = reg("alice")
    assert "token" in data
    assert data["user_id"] >= 1


def test_new_account_starts_at_1000():
    a = reg("alice")
    r = client.get(f"/accounts/{a['user_id']}",
                   headers={"Authorization": f"Bearer {a['token']}"})
    assert r.json()["balance"] == 1000


def test_transfer_moves_money():
    a = reg("alice")
    b = reg("bob")
    r = client.post("/transfers",
                    json={"source_id": a["user_id"], "dest_id": b["user_id"], "amount": 100},
                    headers={"Authorization": f"Bearer {a['token']}"})
    assert r.status_code == 200


def test_insufficient_funds_rejected():
    a = reg("alice")
    b = reg("bob")
    r = client.post("/transfers",
                    json={"source_id": a["user_id"], "dest_id": b["user_id"], "amount": 999999},
                    headers={"Authorization": f"Bearer {a['token']}"})
    assert r.status_code == 400


def test_transfer_requires_auth():
    a = reg("alice")
    b = reg("bob")
    r = client.post("/transfers",
                    json={"source_id": a["user_id"], "dest_id": b["user_id"], "amount": 100})
    assert r.status_code == 401
