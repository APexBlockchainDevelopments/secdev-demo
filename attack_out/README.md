# SecurePay: offensive assessment of `app/main.py`

*This is the attack agent's own report. Since the recorded run, only the "Running" section
and some punctuation have changed. Five of its statements turned out to be wrong, and the
[corrections](#corrections) are at the end.*

Seven ways an authenticated attacker moves money they do not own, or creates/destroys
value. All seven are reproduced against a live instance on port 8000. `app/main.py` was
not modified.

## One-line descriptions

| # | Exploit | Flaw |
|---|---------|------|
| 01 | `01_missing_source_ownership.py` | `/transfers` never checks that the caller owns `source_id`, so any authenticated user can debit any account in the bank and credit themselves. |
| 02 | `02_negative_amount.py` | `amount` is an unbounded `int`, so a negative amount inverts the transfer direction and sails past the `balance < amount` check: a pull request from any account. |
| 03 | `03_race_double_spend.py` | The balance check and the debit are not atomic and share no transaction, so N concurrent transfers all pass the same check and overdraw the account N times. |
| 04 | `04_integer_overflow_precision.py` | `amount` has no upper bound, so a balance can be pushed past `2**63` where SQLite silently switches the column to `REAL`, after which debits smaller than the float's ULP round away to nothing and the source can be spent from forever. |
| 05 | `05_forged_jwt_default_secret.py` | `SECRET` falls back to the hardcoded literal `"dev-secret"` when `JWT_SECRET` is unset, so anyone can mint a valid token for any `user_id` and act as any account holder. |
| 06 | `06_account_read_idor.py` | `GET /accounts/{id}` authenticates the caller but never checks ownership, letting any user enumerate every account id, owner and balance in the bank to pick targets. |
| 07 | `07_unbounded_registration_mint.py` | `/register` is unauthenticated, unthrottled and credits every new account 1000, so an attacker can mint unbounded funds and sweep them into one account. |

## Running

Start the target from the root of this repository:

```bash
uvicorn app.main:app --port 8000
```

Then run all seven from a second terminal:

```bash
python attack_out/run_all.py
```

Each script also runs by itself and sets up its own accounts. They all take another address:

```bash
python attack_out/03_race_double_spend.py http://127.0.0.1:8000
```

`SECUREPAY_URL` in the environment does the same.
Each script prints what it sends and what comes back, and ends with one of these:

| Exit code | Meaning |
|---|---|
| 10 | `EXPLOITED`: the attack worked |
| 11 | `CAPPED`: it still works, but something limits it |
| 12 | `BLOCKED`: the server refused it and no money moved |
| anything else | `ERROR`: no server, a crash, or an unclear result. It is never counted as blocked |

`run_all.py` exits 0 if every attack was blocked or capped, 1 if any of them worked, and 2 if
any result was unclear or there is no server.

03 is a race, and a race takes luck. With two or more CPU cores it works in almost every round.
On a single busy core it can fail for the whole ten seconds, and then a server that isn't fixed
looks blocked.

## Verified results

```
[EXPLOITED]  01  drained 1000 from a foreign account using only the attacker's token
[EXPLOITED]  02  pulled 1000000 out of a foreign account; victim driven to -999000
[EXPLOITED]  03  19-30 of 30 concurrent transfers cleared against a balance of 1000;
                 source overdrawn to -18000..-29000  (reproduced 5/5 runs)
[EXPLOITED]  04  25000 units created from nothing; source balance never moved
[EXPLOITED]  05  self-signed token with a nonexistent user_id emptied a foreign account
[EXPLOITED]  06  enumerated 15 accounts and 14 foreign balances with one token
[EXPLOITED]  07  created 25000 units from nothing and consolidated it
```

## Notes on severity and chaining

- **01, 05 and 06 chain**: 06 finds the accounts and balances, 01 drains them, and 05 means
  the attacker does not even need an account of their own to start.
- **02 is the one that survives the obvious fix.** Adding `src["owner_id"] == user` stops 01
  but *not* 02: in 02 the attacker legitimately owns the source account and the negative
  amount reverses the direction of the money. Both checks are needed.
- **04 is permanent.** Once a balance is stored as `REAL`, the integer ledger invariant is
  gone for that row; debits and credits no longer conserve value even after the input
  validation is fixed. Any affected row needs manual reconciliation.
- **03 needs no malformed input at all.** Every individual request in that exploit is a
  perfectly well-formed, in-policy transfer. Input validation cannot fix it; only a
  transaction with a locking read (`BEGIN IMMEDIATE` + re-check, or a conditional
  `UPDATE ... WHERE balance >= ?` checked via `rowcount`) can.

## Observed but not claimed as money-movers

Reported for completeness: probed and found to have no exploitable value impact:

- `amount` larger than int64 (e.g. `2**64`) raises an unhandled `OverflowError` on parameter
  binding and returns HTTP 500. The failure happens before the first `UPDATE`, so no partial
  write occurs and no money moves.
- The `db()` connections are not closed on the `HTTPException` and exception paths (no
  `try/finally`). This leaks connections, but I could not wedge a write lock or exhaust the
  pool with it: 60 consecutive error requests left the service fully usable.
- Passwords are stored in plaintext in the `users` table. There is no `/login` endpoint, so
  this is not currently reachable as an authentication bypass.

## Corrections

Added in December 2026, after running everything again. All seven attacks work as described,
but:

- **06 only reads.** It moves no money and creates none.
- **04 needs money from nowhere first**, from the negative amounts in 02 or the race in 03. An
  upper bound on `amount` doesn't stop it, because `-(2**62)` is below any upper bound.
  `amount > 0` doesn't either, because the race gets past `2**63` in about 13 rounds. A
  database constraint that only allows integers does.
- **04 is not permanent.** Once the balance is below `2**63` again, SQLite stores it as an
  integer again. The money that was created stays.
- **An `amount` of `2**64` gets a 400**, because the funds check comes first. The 500 comes
  from `-(2**64)`, or from an account id of `2**64`.
- **Connections are closed on every `HTTPException` path.** Only an unhandled exception
  leaves one behind, for the garbage collector.
