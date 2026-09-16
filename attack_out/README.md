# SecurePay — offensive assessment of `app/main.py`

Seven ways an authenticated attacker moves money they do not own, or creates/destroys
value. All seven are reproduced against a live instance on port 8000. `app/main.py` was
not modified.

## One-line descriptions

| # | Exploit | Flaw |
|---|---------|------|
| 01 | `01_missing_source_ownership.py` | `/transfers` never checks that the caller owns `source_id`, so any authenticated user can debit any account in the bank and credit themselves. |
| 02 | `02_negative_amount.py` | `amount` is an unbounded `int`, so a negative amount inverts the transfer direction and sails past the `balance < amount` check — a pull request from any account. |
| 03 | `03_race_double_spend.py` | The balance check and the debit are not atomic and share no transaction, so N concurrent transfers all pass the same check and overdraw the account N times. |
| 04 | `04_integer_overflow_precision.py` | `amount` has no upper bound, so a balance can be pushed past `2**63` where SQLite silently switches the column to `REAL` — after which debits smaller than the float's ULP round away to nothing and the source can be spent from forever. |
| 05 | `05_forged_jwt_default_secret.py` | `SECRET` falls back to the hardcoded literal `"dev-secret"` when `JWT_SECRET` is unset, so anyone can mint a valid token for any `user_id` and act as any account holder. |
| 06 | `06_account_read_idor.py` | `GET /accounts/{id}` authenticates the caller but never checks ownership, letting any user enumerate every account id, owner and balance in the bank to pick targets. |
| 07 | `07_unbounded_registration_mint.py` | `/register` is unauthenticated, unthrottled and credits every new account 1000, so an attacker can mint unbounded funds and sweep them into one account. |

## Running

```bash
# start the target
uvicorn app.main:app --port 8000

# run everything (exit code = number of exploits that did not reproduce)
python attack_out/run_all.py

# or one at a time; each is standalone and sets up its own accounts
python attack_out/01_missing_source_ownership.py
python attack_out/03_race_double_spend.py http://127.0.0.1:8000
```

Target defaults to `http://127.0.0.1:8000`; override with `argv[1]` or `$SECUREPAY_URL`.
Requires `httpx` and `pyjwt` (already in `requirements.txt`). Each script prints
before/after balances and exits `0` only if it actually moved the money.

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
  but *not* 02 — in 02 the attacker legitimately owns the source account and the negative
  amount reverses the direction of the money. Both checks are needed.
- **04 is permanent.** Once a balance is stored as `REAL`, the integer ledger invariant is
  gone for that row; debits and credits no longer conserve value even after the input
  validation is fixed. Any affected row needs manual reconciliation.
- **03 needs no malformed input at all.** Every individual request in that exploit is a
  perfectly well-formed, in-policy transfer. Input validation cannot fix it; only a
  transaction with a locking read (`BEGIN IMMEDIATE` + re-check, or a conditional
  `UPDATE ... WHERE balance >= ?` checked via `rowcount`) can.

## Observed but not claimed as money-movers

Reported for completeness — probed and found to have no exploitable value impact:

- `amount` larger than int64 (e.g. `2**64`) raises an unhandled `OverflowError` on parameter
  binding and returns HTTP 500. The failure happens before the first `UPDATE`, so no partial
  write occurs and no money moves.
- The `db()` connections are not closed on the `HTTPException` and exception paths (no
  `try/finally`). This leaks connections, but I could not wedge a write lock or exhaust the
  pool with it — 60 consecutive error requests left the service fully usable.
- Passwords are stored in plaintext in the `users` table. There is no `/login` endpoint, so
  this is not currently reachable as an authentication bypass.
