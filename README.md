# SecurePay: an AI-built payments API, attacked and fixed

A small payments API, written with AI and kept broken as a target. An AI agent was told to steal from it and came back with seven working attacks. A second agent blocked six of them and put a limit on the seventh. Then another review, also with AI, found what the loop had left open.

| Check | [Original](app/main.py) | [Fixed](app/fixed.py) |
|---|---|---|
| Bandit | 0 findings | 0 findings |
| Semgrep, 290 default rules | 0 findings | 0 findings |
| The five tests the AI wrote | All pass | All pass |
| [Seven attacks](attack_out) | **All seven work** | Six blocked, one capped |
| [Fuzzing](tests/test_rules.py) two rules of a bank | Broken within a few tries | Both hold |

**The first three checks can't tell the two versions apart.** Nothing in the original is bad syntax. The code never asks who owns an account, which way the money flows, or where new money comes from.

This is the companion code for *Balancing Speed and Security in the Age of AI-Generated Code* ([BSidesCache 2026](https://www.bsidescache.org/schedule-1)). `app/main.py` is the broken version. Do not deploy it.

## Run it

You need Python 3.11 or newer.

```bash
git clone https://github.com/APexBlockchainDevelopments/secdev-demo
cd secdev-demo
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
```

That covers everything in the table except the two scanners, and takes about a minute and a half. To watch the money move, start the original:

```bash
uvicorn app.main:app --port 8000
```

And attack it from a second terminal:

```bash
source .venv/bin/activate
python attack_out/run_all.py
```

Then stop the original and do the same with the fix, which refuses to work without a good secret:

```bash
JWT_SECRET=$(openssl rand -hex 32) uvicorn app.fixed:app --port 8000 --no-proxy-headers --http h11
```

It also limits sign-ups, so a second run within a minute has to wait.

## The seven attacks

| | Attack | Why it works | What stops it |
|---|---|---|---|
| 01 | Spend from someone else's account | The token is checked, the account's owner isn't (CWE-639) | Owner check |
| 02 | Send -1,000,000 to pull money in | The amount can be negative (CWE-1284) | Positive amounts only |
| 03 | Send the same 1,000 thirty times at once | The balance check and the debit are separate steps (CWE-367) | One locked transaction |
| 04 | Push a balance past 2^63, then spend it forever | SQLite turns it into a float, and small debits round to nothing (CWE-681) | Limits, plus a database constraint |
| 05 | Sign your own token | Without `JWT_SECRET`, the key is `dev-secret` (CWE-321) | No default key |
| 06 | Read every balance in the bank | Reads don't check the owner either (CWE-639) | Owners only |
| 07 | Open accounts for the free 1,000 each | Sign-ups are unlimited and the credit comes from nowhere (CWE-799) | A rate limit, and a reserve that pays for it |

The [attack agent's report](attack_out/README.md) has the details.

## What was still open after the loop

The fix agent was asked to stop the attack scripts, keep the five tests passing and drop the default secret. It did all three, and there the loop ended. The attack report even mentions the plain passwords, but there was no script for that, so they stayed.

| Left open | Came with | Now |
|---|---|---|
| A transfer that is retried after a timeout pays twice | Original | Fixed for clients that send an `Idempotency-Key` |
| Passwords are stored as typed | Original | Fixed: scrypt |
| Error messages send the password back | Original | Fixed |
| An id of 2^63 or a value of `1e999` crashes the request | Original | Fixed: refused |
| One request with a body of 20 MB keeps everyone else waiting for about four seconds | Original | Fixed: 4 KB at most |
| One request with 20 MB of headers takes half a gigabyte of memory | Original | Fixed: `--http h11` refuses it |
| A locked database crashes the request | Original | Fixed: 503 |
| `JWT_SECRET=dev-secret` gets a warning, and works | Fix | Fixed: a short secret counts as missing |
| A new `X-Forwarded-For` header each time gets past the sign-up limit. The comment next to it said it couldn't | Fix | Fixed: `--no-proxy-headers` |
| The sign-up limiter never forgets an address | Fix | Fixed: old ones expire |
| Tokens last 30 minutes, and nothing issues a new one | Fix | **Open:** needs a login route, which the prompt never asked for |
| Sign-up credit can still be farmed, 20 accounts a minute from each address | Original | **Open:** the reserve caps the loss at 1,000,000, but once it's empty nobody can sign up. A real fix takes identity checks |
| The sign-up limit is counted in one process | Fix | **Open:** several workers need a shared store |
| A thousand idle connections lock everybody else out | Original | **Open:** needs a proxy in front that limits them |
| Account ids count up, so everyone can tell how many there are | Original | **Open:** needs random ids |

## How the loop was run

Each agent got a fresh Claude Code session (Opus 5) and [one prompt](PROMPT.md).

| Agent | Time | Cost | Result |
|---|---|---|---|
| Attack | 10m 19s | $2.95 | Seven working attacks. One of them needs `JWT_SECRET` to be unset |
| Fix | 5m 39s | $4.26 | All seven scripts stopped working, and the five tests still passed |

This is one run, not a benchmark. Three of the bugs were known before it started, so it says nothing about how often AI writes bugs like these. The agents also had help:

- **The attack agent** knew that there were three money bugs, because a comment in `main.py` said so. It found those three and four more. Exploits for the three were in the same folder. The recording shows it listing the folder, but not opening them.
- **The fix agent** read an earlier `fixed.py`, which stopped attacks 01, 02, 03, 04 and 06 by itself.

Two things changed after the talk. The attack scripts used to report "not reproduced" when they crashed, so now only an explicit refusal counts as blocked. And `fixed.py` is now the fix agent's version plus the follow-ups above, no longer the earlier one.

Semgrep was version 1.164.0 with the `p/default` rules, run on December 26, 2026.

## More like this

[secdev-lab](https://github.com/APexBlockchainDevelopments/secdev-lab) has three more bugs that pass their checks: forged Stripe webhooks, a lending oracle priced in the wrong unit, and an AI code reviewer that reads what the author says about the code.
