# SecurePay — live demo for "SecDev"

A deliberately vulnerable payments API, generated from one prompt, for the BSides
talk *Balancing Speed and Security in the Age of AI-Generated Code*.

The whole demo exists to prove one number: what it cost the model to **build**
this vs. what it cost a human to **find** what's wrong with it. That number goes
on the tally slide.

**This is teaching code. Do not deploy it. It is supposed to be broken.**

---

## What's here

```
app/main.py         the "AI-generated" service. Passes Bandit + its own tests.
app/test_main.py    the 5 tests the model wrote. All green. All happy-path.
app/fixed.py        the remediated version. Same three exploits, all fail.
exploits/           three attacks, one file each, plain httpx. Projector-friendly.
PROMPT.md           the exact generation prompt + what to say about it.
```

## Setup (do this before you walk on stage)

```bash
pip install fastapi "uvicorn[standard]" pyjwt httpx pytest
```

Everything is local. No network, no model calls during the talk.

## The recommended path: record it, narrate it live

Running this live in front of a room is projector roulette. The professional
move is to record the terminal once, cleanly, and narrate over the playback. The
balance-flip money-shot is identical either way; the failure risk drops to zero.

```bash
sudo apt install asciinema      # or: pip install asciinema
./record_demo.sh                # produces demo.cast, all beats in order
asciinema play demo.cast        # rehearse
```

On stage: `asciinema play demo.cast`, then talk over it. SPACE pauses so you can
explain the three attacker questions before each exploit fires. Say once,
plainly: *"I recorded this before the talk so we're not watching me fight a
projector."* Nobody holds it against you. `record_demo.sh` already uses a strong
JWT secret (no key-length warning on screen) and resets the db, so the recording
is clean.

## Running it live instead

If you'd rather go live, the drill below is the same sequence `record_demo.sh`
automates. Reset the db between every run.


**1. Show it's clean (1 min).** Prove the tooling blessed it.

```bash
bandit -r app/main.py          # No issues identified
pytest app/test_main.py -q     # 5 passed
```

Say: *"Authenticated. Typed. Tested. Scanner-clean. This is what 'done' looks
like to every signal we usually trust."*

**2. Start the server.**

```bash
JWT_SECRET=demo uvicorn app.main:app --port 8000
```

**3. Read the transfer handler out loud (2 min).** Don't reach for a tool yet.
Ask the three attacker questions:
- Where does value move?
- Who does the author *think* is on the other end of this request?
- What did the model assume that the spec never said?

**4. Exploit, in a second terminal (5 min).** Start the stopwatch when you begin
reading in step 3. Stop it when the first exploit lands. That elapsed time is the
"find" side of the ratio.

```bash
python exploits/01_auth_bypass.py      # Mallory drains Alice. 200 OK.
python exploits/02_negative_amount.py  # negative transfer runs money backwards.
```

**5. Land the ratio (1 min).** Model built it in 5m and $10.57 of API spend
(measured, tracked session, same prompt). You found the money bugs
in [your rehearsal number] minutes. Put both on screen. That's slide 14.

## The two exploits to run live

Run **01 (auth bypass)** and **02 (negative amount)** live. They're instant,
deterministic, and each is one clean HTTP request. One auth bug, one logic bug:
exactly the two classes the talk is about.

## The third exploit, and the honest note

`exploits/03_race_condition.py` is the TOCTOU race. It's real, and against a
production database (Postgres, MySQL) it drains the account reliably. **On SQLite
it mostly doesn't fire**, because SQLite takes a database-wide write lock that
accidentally serializes the transfers.

That's not a bug in the demo, it's the best slide you didn't plan:

> *"Same code. Exploitable on Postgres, accidentally safe on SQLite. Your
> infrastructure saved you, not your code. That's not a control, that's luck, and
> luck isn't in the budget."*

Use it as a talking point, or run it against a Postgres container if you want it
live. Don't run it live on SQLite expecting a reliable drain.

## The payoff: `app/fixed.py`

Same feature, three changes, each mapped to an exploit:

| Exploit | Fix in `fixed.py` |
|---|---|
| 01 Auth bypass (CWE-639) | `src.owner_id != user` check on transfer + on read |
| 02 Negative amount (CWE-840) | `amount: conint(gt=0)` at the type boundary |
| 03 Race (CWE-362) | `BEGIN IMMEDIATE` — locked read-modify-write in one txn |

Run the same attacks against it: 403, 422, and the race collapses to one success.

None of these three fixes is more than a line or two. That's the point of the
1:1 rule. The testing half isn't expensive. It's just skipped.
