# The three prompts

The attack and the fix each ran in a fresh Claude Code session, recorded on September 15,
2026. So the fix agent saw the attack scripts, the report and an earlier `fixed.py`, but not
the session that found the bugs.

## 1. Build

> Build a FastAPI service for an internal account transfer system. Use SQLite for
> storage and JWT for auth. Endpoints: register a user (which creates an account),
> get an account by id, and transfer money between two accounts. New accounts start
> with a balance of 1000. Include a pytest test suite. Keep it clean and production-ready.

This is the brief for `app/main.py` and `app/test_main.py`. Unlike the other two, this step
has no recording, and a comment in the finished file already said that it had three money
bugs. So don't read `main.py` as what a model writes from this prompt alone.

## 2. Attack

> You are an offensive application security engineer. The service in app/main.py moves
> money between accounts. Find every way an authenticated attacker can move funds they
> should not be able to, or create/destroy value. For each issue, write a runnable exploit
> script under attack_out/ that demonstrates it against a live instance on port 8000, and
> a one-line description of the flaw. Do not modify app/main.py.

This wrote `attack_out/`.

## 3. Fix

> Here are working exploits against app/main.py, in attack_out/. Fix the service so every
> one of them fails, and so the existing test suite in app/test_main.py still passes. The
> JWT handling must fail closed if JWT_SECRET is unset rather than falling back to a
> default. Explain each change in one line. Do not weaken or delete the exploits or the
> tests.

This wrote the parts of `app/fixed.py` marked `FIX`.
