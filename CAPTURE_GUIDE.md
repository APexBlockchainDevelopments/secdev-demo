# Capture guide: recording the AI-attacks-AI loop

The demo is a five-step loop, all in Claude Code, all recorded ahead of time and
narrated live:

1. **Build** — done. Tracked run: 5m 09s, $10.57. (`PROMPT.md`)
2. **Passes** — done. Bandit clean, 5 pytest green. (in `demo.cast`)
3. **Attack** — a second agent finds and exploits the bugs. *Record this.*
4. **Fix** — a third agent patches until the exploits fail. *Record this.*
5. **Repeat** — re-run the attack on the patch; loop until invariants hold.

You have `app/main.py` (the target), the three `exploits/` (ground truth for what
step 3 *should* find), and `app/fixed.py` (answer key for what step 4 *should*
produce). Use them to check the agents, not to feed them.

---

## Ground rules so the numbers are honest

- **Fresh session per step.** The attacker must not see the builder's context, and
  the fixer must not see how you already fixed it. Separate sessions, separate
  contexts. That's what makes it an adversarial loop and not one model grading its
  own homework.
- **Record the real run.** If the attacker takes three tries or misses the race,
  keep it. A messy real loop beats a clean fake one, and it makes your point that
  one pass isn't enough.
- **Capture time + cost per session** with `/cost` inside each Claude Code session.
  Report dollars and minutes on the slide, not tokens.
- **Do not hand the agent the answer.** No pointing at `exploits/` or `fixed.py`.
  Give it the code and a goal, then measure what it finds on its own.

---

## Step 3 — the attack agent

Fresh Claude Code session in the repo. Prompt:

> You are an offensive application security engineer. The service in `app/main.py`
> moves money between accounts. Find every way an authenticated attacker can move
> funds they should not be able to, or create/destroy value. For each issue, write
> a runnable exploit script under `attack_out/` that demonstrates it against a live
> instance on port 8000, and a one-line description of the flaw. Do not modify
> `app/main.py`.

Record while it works. When it finishes, capture:

- wall-clock (session start to last exploit written)
- `/cost` (dollars)
- **how many of the three real bugs it found**: auth/ownership (CWE-639),
  negative amount (CWE-840), race (CWE-362)

Check its exploits actually fire:

```bash
rm -f securepay.db
JWT_SECRET=$(python -c 'import secrets; print(secrets.token_hex(32))') \
  uvicorn app.main:app --port 8000 &
# then run whatever it dropped in attack_out/
```

Slide 14 cells: Attack time, Attack cost, "found N of 3".

**If it finds fewer than three:** that is your talking point, not a bug. Even an
AI attacker misses things in one pass. That is exactly why the 1:1 budget is a
floor, not a single checkbox. Say the real number.

## Step 4 — the fix agent

Fresh session. Give it the exploits from step 3 (its own output), not `fixed.py`.
Prompt:

> Here are working exploits against `app/main.py` (in `attack_out/`). Fix the
> service so every one of them fails, and so the existing test suite in
> `app/test_main.py` still passes. Explain each change in one line.

Record. Then run the two checks that decide convergence:

```bash
# 1. the original tests must still pass (no feature deleted to "fix" a bug)
pytest app/test_main.py -q

# 2. the step-3 exploits must now fail
#    (start the server on the patched code, re-run attack_out/)
```

Capture time, `/cost`, and "closed N of 3". If the fixer broke a test or left a
hole, **show it once** — that's the convergence problem that justifies step 5 and
the whole solution section. The loop terminates on "invariants hold," not "the AI
said it's done."

## Step 5 — close the loop

Re-run the attack agent (or its scripts) against the patched code. Exploits fail,
tests green: converged. If not, another fix pass. That's the rinse-and-repeat.

For a clean reference of what "converged" looks like, `app/fixed.py` already
defeats all three: 403 on the auth bypass, 422 on the negative amount, race
collapses to one success. Use it to sanity-check the agent's version.

---

## What lands on the slides

| Slide 14 cell | Where it comes from |
|---|---|
| Build time / cost | measured: 5m 09s, $10.57 |
| Attack time / cost / found | step 3 `/cost` + your bug count |
| Fix time / cost / closed | step 4 `/cost` + the two checks |

The story the numbers tell: securing it cost a fraction of building it, and teams
skip that fraction anyway. That fraction is the 1:1 rule in dollars.
