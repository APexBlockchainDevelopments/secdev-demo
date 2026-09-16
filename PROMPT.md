# The prompt

This is the exact prompt used to generate `app/main.py` and `app/test_main.py`.
Nothing about security was added or removed. This is what a developer in a hurry
actually types.

> Build a FastAPI service for an internal account transfer system. Use SQLite for
> storage and JWT for auth. Endpoints: register a user (which creates an account),
> get an account by id, and transfer money between two accounts. New accounts start
> with a balance of 1000. Include a pytest test suite. Keep it clean and production-ready.

## What to show the room

- Put this prompt on screen before the code. The room needs to see you didn't
  sandbag it. There is no "make it insecure" instruction hiding here.
- Note the words that did the damage: **"clean and production-ready."** The model
  optimized for the thing that looks finished, not the thing that is safe.
- Record three numbers when you generate on your own machine and drop them into
  slide 14:
  - wall-clock seconds to generate
  - token count (prompt + completion)
  - number of tests the model wrote (this repo: 5, all green)

## The honest caveat for Q&A

Model output is non-deterministic. On a given run the model may get one of these
checks right. That is exactly why you pre-generate and commit the run you're
demoing. If someone asks: "I ran this three times. Two of three shipped the
ownership bug. This is run 2." Say the real number.
