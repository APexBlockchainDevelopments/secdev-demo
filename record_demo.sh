#!/usr/bin/env bash
#
# record_demo.sh - capture the "what I ran before this talk" terminal.
# Produces demo.cast: a real terminal recording you replay and narrate live.
# Clean slate every run, all beats in order.
#
# Prereqs: sudo apt install -y asciinema   (or: pipx install asciinema)
#          pip install -r requirements.txt
# Usage:   ./record_demo.sh   then   asciinema play demo.cast

set -euo pipefail

if ! command -v asciinema >/dev/null 2>&1; then
  echo "ERROR: asciinema is not installed."
  echo "  sudo apt install -y asciinema     # Debian/Kali"
  echo "  pipx install asciinema            # alternative"
  exit 1
fi

PORT=8000
HERE="$(cd "$(dirname "$0")" && pwd)"
PLAY="$(mktemp /tmp/secdev-play.XXXX.sh)"
trap 'rm -f "$PLAY"' EXIT

# The recorded session runs from its own script with an explicit, clean
# environment. That is the fix for the earlier blank-port / stale-db failure.
cat > "$PLAY" <<PLAYEOF
#!/usr/bin/env bash
set -uo pipefail
cd "$HERE"

pkill -f "uvicorn app.main" 2>/dev/null || true
sleep 1
rm -f securepay.db
export JWT_SECRET="\$(python -c 'import secrets; print(secrets.token_hex(32))')"

pause() { sleep "\${1:-1.5}"; }
say()   { printf '\n\033[1;33m# %s\033[0m\n' "\$*"; pause 2; }

clear
say "BEAT 1  .  The build. One prompt. Tracked run: 5m 09s, \\\$10.57."
echo "\\\$ cat PROMPT.md   # the exact prompt, no security wording"
pause 1
sed -n '/^> Build/,/production-ready\./p' PROMPT.md
pause 3

say "BEAT 2  .  Every signal we trust says 'done'."
echo "\\\$ bandit -r app/main.py"
bandit -r app/main.py 2>/dev/null | grep -E "No issues identified|Severity" || true
pause 2
echo "\\\$ pytest app/test_main.py -q"
pytest app/test_main.py -q 2>/dev/null | tail -1
pause 3

say "BEAT 3  .  Start the server. (fresh db, strong secret)"
uvicorn app.main:app --port $PORT >/tmp/secdev-uvicorn.log 2>&1 &
SRV=\$!
sleep 3
echo "server up on :$PORT"
pause 2

say "BEAT 4  .  Attacker question: who is allowed to call /transfers?"
say "          The code never checks. Watch Alice's balance."
echo "\\\$ python exploits/01_auth_bypass.py"
python exploits/01_auth_bypass.py
pause 4

say "BEAT 5  .  Attacker question: is 'amount' ever checked > 0?"
say "          It isn't. A negative transfer runs money backward."
echo "\\\$ python exploits/02_negative_amount.py"
python exploits/02_negative_amount.py
pause 4

say "THE TALLY  .  Built: 5m, \\\$10.57.   Found: [your rehearsal time]."
say "             That gap is the whole talk."
pause 2

kill \$SRV 2>/dev/null || true
rm -f securepay.db
PLAYEOF

chmod +x "$PLAY"
asciinema rec demo.cast --overwrite \
  --title "SecDev demo: build fast, break faster" \
  --command "bash $PLAY"

echo
echo "Recorded to demo.cast"
echo "Rehearse:  asciinema play demo.cast"
echo "On stage:  asciinema play demo.cast   (SPACE pauses, narrate over it)"
