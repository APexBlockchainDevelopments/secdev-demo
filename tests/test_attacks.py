"""The headline claims: all seven attacks work on main.py. On fixed.py, six are blocked
and the seventh is capped. And a broken attack script never makes a server look fixed."""
import secrets
import shutil
import subprocess
import sys

import pytest

from services import ROOT, read

SCRIPTS = ROOT / "attack_out"
ATTACKS = sorted(p.stem for p in SCRIPTS.glob("0*.py"))
OVERFLOW = "04_integer_overflow_precision"
FORGED_TOKEN = "05_forged_jwt_default_secret"
SIGN_UP_FARMING = "07_unbounded_registration_mint"

EXPLOITED, CAPPED, BLOCKED = 10, 11, 12


def run(name, target, folder=SCRIPTS):
    result = subprocess.run([sys.executable, folder / f"{name}.py", target],
                            capture_output=True, text=True, timeout=120)
    print(result.stdout + result.stderr)
    return result


def attack(name, url):
    return run(name, url).returncode


def test_there_are_seven_attacks():
    assert len(ATTACKS) == 7


@pytest.mark.parametrize("name", ATTACKS)
def test_attack_works_on_the_original(serve, name):
    assert attack(name, serve("main").url) == EXPLOITED


@pytest.mark.parametrize("name", ATTACKS)
def test_a_strong_secret_only_stops_the_forged_token(serve, name):
    server = serve("main", secret=secrets.token_urlsafe(48))
    assert attack(name, server.url) == (BLOCKED if name == FORGED_TOKEN else EXPLOITED)


@pytest.mark.parametrize("name", ATTACKS)
def test_the_fix_blocks_six_and_caps_one(serve, name):
    server = serve("fixed", secret=secrets.token_urlsafe(48))
    assert attack(name, server.url) == (CAPPED if name == SIGN_UP_FARMING else BLOCKED)

    # Whatever the attack tried, no money was created, lost or turned into a float.
    balances = [row[0] for row in read(server.database, "SELECT balance FROM accounts")]
    assert sum(balances) == 1_000_000
    assert all(type(b) is int and b >= 0 for b in balances)


@pytest.mark.parametrize("module, exit_code, total", [
    ("main", 1, "7 EXPLOITED"),
    ("fixed", 0, "6 BLOCKED, 1 CAPPED"),
])
def test_run_all_adds_it_up(serve, module, exit_code, total):
    secret = secrets.token_urlsafe(48) if module == "fixed" else None
    server = serve(module, secret=secret)
    result = run("run_all", server.url)
    assert result.returncode == exit_code
    assert f"7 attacks on {server.url}: {total}\n" in result.stdout


@pytest.mark.parametrize("right, wrong", [('"amount"', '"amout"'), ('/transfers"', '/transfer"')])
def test_a_typo_in_the_scripts_does_not_look_like_a_fix(serve, tmp_path, right, wrong):
    copy = shutil.copytree(SCRIPTS, tmp_path / "attack_out")
    helper = (copy / "_common.py").read_text()
    assert right in helper
    (copy / "_common.py").write_text(helper.replace(right, wrong))
    result = run("run_all", serve("main").url, copy)
    assert "[ERROR" in result.stdout
    assert "BLOCKED" not in result.stdout and "CAPPED" not in result.stdout


def test_an_empty_reserve_caps_the_farming_too(serve):
    server = serve("fixed", secret=secrets.token_urlsafe(48), REGISTER_LIMIT="1000",
                   SIGNUP_RESERVE="5000")
    assert attack(SIGN_UP_FARMING, server.url) == CAPPED


def test_the_scripts_do_not_wait_forever(serve):
    server = serve("fixed", secret=secrets.token_urlsafe(48), REGISTER_LIMIT="0",
                   REGISTER_WINDOW_SECONDS="0")
    assert attack(OVERFLOW, server.url) not in (EXPLOITED, CAPPED, BLOCKED)


def test_the_scripts_wait_for_the_sign_up_limit(serve):
    server = serve("fixed", secret=secrets.token_urlsafe(48), REGISTER_LIMIT="2",
                   REGISTER_WINDOW_SECONDS="2")
    assert attack(OVERFLOW, server.url) == BLOCKED  # it needs three accounts


@pytest.mark.parametrize("script", ["run_all", ATTACKS[0]])
@pytest.mark.parametrize("target", ["http://127.0.0.1:9", "127.0.0.1:9"])
def test_without_a_server_there_is_no_result(script, target):
    result = run(script, target)
    assert result.returncode == 2
    assert f"No SecurePay instance reachable at {target} " in result.stderr
