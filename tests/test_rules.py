"""Assert the rule, not the example.

Nothing here knows about any of the bugs, not even which amounts are worth trying. It
states the two rules of the bank and lets Hypothesis make up transfers until one of them
breaks a rule:

  1. A transfer moves money. It never creates or destroys it.
  2. Only the caller's own balance can go down.
"""
import sqlite3

from hypothesis import HealthCheck, find, given, settings
from hypothesis import strategies as st

CUSTOMERS = 3
customer = st.integers(0, CUSTOMERS - 1)
transfers = st.lists(st.tuples(customer, customer, customer, st.integers()), max_size=10)


class Rules:
    def __init__(self, bank):
        self.bank = bank
        self.people = [bank.register(f"customer {i}") for i in range(CUSTOMERS)]

    def balances(self):
        rows = dict(self.bank.read("SELECT id, balance FROM accounts"))
        return [rows[account] for account, _ in self.people], sum(rows.values())

    def broken_by(self, moves):
        """Play the transfers from a fresh start. Returns the rule they break, if any."""
        conn = sqlite3.connect(self.bank.database)
        conn.execute("UPDATE accounts SET balance = 1000 WHERE owner_id > 0")
        conn.commit()
        conn.close()

        before, total = self.balances()
        for caller, source, dest, amount in moves:
            headers = self.people[caller][1]
            self.bank.transfer(self.people[source][0], self.people[dest][0], amount, headers)
            after, new_total = self.balances()
            if new_total != total:
                return "money was created or destroyed"
            if any(after[i] < before[i] for i in range(CUSTOMERS) if i != caller):
                return "someone else's balance went down"
            before = after
        return None


QUICK = settings(max_examples=200, deadline=None, database=None, derandomize=True,
                 suppress_health_check=[HealthCheck.function_scoped_fixture])


def test_the_original_breaks_a_rule(load):
    rules = Rules(load("main"))
    moves = find(transfers, rules.broken_by, settings=QUICK)
    # The last transfer is the one that broke it, and it needs no setup.
    assert rules.broken_by(moves[-1:]) is not None


def test_the_fix_keeps_both_rules(bank):
    rules = Rules(bank)

    @QUICK
    @given(transfers)
    def play(moves):
        assert rules.broken_by(moves) is None

    play()
