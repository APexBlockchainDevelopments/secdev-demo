"""
Test-session configuration.

app.main fails closed when JWT_SECRET is unset - there is no longer a "dev-secret"
fallback baked into the source (that was exploit 05). So the suite has to supply a
key of its own, and pytest imports conftest.py before it imports any test module,
which is exactly the hook for that.

The key is random per run and lives only in this process: nothing committed to the
repo is ever a valid signing key. test_main.py is unchanged.
"""
import os
import secrets

os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("DB_FILE", "test.db")
