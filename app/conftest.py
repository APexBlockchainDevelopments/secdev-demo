"""
Keeps the model's own tests away from any database you care about.

main.py always uses "securepay.db" in the current folder, and test_main.py deletes
whatever file that is before each test. So the app is imported from a temporary
folder and pointed at a file in there. The tests themselves are unchanged.
"""
import os
import secrets
import tempfile

os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(48))

_folder = tempfile.TemporaryDirectory(prefix="securepay-tests-")
_back = os.getcwd()
os.chdir(_folder.name)
try:
    import app.main
finally:
    os.chdir(_back)

app.main.DB = os.path.join(_folder.name, app.main.DB)
