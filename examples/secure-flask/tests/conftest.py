import os

# `expenses.config` refuses to import without a key; this one never leaves the test process.
os.environ.setdefault("SECRET_KEY", "pytest-only-" + os.urandom(16).hex())
