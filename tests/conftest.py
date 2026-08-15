"""Test configuration: make the app importable offline (no real DB URL or AWS profile).

Set before any fraud_blackbox import so config picks these up. Route tests monkeypatch
the data/agent layer, so the dummy DB URL is never actually connected to and no AWS call
is made.
"""
import os

os.environ["DATABASE_URL"] = "postgresql://u:p@localhost:26257/defaultdb?sslmode=disable"
# Remove any inherited profile; botocore treats an empty AWS_PROFILE as a missing profile.
os.environ.pop("AWS_PROFILE", None)
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
