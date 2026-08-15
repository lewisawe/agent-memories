"""Central configuration, loaded from environment / .env."""
import os

import boto3
from dotenv import load_dotenv

load_dotenv()


def boto3_session() -> "boto3.Session":
    """Return a boto3 Session. Uses AWS_PROFILE locally; falls back to the default
    credential chain (execution role) in Lambda or when no profile is configured."""
    profile = os.getenv("AWS_PROFILE")
    in_lambda = bool(os.getenv("AWS_LAMBDA_FUNCTION_NAME"))
    if profile and not in_lambda:
        try:
            return boto3.Session(profile_name=profile)
        except Exception:  # noqa: BLE001
            pass
    return boto3.Session()


def _db_url() -> str:
    # Prefer an explicit env var; otherwise read the bare postgresql:// line from .env.
    url = os.getenv("DATABASE_URL") or os.getenv("SQL_URL")
    if url:
        return url
    try:
        with open(".env") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("postgresql://"):
                    return line
    except FileNotFoundError:
        pass
    raise RuntimeError("No database URL. Set DATABASE_URL or add a postgresql:// line to .env")


def _normalize(url: str) -> str:
    # Local dev finds the CA at ~/.postgresql/root.crt automatically. Minimal
    # environments (Lambda) have no such file, so point at a bundled cert when
    # CRDB_ROOT_CERT is set (see the deploy image).
    cert = os.getenv("CRDB_ROOT_CERT")
    if cert and "sslrootcert=" not in url:
        url += ("&" if "?" in url else "?") + f"sslrootcert={cert}"
    return url


DATABASE_URL = _normalize(_db_url())

AWS_PROFILE = os.getenv("AWS_PROFILE", "simi-ops")
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")

# Decision model (Converse API). Swap freely: Nova Pro / Nova Lite / Claude.
BEDROCK_MODEL_ID = os.getenv("BEDROCK_MODEL_ID", "us.amazon.nova-pro-v1:0")
# Cheaper/faster model for bulk synthetic data generation.
SEED_MODEL_ID = os.getenv("SEED_MODEL_ID", "us.amazon.nova-lite-v1:0")

EMBED_MODEL_ID = os.getenv("EMBED_MODEL_ID", "amazon.titan-embed-text-v2:0")
EMBED_DIM = int(os.getenv("EMBED_DIM", "256"))
