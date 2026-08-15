"""Text embeddings via Amazon Bedrock Titan Text Embeddings v2."""
import json

from . import config

_bedrock = config.boto3_session().client("bedrock-runtime", region_name=config.AWS_REGION)


def embed(text: str) -> list[float]:
    body = json.dumps({
        "inputText": text,
        "dimensions": config.EMBED_DIM,
        "normalize": True,
    })
    resp = config.invoke_with_retry(
        lambda: _bedrock.invoke_model(modelId=config.EMBED_MODEL_ID, body=body)
    )
    return json.loads(resp["body"].read())["embedding"]


def vec_literal(v: list[float]) -> str:
    """Format a vector for a CockroachDB VECTOR literal / parameter."""
    return "[" + ",".join(f"{x:.6f}" for x in v) + "]"
