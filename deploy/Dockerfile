# Lambda container image for the Fraud Triage Black Box API (FastAPI via Mangum).
FROM public.ecr.aws/lambda/python:3.12

RUN pip install --no-cache-dir \
    "psycopg[binary]>=3.2" psycopg-pool boto3 numpy python-dotenv fastapi mangum

# app code + dashboard
COPY src/fraud_blackbox ${LAMBDA_TASK_ROOT}/fraud_blackbox
COPY web ${LAMBDA_TASK_ROOT}/web

# CockroachDB Cloud CA cert (public, not a secret) for TLS verify-full in Lambda
COPY deploy/certs/root.crt ${LAMBDA_TASK_ROOT}/certs/root.crt
ENV CRDB_ROOT_CERT=/var/task/certs/root.crt

# FastAPI app wrapped by Mangum -> handler = api.handler
CMD ["fraud_blackbox.api.handler"]
