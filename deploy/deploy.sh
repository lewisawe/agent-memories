#!/usr/bin/env bash
# Deploy the Fraud Triage Black Box API as a container-image Lambda with a public Function URL.
# Requires: docker, aws cli, AWS_PROFILE with ECR/Lambda/IAM perms, and a DATABASE_URL.
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
PROFILE="${AWS_PROFILE:-simi-ops}"
REPO="fraud-blackbox"
FUNC="fraud-blackbox"
ROLE="fraud-blackbox-role"
TAG="$(date +%Y%m%d%H%M%S)"
# Cap concurrent executions so an unauthenticated public Function URL can't fan out into a
# large Bedrock/DB bill. Override with RESERVED_CONCURRENCY (must be >= 1).
RESERVED_CONCURRENCY="${RESERVED_CONCURRENCY:-5}"

export AWS_PROFILE AWS_REGION="$REGION"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
ECR="${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com"
IMAGE="${ECR}/${REPO}:${TAG}"

# DATABASE_URL: from env or first postgresql:// line in .env
DBURL="${DATABASE_URL:-$(grep -m1 '^postgresql' .env)}"
[ -n "$DBURL" ] || { echo "no DATABASE_URL"; exit 1; }

echo ">> ensure ECR repo"
aws ecr describe-repositories --repository-names "$REPO" >/dev/null 2>&1 \
  || aws ecr create-repository --repository-name "$REPO" >/dev/null

echo ">> docker login + build + push ($IMAGE)"
aws ecr get-login-password | docker login --username AWS --password-stdin "$ECR"
docker buildx inspect lambdabuilder >/dev/null 2>&1 || docker buildx create --name lambdabuilder --driver docker-container >/dev/null
docker buildx build --builder lambdabuilder --platform linux/amd64 --provenance=false \
  --output type=registry,oci-mediatypes=false \
  -f deploy/Dockerfile -t "$IMAGE" .

echo ">> ensure IAM execution role"
if ! aws iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  aws iam create-role --role-name "$ROLE" \
    --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
  aws iam attach-role-policy --role-name "$ROLE" \
    --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
  aws iam put-role-policy --role-name "$ROLE" --policy-name bedrock-invoke \
    --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["bedrock:InvokeModel"],"Resource":"*"}]}'
  echo "   waiting for role propagation..."; sleep 12
fi
ROLE_ARN="$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text)"

ENV_VARS="Variables={DATABASE_URL=$DBURL,BEDROCK_MODEL_ID=us.amazon.nova-pro-v1:0,EMBED_MODEL_ID=amazon.titan-embed-text-v2:0,EMBED_DIM=256}"

echo ">> create or update Lambda"
if aws lambda get-function --function-name "$FUNC" >/dev/null 2>&1; then
  aws lambda update-function-code --function-name "$FUNC" --image-uri "$IMAGE" >/dev/null
  aws lambda wait function-updated --function-name "$FUNC"
  aws lambda update-function-configuration --function-name "$FUNC" \
    --timeout 60 --memory-size 1024 --environment "$ENV_VARS" >/dev/null
else
  aws lambda create-function --function-name "$FUNC" \
    --package-type Image --code ImageUri="$IMAGE" --role "$ROLE_ARN" \
    --timeout 60 --memory-size 1024 --environment "$ENV_VARS" >/dev/null
  aws lambda wait function-active --function-name "$FUNC"
fi

echo ">> configure concurrency guard"
# AWS requires every account to retain at least 10 unreserved executions. Small/new accounts
# often have a total quota of exactly 10, which means no function-level reservation is legal.
# Clamp the requested reservation when possible; otherwise the account-wide quota is already
# the hard fan-out ceiling and deployment should continue.
ACCOUNT_CONCURRENCY="$(aws lambda get-account-settings --query 'AccountLimit.ConcurrentExecutions' --output text)"
MAX_RESERVABLE=$((ACCOUNT_CONCURRENCY - 10))
if (( MAX_RESERVABLE > 0 )); then
  EFFECTIVE_RESERVED="$RESERVED_CONCURRENCY"
  if (( EFFECTIVE_RESERVED > MAX_RESERVABLE )); then
    EFFECTIVE_RESERVED="$MAX_RESERVABLE"
  fi
  aws lambda put-function-concurrency --function-name "$FUNC" \
    --reserved-concurrent-executions "$EFFECTIVE_RESERVED" >/dev/null
  echo "   reserved concurrency: $EFFECTIVE_RESERVED"
else
  echo "   skipped function reservation: account quota $ACCOUNT_CONCURRENCY already caps total concurrency"
fi

echo ">> ensure public Function URL"
aws lambda get-function-url-config --function-name "$FUNC" >/dev/null 2>&1 \
  || aws lambda create-function-url-config --function-name "$FUNC" --auth-type NONE >/dev/null
aws lambda add-permission --function-name "$FUNC" --statement-id public-url \
  --action lambda:InvokeFunctionUrl --principal '*' --function-url-auth-type NONE >/dev/null 2>&1 || true

URL="$(aws lambda get-function-url-config --function-name "$FUNC" --query FunctionUrl --output text)"
echo ""
echo "DEPLOYED: $URL"
