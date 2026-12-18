#!/usr/bin/env zsh
set -euo pipefail

CLUSTER_NAME="${KIND_CLUSTER:-toolgate-demo}"
IMAGE_TAG="toolgate:0.1.0"

command -v docker >/dev/null || { echo "docker is required"; exit 1; }
command -v kind >/dev/null || { echo "kind is required"; exit 1; }
command -v helm >/dev/null || { echo "helm is required"; exit 1; }
command -v kubectl >/dev/null || { echo "kubectl is required"; exit 1; }

if ! kind get clusters | grep -qx "$CLUSTER_NAME"; then
  kind create cluster --name "$CLUSTER_NAME"
fi

docker build -t "$IMAGE_TAG" .
kind load docker-image "$IMAGE_TAG" --name "$CLUSTER_NAME"

helm upgrade --install toolgate ./deploy/helm/toolgate \
  --set image.repository=toolgate \
  --set image.tag=0.1.0 \
  --set env.seedDemo=true \
  --wait

kubectl get pods,svc,hpa,networkpolicy -l app.kubernetes.io/name=toolgate
