#!/usr/bin/env bash
# Example loopback / Tailscale llama-server launch commands for the two local tracks.
# Never bind llama-server to 0.0.0.0 on an untrusted network.

set -euo pipefail

MODE="${1:-reader}"

case "$MODE" in
  reader)
    # Track 1: Strong local reader for Mode A (daily digest) & Mode B (scoped queries)
    # Example hardware: Apple Silicon laptop with 48-64 GB unified memory
    MODEL_PATH="${MODEL_PATH:-./models/Muse-Glimmer-1.5-30B-Q4_K.gguf}"
    HOST="${HOST:-127.0.0.1}"
    PORT="${PORT:-8080}"
    exec llama-server \
      -m "$MODEL_PATH" \
      --host "$HOST" \
      --port "$PORT" \
      --ctx-size 65536 \
      --flash-attn on \
      --cache-prompt \
      --jinja \
      ${PRIVACY_GATEWAY_API_KEY:+--api-key "$PRIVACY_GATEWAY_API_KEY"}
    ;;

  lora-gate)
    # Track 2: Small fine-tuned System-1 binary triage gate (always-on 32 GB box)
    # Use --lora-scaled <path>:<scale> (for example 0.50 to 1.00) to tune recall vs false positives.
    MODEL_PATH="${MODEL_PATH:-./models/gemma-4-12b-it-UD-Q6_K_XL.gguf}"
    LORA_PATH="${LORA_PATH:-./models/gemma4-12b-gate-lora.gguf}"
    LORA_SCALE="${LORA_SCALE:-0.70}"
    HOST="${HOST:-127.0.0.1}"
    PORT="${PORT:-18080}"
    exec llama-server \
      -m "$MODEL_PATH" \
      --lora-scaled "${LORA_PATH}:${LORA_SCALE}" \
      --host "$HOST" \
      --port "$PORT" \
      --reasoning off \
      --ctx-size 32768 \
      --flash-attn on \
      --cache-prompt \
      --jinja
    ;;

  *)
    echo "Usage: $0 [reader|lora-gate]" >&2
    exit 2
    ;;
esac
