#!/usr/bin/env bash
# Zero-prerequisite user-space installer for ai-privacy-kit (zero sudo).
set -euo pipefail

REPO_URL="${AI_PRIVACY_KIT_REPO_URL:-git+https://github.com/edwindoit/ai-privacy-kit.git}"
NON_INTERACTIVE=0
NO_SETUP=0
FROM_DIR=""

case "${NONINTERACTIVE:-0}" in
  1|true|TRUE|yes|YES) NON_INTERACTIVE=1 ;;
esac

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install ai-privacy-kit[recommended] strictly in user space (zero sudo).

Options:
  --non-interactive   Run without prompts (for AI agents / scripts)
  --from-dir <path>   Install from a local ai-privacy-kit checkout
  --no-setup          Install the CLI only; skip `privacy-kit setup`
  -h, --help          Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --non-interactive)
      NON_INTERACTIVE=1
      shift
      ;;
    --no-setup)
      NO_SETUP=1
      shift
      ;;
    --from-dir)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        printf 'Error: --from-dir requires a directory path.\n' >&2
        exit 2
      fi
      FROM_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Error: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

is_python_311_plus() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

find_python() {
  local cand resolved
  if resolved="$(command -v python3 2>/dev/null || true)" && [ -n "$resolved" ] && [ -x "$resolved" ]; then
    if is_python_311_plus "$resolved"; then
      printf '%s\n' "$resolved"
      return 0
    fi
  fi
  for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3; do
    if [ -x "$cand" ] && is_python_311_plus "$cand"; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

is_apk_checkout() {
  local dir="$1"
  [ -f "$dir/pyproject.toml" ] && grep -Eq '^[[:space:]]*name[[:space:]]*=[[:space:]]*"ai-privacy-kit"[[:space:]]*$' "$dir/pyproject.toml"
}

validate_repo_url() {
  local url="$1"
  local rest=""
  local authority=""
  local host=""
  local port=""
  case "$url" in
    git+https://*) rest="${url#git+https://}" ;;
    https://*) rest="${url#https://}" ;;
    *)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must use https:// or git+https://.\n' >&2
      exit 1
      ;;
  esac
  case "$url" in
    *[[:space:]]*|*[[:cntrl:]]*|*\;*|*\"*|*\'*|*\\*)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must not contain whitespace, control characters, or unsafe delimiters.\n' >&2
      exit 1
      ;;
  esac
  authority="${rest%%/*}"
  authority="${authority%%\?*}"
  authority="${authority%%\#*}"
  case "$authority" in
    *@*)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must not contain @ userinfo credentials.\n' >&2
      exit 1
      ;;
  esac
  host="$authority"
  case "$authority" in
    *:*)
      host="${authority%%:*}"
      port="${authority#*:}"
      case "$port" in
        ""|*[!0-9]*)
          printf 'Error: AI_PRIVACY_KIT_REPO_URL has an invalid port.\n' >&2
          exit 1
          ;;
      esac
      ;;
  esac
  case "$host" in
    ""|.*|-*|*[!A-Za-z0-9.-]*)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL has an invalid host.\n' >&2
      exit 1
      ;;
  esac
}

PYTHON_BIN="$(find_python || true)"
if [ -z "$PYTHON_BIN" ]; then
  cat >&2 <<'EOF'
Error: Python 3.11 or newer is required, but was not found on PATH, /opt/homebrew/bin/python3, or /usr/local/bin/python3.
Install Python 3.11+ first:
  - macOS (Homebrew): brew install python@3.12
  - Other platforms:  https://www.python.org/downloads/
EOF
  exit 1
fi

LOCAL_DIR=""
if [ -n "$FROM_DIR" ]; then
  if [ ! -d "$FROM_DIR" ] || ! is_apk_checkout "$FROM_DIR"; then
    printf 'Error: --from-dir must point to an ai-privacy-kit checkout with pyproject.toml: %s\n' "$FROM_DIR" >&2
    exit 1
  fi
  LOCAL_DIR="$(cd "$FROM_DIR" && pwd)"
elif is_apk_checkout "$PWD"; then
  LOCAL_DIR="$(pwd)"
elif [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  if is_apk_checkout "$SCRIPT_REPO_DIR"; then
    LOCAL_DIR="$SCRIPT_REPO_DIR"
  fi
fi

if [ -n "$LOCAL_DIR" ]; then
  INSTALL_SPEC="${LOCAL_DIR}[recommended]"
  SOURCE_LABEL="$LOCAL_DIR"
else
  validate_repo_url "$REPO_URL"
  INSTALL_SPEC="ai-privacy-kit[recommended] @ ${REPO_URL}"
  SOURCE_LABEL="$REPO_URL"
fi

BIN_DIR="${HOME}/.local/bin"
VENV_DIR="${HOME}/.local/venvs/ai-privacy-kit"

printf 'Installing ai-privacy-kit[recommended] from %s using %s...\n' "$SOURCE_LABEL" "$PYTHON_BIN"

if command -v uv >/dev/null 2>&1; then
  uv tool install --force --python "$PYTHON_BIN" "$INSTALL_SPEC"
elif command -v pipx >/dev/null 2>&1; then
  pipx install --force --python "$PYTHON_BIN" "$INSTALL_SPEC"
else
  (
    umask 077
    mkdir -p "$BIN_DIR" "$(dirname "$VENV_DIR")"
    if [ ! -x "$VENV_DIR/bin/python" ]; then
      "$PYTHON_BIN" -m venv "$VENV_DIR"
    fi
    "$VENV_DIR/bin/python" -m pip install --upgrade "$INSTALL_SPEC"
    ln -sfn "$VENV_DIR/bin/privacy-kit" "$BIN_DIR/privacy-kit"
  )
fi

CLI_BIN=""
if [ -x "$BIN_DIR/privacy-kit" ]; then
  CLI_BIN="$BIN_DIR/privacy-kit"
elif command -v privacy-kit >/dev/null 2>&1; then
  CLI_BIN="$(command -v privacy-kit)"
fi

if [ -z "$CLI_BIN" ]; then
  printf 'Error: privacy-kit binary not found after installation (expected %s/privacy-kit).\n' "$BIN_DIR" >&2
  exit 1
fi

"$CLI_BIN" --help >/dev/null
printf 'Verified CLI: %s\n' "$CLI_BIN"

case ":${PATH:-}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    printf 'PATH hint: export PATH="%s:$PATH"\n' "$BIN_DIR"
    ;;
esac

if [ "$NO_SETUP" -eq 1 ]; then
  exit 0
fi

if [ "$NON_INTERACTIVE" -eq 1 ] || [ ! -t 0 ]; then
  "$CLI_BIN" setup --yes --no-open --no-service
else
  "$CLI_BIN" setup
fi
