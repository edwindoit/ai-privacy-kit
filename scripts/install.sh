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
  local name cand resolved
  for name in python3 python3.14 python3.13 python3.12 python3.11; do
    if resolved="$(command -v "$name" 2>/dev/null || true)" && [ -n "$resolved" ] && [ -f "$resolved" ] && [ -x "$resolved" ]; then
      if is_python_311_plus "$resolved"; then
        printf '%s\n' "$resolved"
        return 0
      fi
    fi
  done
  for cand in \
    /opt/homebrew/bin/python3 \
    /opt/homebrew/bin/python3.14 \
    /opt/homebrew/bin/python3.13 \
    /opt/homebrew/bin/python3.12 \
    /opt/homebrew/bin/python3.11 \
    /usr/local/bin/python3 \
    /usr/local/bin/python3.14 \
    /usr/local/bin/python3.13 \
    /usr/local/bin/python3.12 \
    /usr/local/bin/python3.11; do
    if [ -f "$cand" ] && [ -x "$cand" ] && is_python_311_plus "$cand"; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

is_apk_checkout() {
  local dir="$1"
  [ -f "$dir/pyproject.toml" ] && grep -Eq -e '^[[:space:]]*name[[:space:]]*=[[:space:]]*"ai-privacy-kit"[[:space:]]*$' -- "$dir/pyproject.toml"
}

validate_local_dir() {
  local dir="$1"
  case "$dir" in
    ""|-*)
      printf 'Error: resolved checkout path must be a safe absolute path: %s\n' "$dir" >&2
      exit 1
      ;;
    /*) ;;
    *)
      printf 'Error: resolved checkout path must be absolute: %s\n' "$dir" >&2
      exit 1
      ;;
  esac
  case "$dir" in
    *[[:cntrl:]]*|*$'\n'*|*$'\r'*|*\;*|*\[*|*\]*|*@*)
      printf 'Error: checkout path contains characters unsupported in package spec: %s\n' "$dir" >&2
      exit 1
      ;;
  esac
}

validate_repo_url() {
  local url="$1"
  local rest=""
  local authority=""
  local path=""
  local path_before_ref=""
  local host=""
  local port=""
  local ref=""
  local label=""
  local old_ifs=""
  local -a labels=()

  case "$url" in
    git+https://*) rest="${url#git+https://}" ;;
    https://*) rest="${url#https://}" ;;
    *)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must use https:// or git+https://.\n' >&2
      exit 1
      ;;
  esac

  case "$url" in
    *[[:space:]]*|*[[:cntrl:]]*|*$'\n'*|*$'\r'*|*\?*|*\#*|*\$*|*\`*|*\|*|*\&*|*\<*|*\>*|*\(*|*\)*|*\;*|*\"*|*\'*|*\\*)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must not contain whitespace, control characters, query/fragment, or unsafe delimiters.\n' >&2
      exit 1
      ;;
  esac

  case "$rest" in
    */*)
      authority="${rest%%/*}"
      path="/${rest#*/}"
      ;;
    *)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must include a repository path.\n' >&2
      exit 1
      ;;
  esac

  case "$path" in
    *[!/]*) ;;
    *)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must include a non-empty repository path.\n' >&2
      exit 1
      ;;
  esac

  case "$authority" in
    ""|*@*)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL must have a valid host without @ userinfo credentials.\n' >&2
      exit 1
      ;;
  esac

  host="$authority"
  case "$authority" in
    *:*)
      host="${authority%%:*}"
      port="${authority#*:}"
      case "$port" in
        ""|0*|*[!0-9]*)
          printf 'Error: AI_PRIVACY_KIT_REPO_URL has an invalid port.\n' >&2
          exit 1
          ;;
      esac
      if [ "${#port}" -gt 5 ] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        printf 'Error: AI_PRIVACY_KIT_REPO_URL port must be between 1 and 65535.\n' >&2
        exit 1
      fi
      ;;
  esac

  case "$host" in
    ""|.*|*.|*..*|-*|*-|*[!A-Za-z0-9.-]*)
      printf 'Error: AI_PRIVACY_KIT_REPO_URL has an invalid host.\n' >&2
      exit 1
      ;;
  esac

  old_ifs="$IFS"
  IFS='.'
  set -f
  # shellcheck disable=SC2206
  labels=($host)
  set +f
  IFS="$old_ifs"
  if [ "${#labels[@]}" -eq 0 ]; then
    printf 'Error: AI_PRIVACY_KIT_REPO_URL has an invalid host.\n' >&2
    exit 1
  fi
  for label in "${labels[@]}"; do
    case "$label" in
      ""|-*|*-)
        printf 'Error: AI_PRIVACY_KIT_REPO_URL has an invalid host label.\n' >&2
        exit 1
        ;;
    esac
  done

  case "$path" in
    *@*)
      path_before_ref="${path%%@*}"
      ref="${path#*@}"
      case "$path_before_ref" in
        *[!/]*) ;;
        *)
          printf 'Error: AI_PRIVACY_KIT_REPO_URL must include a non-empty repository path before @ref.\n' >&2
          exit 1
          ;;
      esac
      case "$ref" in
        ""|-*|*@*)
          printf 'Error: AI_PRIVACY_KIT_REPO_URL has an invalid git ref.\n' >&2
          exit 1
          ;;
      esac
      ;;
  esac
}

PYTHON_BIN="$(find_python || true)"
if [ -z "$PYTHON_BIN" ]; then
  cat >&2 <<'EOF'
Error: Python 3.11 or newer is required, but was not found on PATH, /opt/homebrew/bin, or /usr/local/bin.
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
  LOCAL_DIR="$(cd -P -- "$FROM_DIR" && pwd -P)"
elif is_apk_checkout "$PWD"; then
  LOCAL_DIR="$(pwd -P)"
elif [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_REPO_DIR="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
  if is_apk_checkout "$SCRIPT_REPO_DIR"; then
    LOCAL_DIR="$SCRIPT_REPO_DIR"
  fi
fi

if [ -n "$LOCAL_DIR" ]; then
  validate_local_dir "$LOCAL_DIR"
  INSTALL_SPEC="${LOCAL_DIR}[recommended]"
  SOURCE_LABEL="$LOCAL_DIR"
else
  validate_repo_url "$REPO_URL"
  INSTALL_SPEC="ai-privacy-kit[recommended] @ ${REPO_URL}"
  SOURCE_LABEL="$REPO_URL"
fi

case "$INSTALL_SPEC" in
  ""|-*)
    printf 'Error: invalid install specification.\n' >&2
    exit 1
    ;;
esac

BIN_DIR="${HOME}/.local/bin"
VENV_DIR="${HOME}/.local/venvs/ai-privacy-kit"
TARGET_BIN_DIR="$BIN_DIR"

printf 'Installing ai-privacy-kit[recommended] from %s using %s...\n' "$SOURCE_LABEL" "$PYTHON_BIN"

if command -v uv >/dev/null 2>&1; then
  if [ -n "${UV_TOOL_BIN_DIR:-}" ]; then
    TARGET_BIN_DIR="$UV_TOOL_BIN_DIR"
  elif [ -n "${XDG_BIN_HOME:-}" ]; then
    TARGET_BIN_DIR="$XDG_BIN_HOME"
  else
    TARGET_BIN_DIR="$BIN_DIR"
  fi
  uv tool install --force --python "$PYTHON_BIN" "$INSTALL_SPEC"
elif command -v pipx >/dev/null 2>&1; then
  if [ -n "${PIPX_BIN_DIR:-}" ]; then
    TARGET_BIN_DIR="$PIPX_BIN_DIR"
  else
    TARGET_BIN_DIR="$BIN_DIR"
  fi
  pipx install --force --python "$PYTHON_BIN" "$INSTALL_SPEC"
else
  TARGET_BIN_DIR="$BIN_DIR"
  VENV_PARENT="$(dirname -- "$VENV_DIR")"
  if [ -L "$BIN_DIR" ]; then
    printf 'Error: refusing to install into symlinked bin directory: %s\n' "$BIN_DIR" >&2
    exit 1
  fi
  if [ -L "$VENV_DIR" ]; then
    printf 'Error: refusing to install into symlinked venv directory: %s\n' "$VENV_DIR" >&2
    exit 1
  fi
  if [ -L "$VENV_PARENT" ]; then
    printf 'Error: refusing to install under symlinked venv parent directory: %s\n' "$VENV_PARENT" >&2
    exit 1
  fi
  if [ -d "$BIN_DIR/privacy-kit" ] && [ ! -L "$BIN_DIR/privacy-kit" ]; then
    printf 'Error: refusing to overwrite directory at %s/privacy-kit\n' "$BIN_DIR" >&2
    exit 1
  fi
  if [ -e "$VENV_DIR" ] && [ ! -d "$VENV_DIR" ]; then
    printf 'Error: existing venv path is not a directory: %s\n' "$VENV_DIR" >&2
    exit 1
  fi
  (
    umask 077
    mkdir -p -- "$BIN_DIR" "$VENV_PARENT"
    if [ -e "$VENV_DIR/bin/python" ]; then
      if [ ! -f "$VENV_DIR/bin/python" ] || [ ! -x "$VENV_DIR/bin/python" ] || ! is_python_311_plus "$VENV_DIR/bin/python"; then
        printf 'Error: existing venv at %s does not use Python 3.11+; remove it and re-run.\n' "$VENV_DIR" >&2
        exit 1
      fi
    else
      "$PYTHON_BIN" -m venv "$VENV_DIR"
    fi
    "$VENV_DIR/bin/python" -m pip install --upgrade "$INSTALL_SPEC"
    ln -sfn -- "$VENV_DIR/bin/privacy-kit" "$BIN_DIR/privacy-kit"
  )
fi

CLI_BIN=""
for cand in "${TARGET_BIN_DIR}/privacy-kit" "${BIN_DIR}/privacy-kit"; do
  if [ -f "$cand" ] && [ -x "$cand" ]; then
    CLI_BIN="$cand"
    break
  fi
done
if [ -z "$CLI_BIN" ]; then
  PATH_CAND="$(command -v privacy-kit 2>/dev/null || true)"
  if [ -n "$PATH_CAND" ] && [ -f "$PATH_CAND" ] && [ -x "$PATH_CAND" ]; then
    CLI_BIN="$PATH_CAND"
  fi
fi

if [ -z "$CLI_BIN" ]; then
  printf 'Error: privacy-kit binary not found after installation (expected %s/privacy-kit).\n' "$TARGET_BIN_DIR" >&2
  exit 1
fi

"$CLI_BIN" --help >/dev/null
printf 'Verified CLI: %s\n' "$CLI_BIN"

case ":${PATH:-}:" in
  *":${TARGET_BIN_DIR}:"*) ;;
  *)
    printf 'PATH hint: export PATH="%s:$PATH"\n' "$TARGET_BIN_DIR"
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
