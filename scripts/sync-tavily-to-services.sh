#!/usr/bin/env bash
# Copy TAVILY_API_KEY from the workspace .env into isolated service env files
# and restart reader/writer units. Services ignore workspace dotenv
# (PYTHON_DOTENV_DISABLED=1), so this is required after rotating the key.
#
# Usage:
#   sudo bash scripts/sync-tavily-to-services.sh
#   sudo bash scripts/sync-tavily-to-services.sh /path/to/.env
set -euo pipefail

KEY_NAME="TAVILY_API_KEY"
ENV_DIR="${HECATE_ENV_DIR:-/etc/hecate}"
TARGETS=(reader.env writer.env)
SERVICES=(hecate-runner-daemon.service hecate-runner-maintenance.service)

default_source_env() {
  if [[ -n "${HECATE_ENV_SOURCE:-}" ]]; then
    printf '%s\n' "$HECATE_ENV_SOURCE"
    return
  fi
  if [[ -n "${HECATE_WORKSPACE:-}" && -f "${HECATE_WORKSPACE}/.env" ]]; then
    printf '%s\n' "${HECATE_WORKSPACE}/.env"
    return
  fi
  if [[ -n "${SUDO_USER:-}" ]]; then
    local home
    home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    if [[ -f "${home}/betas/Hecate-Public/.env" ]]; then
      printf '%s\n' "${home}/betas/Hecate-Public/.env"
      return
    fi
  fi
  printf '%s\n' "/home/chemch/betas/Hecate-Public/.env"
}

upsert() {
  local file="$1" key="$2" value="$3"
  if [[ ! -f "$file" ]]; then
    echo "missing env file: $file" >&2
    exit 1
  fi
  # Avoid sed: API keys can contain sed-significant characters.
  local tmp
  tmp="$(mktemp "${file}.XXXXXX")"
  awk -v key="$key" -v value="$value" '
    BEGIN { found = 0 }
    index($0, key "=") == 1 {
      print key "=" value
      found = 1
      next
    }
    { print }
    END {
      if (!found) {
        print key "=" value
      }
    }
  ' "$file" >"$tmp"
  cat "$tmp" >"$file"
  rm -f "$tmp"
  echo "  set ${key} in ${file}"
}

read_key() {
  local file="$1" key="$2" line value
  line="$(grep -E "^${key}=" "$file" | head -1 || true)"
  if [[ -z "$line" ]]; then
    echo "missing ${key} in ${file}" >&2
    exit 1
  fi
  value="${line#*=}"
  value="${value%$'\r'}"
  value="${value#\"}"
  value="${value%\"}"
  value="${value#\'}"
  value="${value%\'}"
  if [[ -z "$value" ]]; then
    echo "empty ${key} in ${file}" >&2
    exit 1
  fi
  printf '%s\n' "$value"
}

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0${1:+ $1}" >&2
  exit 1
fi

SOURCE_ENV="${1:-$(default_source_env)}"
if [[ ! -f "$SOURCE_ENV" ]]; then
  echo "source .env not found: $SOURCE_ENV" >&2
  exit 1
fi

VALUE="$(read_key "$SOURCE_ENV" "$KEY_NAME")"
echo "Syncing ${KEY_NAME} from ${SOURCE_ENV} -> ${ENV_DIR} ..."

updated=0
for name in "${TARGETS[@]}"; do
  target="${ENV_DIR}/${name}"
  if [[ ! -f "$target" ]]; then
    echo "  skip missing ${target}"
    continue
  fi
  upsert "$target" "$KEY_NAME" "$VALUE"
  updated=$((updated + 1))
done

if [[ "$updated" -eq 0 ]]; then
  echo "no service env files updated under ${ENV_DIR}" >&2
  exit 1
fi

echo "Restarting services..."
systemctl restart "${SERVICES[@]}"
sleep 2
systemctl is-active "${SERVICES[@]}"

pid="$(systemctl show -p MainPID --value hecate-runner-daemon.service)"
if [[ -n "$pid" && "$pid" != "0" ]] && tr '\0' '\n' <"/proc/${pid}/environ" | grep -q "^${KEY_NAME}=."; then
  echo "daemon has ${KEY_NAME}"
else
  echo "daemon MISSING ${KEY_NAME}" >&2
  exit 1
fi

echo "Done."
