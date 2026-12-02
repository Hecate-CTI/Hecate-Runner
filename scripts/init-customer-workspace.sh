#!/usr/bin/env bash
# Scaffold a per-customer Hecate workspace (one runtime, many workspaces).
# See docs/MULTI_CUSTOMER_ROLLOUT.md.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: init-customer-workspace.sh --workspace <path> [--public <Hecate-Public>] [--force]

Creates the standard workspace layout and copies knowledge/environment.md from
Hecate-Public when available. Does not copy secrets or enable live deploy.
EOF
}

WS=""
PUBLIC=""
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workspace) WS="${2:-}"; shift 2 ;;
    --public) PUBLIC="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "${WS}" ]]; then
  echo "--workspace is required" >&2
  usage
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -z "${PUBLIC}" ]]; then
  if [[ -d "${ROOT}/../Hecate-Public" ]]; then
    PUBLIC="$(cd "${ROOT}/../Hecate-Public" && pwd)"
  fi
fi

if [[ -e "${WS}" && "${FORCE}" -ne 1 ]]; then
  if [[ -n "$(ls -A "${WS}" 2>/dev/null || true)" ]]; then
    echo "Refusing to clobber non-empty workspace: ${WS} (pass --force)" >&2
    exit 1
  fi
fi

mkdir -p \
  "${WS}/hunts" \
  "${WS}/queries" \
  "${WS}/research" \
  "${WS}/cti_queue/processed" \
  "${WS}/knowledge" \
  "${WS}/logs" \
  "${WS}/.hecate"

ENV_MD="${WS}/knowledge/environment.md"
if [[ ! -f "${ENV_MD}" || "${FORCE}" -eq 1 ]]; then
  if [[ -n "${PUBLIC}" && -f "${PUBLIC}/knowledge/environment.md" ]]; then
    cp -a "${PUBLIC}/knowledge/environment.md" "${ENV_MD}"
    echo "Copied environment.md template from ${PUBLIC}"
  else
    cat > "${ENV_MD}" <<'EOF'
# Customer environment

Replace this stub with verified estate facts only: products, platforms,
telemetry sources, and out-of-scope notes. Do not treat the Public catalog as
this customer's inventory.
EOF
    echo "Wrote stub ${ENV_MD}"
  fi
fi

README="${WS}/README.hecate-customer.md"
if [[ ! -f "${README}" || "${FORCE}" -eq 1 ]]; then
  cat > "${README}" <<EOF
# Hecate customer workspace

- Path: ${WS}
- Point services at this path via HECATE_WORKSPACE
- Keep HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN=true until HITL go-live
- Prefer HECATE_RUNNER_ESTATE_SCOPE_MODE=park_cti
- Validate: HECATE_WORKSPACE=${WS} hecate-runner doctor

See Hecate-Runner docs/MULTI_CUSTOMER_ROLLOUT.md.
EOF
fi

echo "Customer workspace ready: ${WS}"
echo "Next: edit knowledge/environment.md, set role env HECATE_WORKSPACE, run doctor."
