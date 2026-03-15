#!/usr/bin/env bash

set -euo pipefail

set -o allexport
source ../.env
set +o allexport

: "${APP_OPNSENSE_URL:?APP_OPNSENSE_URL is not set}"
: "${APP_OPNSENSE_APIKEY:?APP_OPNSENSE_APIKEY is not set}"
: "${APP_OPNSENSE_APISECRET:?APP_OPNSENSE_APISECRET is not set}"

CURL_OPTS=(-s -k -u "${APP_OPNSENSE_APIKEY}:${APP_OPNSENSE_APISECRET}" -H "Content-Type: application/json")

api_post() {
  local endpoint="$1"
  local body="${2:-{}}"
  curl "${CURL_OPTS[@]}" -X POST -d "$body" "${APP_OPNSENSE_URL}${endpoint}"
}

delete_all_aliases() {
  echo "=== Host Aliases ==="
  local response
  response=$(api_post "/api/unbound/settings/search_host_alias/" \
    '{"current":1,"rowCount":-1,"sort":{"host":"asc","hostname":"asc"}}')

  local total
  total=$(echo "$response" | jq -r '.total')
  echo "Found ${total} alias(es)"

  if [[ "$total" -eq 0 ]]; then
    return 0
  fi

  local uuids
  uuids=$(echo "$response" | jq -r '.rows[].uuid')

  local failed=0 deleted=0
  for uuid in $uuids; do
    local label
    label=$(echo "$response" | jq -r --arg u "$uuid" \
      '.rows[] | select(.uuid == $u) | "\(.hostname) \(.domain) -> \(["%host"] // .host)"')
    echo "  Deleting alias ${uuid} (${label})..."

    local result status
    result=$(api_post "/api/unbound/settings/del_host_alias/${uuid}")
    status=$(echo "$result" | jq -r '.result // "unknown"')

    if [[ "$status" == "deleted" ]]; then
      ((deleted++))
    else
      ((failed++))
      echo "    FAILED: ${result}"
    fi
  done

  echo "Aliases — deleted: ${deleted}, failed: ${failed}"
  return "$failed"
}

delete_all_overrides() {
  echo "=== Host Overrides ==="
  local response
  response=$(api_post "/api/unbound/settings/search_host_override/" \
    '{"current":1,"rowCount":-1,"sort":{"domain":"asc","hostname":"asc"}}')

  local total
  total=$(echo "$response" | jq -r '.total')
  echo "Found ${total} override(s)"

  if [[ "$total" -eq 0 ]]; then
    return 0
  fi

  local uuids
  uuids=$(echo "$response" | jq -r '.rows[].uuid')

  local failed=0 deleted=0
  for uuid in $uuids; do
    local label
    label=$(echo "$response" | jq -r --arg u "$uuid" \
      '.rows[] | select(.uuid == $u) | "\(.hostname).\(.domain) -> \(.server)"')
    echo "  Deleting override ${uuid} (${label})..."

    local result status
    result=$(api_post "/api/unbound/settings/del_host_override/${uuid}")
    status=$(echo "$result" | jq -r '.result // "unknown"')

    if [[ "$status" == "deleted" ]]; then
      ((deleted++))
    else
      ((failed++))
      echo "    FAILED: ${result}"
    fi
  done

  echo "Overrides — deleted: ${deleted}, failed: ${failed}"
  return "$failed"
}

main() {
  local exit_code=0

  delete_all_aliases || exit_code=1
  delete_all_overrides || exit_code=1

  echo ""
  echo "Reconfiguring Unbound..."
  local reconfigure_result
  reconfigure_result=$(api_post "/api/unbound/service/reconfigure")
  echo "Reconfigure result: ${reconfigure_result}"

  if [[ "$exit_code" -ne 0 ]]; then
    echo "WARNING: Some deletions failed. Check output above."
  fi

  exit "$exit_code"
}

main
