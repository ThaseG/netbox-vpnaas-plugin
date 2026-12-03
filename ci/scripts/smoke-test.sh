#!/usr/bin/env bash
# Live end-to-end smoke test against the actually-deployed instance over
# real HTTP — deliberately separate from netbox_vpnaas's Django test suite
# (`manage.py test netbox_vpnaas`, run earlier in the Test stage), which only
# exercises the app in-process and can't see problems in the real
# published-port -> WSGI path (container not listening, port not published,
# ALLOWED_HOSTS/CSRF misconfiguration, etc). This script is what would
# actually notice those. It targets the container's published port
# directly (NETBOX_URL, default http://localhost:8083), not the external
# reverse proxy in front of it — TLS and routing live on that separate VM.
#
# Covers:
#   - web:  /login/ reachable anonymously; the authenticated-only plugin
#           list pages are reachable only after a real session login
#           (proves LOGIN_REQUIRED enforcement AND that the UI routes resolve).
#           The sibling plugins' lists (netbox_cve, netbox_pki) are opened too,
#           proving all three plugins load side by side.
#   - api:  POST -> GET -> PATCH -> DELETE round trip against
#           /api/plugins/vpnaas/ike-proposals/, plus an IKE policy referencing
#           it (ordered proposals) and an IPsec profile bundling it with a
#           compliance baseline (computed compliance state). Everything is
#           deleted again, so the showcase instance isn't left with leftover
#           test rows after a pass.
set -euo pipefail

: "${NETBOX_SUPERUSER_API_TOKEN:?NETBOX_SUPERUSER_API_TOKEN must be set}"
: "${NETBOX_SUPERUSER_API_KEY:?NETBOX_SUPERUSER_API_KEY must be set}"
: "${NETBOX_SUPERUSER_PASSWORD:?NETBOX_SUPERUSER_PASSWORD must be set}"

BASE_URL="${NETBOX_URL:-http://localhost:8083}"
# The superuser's bootstrap token is a v2 token (netbox-docker's
# super_user.py default): Bearer <TOKEN_PREFIX><key>.<secret>, not
# "Authorization: Token <value>". TOKEN_PREFIX ('nbt_') is a fixed NetBox
# constant (users/constants.py), not configurable.
API_AUTH_HEADER="Authorization: Bearer nbt_${NETBOX_SUPERUSER_API_KEY}.${NETBOX_SUPERUSER_API_TOKEN}"
COOKIE_JAR="$(mktemp)"
RESPONSE_FILE="$(mktemp)"
trap 'rm -f "$COOKIE_JAR" "$RESPONSE_FILE"' EXIT

fail() {
  echo "SMOKE TEST FAILED: $1" >&2
  exit 1
}

expect_status() {
  # Optional 4th arg: path to the response body, echoed on failure so a
  # rejection reason (DRF's "detail" message, a validation error, etc.)
  # is visible directly in the CI log instead of just a bare status code.
  local description="$1" actual="$2" expected="$3" body_file="${4:-}"
  if [ "$actual" != "$expected" ]; then
    if [ -n "$body_file" ] && [ -s "$body_file" ]; then
      echo "Response body:" >&2
      cat "$body_file" >&2
    fi
    fail "$description — expected HTTP $expected, got $actual"
  fi
  echo "OK: $description ($actual)"
}

json_field() {
  # json_field <file> <python expression on `d`>
  python3 -c "import json, sys; d = json.load(open(sys.argv[1])); print($2)" "$1"
}

#
# Web: anonymous /login/ + real session login + authenticated plugin pages
#

status=$(curl -sS -o /dev/null -w '%{http_code}' "$BASE_URL/login/")
expect_status "GET /login/ (anonymous)" "$status" "200"

curl -sS -c "$COOKIE_JAR" -o /dev/null "$BASE_URL/login/"
# Netscape cookie-jar format is tab-separated with the value as the last
# field; `|| true` stops a no-match `grep` (exit 1) from tripping `set -e`
# before the explicit check below can give a clearer error message.
csrf_token=$(grep 'csrftoken' "$COOKIE_JAR" | awk '{print $NF}' || true)
[ -n "$csrf_token" ] || fail "could not extract CSRF token from login page"

login_status=$(curl -sS -b "$COOKIE_JAR" -c "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
  -H "Referer: $BASE_URL/login/" \
  -H "X-CSRFToken: $csrf_token" \
  --data-urlencode "csrfmiddlewaretoken=$csrf_token" \
  --data-urlencode "username=admin" \
  --data-urlencode "password=$NETBOX_SUPERUSER_PASSWORD" \
  "$BASE_URL/login/")
# NetBox redirects (302) to the dashboard on a successful session login
expect_status "POST /login/ (session login)" "$login_status" "302"

for page in /plugins/vpnaas/ike-proposals/ /plugins/vpnaas/ike-policies/ \
  /plugins/vpnaas/ipsec-proposals/ /plugins/vpnaas/ipsec-policies/ \
  /plugins/vpnaas/compliance-baselines/ /plugins/vpnaas/ipsec-profiles/ \
  /plugins/vpnaas/openvpn-tls-profiles/ /plugins/vpnaas/openvpn-data-channel-profiles/ \
  /plugins/vpnaas/openvpn-profiles/ /plugins/vpnaas/authentication/ /plugins/vpnaas/authorization/ \
  /plugins/vpnaas/accounting/ /plugins/vpnaas/profiles/ /plugins/vpnaas/connection-profiles/ \
  /plugins/vpnaas/gateways/ /plugins/vpnaas/vpns/ /plugins/vpnaas/vpn-services/ \
  /plugins/cve/cves/ /plugins/pki/certificates/; do
  status=$(curl -sS -b "$COOKIE_JAR" -o /dev/null -w '%{http_code}' "$BASE_URL$page")
  expect_status "GET $page (authenticated session)" "$status" "200"
done

#
# API: POST -> GET -> PATCH -> DELETE against /api/plugins/vpnaas/ike-proposals/
#

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X POST "$BASE_URL/api/plugins/vpnaas/ike-proposals/" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d '{"name": "smoke-ike-pq", "encryption_algorithm": "aes-256-gcm", "prf_algorithm": "prf-hmac-sha384",
       "key_exchange_method": 31, "addke1": 36}')
expect_status "POST /api/plugins/vpnaas/ike-proposals/" "$status" "201" "$RESPONSE_FILE"
proposal_id=$(json_field "$RESPONSE_FILE" "d['id']")
detail_url="$BASE_URL/api/plugins/vpnaas/ike-proposals/$proposal_id/"

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' "$detail_url" -H "$API_AUTH_HEADER")
expect_status "GET $detail_url" "$status" "200" "$RESPONSE_FILE"
summary=$(json_field "$RESPONSE_FILE" "d['name'], d['is_post_quantum'], d['strongswan_proposal']")
[ "$summary" = "smoke-ike-pq True aes256gcm16-prfsha384-x25519-ke1_mlkem768" ] \
  || fail "GET returned unexpected IKE proposal: $summary"

# A hidden field (Integrity with an AEAD cipher) must be rejected (Rule 1.3).
status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X PATCH "$detail_url" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d '{"integrity_algorithm": "hmac-sha256"}')
expect_status "PATCH $detail_url (hidden field)" "$status" "400" "$RESPONSE_FILE"

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X PATCH "$detail_url" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d '{"lifetime_seconds": 14400, "description": "Created by ci/scripts/smoke-test.sh"}')
expect_status "PATCH $detail_url" "$status" "200" "$RESPONSE_FILE"
lifetime=$(json_field "$RESPONSE_FILE" "d['lifetime_seconds']")
[ "$lifetime" = "14400" ] || fail "PATCH did not persist: got '$lifetime'"

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X POST "$BASE_URL/api/plugins/vpnaas/ike-policies/" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d "{\"name\": \"smoke-ike-policy\", \"proposals\": [$proposal_id], \"peer_auth_type\": \"psk\"}")
expect_status "POST /api/plugins/vpnaas/ike-policies/" "$status" "201" "$RESPONSE_FILE"
policy_id=$(json_field "$RESPONSE_FILE" "d['id']")
policy_pq=$(json_field "$RESPONSE_FILE" "[p['id'] for p in d['proposals']] == [$proposal_id] and d['is_post_quantum']")
[ "$policy_pq" = "True" ] || fail "IKE policy did not keep its proposal / PQ state"

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X DELETE "$detail_url" -H "$API_AUTH_HEADER")
expect_status "DELETE $detail_url (still used by a policy)" "$status" "409" "$RESPONSE_FILE"

#
# API: compliance baseline + IPsec profile bundling the policy above. The
# profile's compliance state is computed server-side (read-only).
#

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X POST "$BASE_URL/api/plugins/vpnaas/ipsec-proposals/" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d '{"name": "smoke-esp", "encryption_algorithm": "aes-256-gcm", "pfs_key_exchange_method": 31}')
expect_status "POST /api/plugins/vpnaas/ipsec-proposals/" "$status" "201" "$RESPONSE_FILE"
esp_id=$(json_field "$RESPONSE_FILE" "d['id']")

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X POST "$BASE_URL/api/plugins/vpnaas/ipsec-policies/" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d "{\"name\": \"smoke-child\", \"proposals\": [$esp_id]}")
expect_status "POST /api/plugins/vpnaas/ipsec-policies/" "$status" "201" "$RESPONSE_FILE"
child_id=$(json_field "$RESPONSE_FILE" "d['id']")

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X POST "$BASE_URL/api/plugins/vpnaas/compliance-baselines/" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d '{"name": "smoke-baseline", "applies_to": ["ipsec"], "allowed_peer_auth_types": ["certificate"]}')
expect_status "POST /api/plugins/vpnaas/compliance-baselines/" "$status" "201" "$RESPONSE_FILE"
baseline_id=$(json_field "$RESPONSE_FILE" "d['id']")

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X POST "$BASE_URL/api/plugins/vpnaas/ipsec-profiles/" \
  -H "$API_AUTH_HEADER" -H "Content-Type: application/json" \
  -d "{\"name\": \"smoke-profile\", \"ike_policy\": $policy_id, \"ipsec_policy\": $child_id,
       \"compliance_baseline\": $baseline_id, \"target_platform\": \"strongswan\"}")
expect_status "POST /api/plugins/vpnaas/ipsec-profiles/" "$status" "201" "$RESPONSE_FILE"
profile_id=$(json_field "$RESPONSE_FILE" "d['id']")
# The smoke IKE policy uses PSK, which the baseline doesn't allow -> non-compliant with a finding.
compliance=$(json_field "$RESPONSE_FILE" "d['compliance_state']['value'], len(d['compliance_findings']), d['peer_auth_type']")
[ "$compliance" = "non-compliant 1 psk" ] || fail "IPsec profile compliance not computed as expected: $compliance"

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X DELETE \
  "$BASE_URL/api/plugins/vpnaas/ike-policies/$policy_id/" -H "$API_AUTH_HEADER")
expect_status "DELETE /api/plugins/vpnaas/ike-policies/$policy_id/ (still used by a profile)" "$status" "409" \
  "$RESPONSE_FILE"

for path in "ipsec-profiles/$profile_id" "compliance-baselines/$baseline_id" "ipsec-policies/$child_id" \
  "ipsec-proposals/$esp_id" "ike-policies/$policy_id"; do
  status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X DELETE \
    "$BASE_URL/api/plugins/vpnaas/$path/" -H "$API_AUTH_HEADER")
  expect_status "DELETE /api/plugins/vpnaas/$path/" "$status" "204" "$RESPONSE_FILE"
done

status=$(curl -sS -o "$RESPONSE_FILE" -w '%{http_code}' -X DELETE "$detail_url" -H "$API_AUTH_HEADER")
expect_status "DELETE $detail_url" "$status" "204" "$RESPONSE_FILE"

echo "All smoke tests passed."
