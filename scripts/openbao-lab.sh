#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Runs the erase test that needs a real OpenBao server (WP-2.5d, criterion 6). Needs Docker. OpenBao
# stores its keys in PostgreSQL here, so that the test can make the server fail inside a key deletion
# and look at what is left. Both listen on loopback only and are removed at the end.
#
#   scripts/openbao-lab.sh              start both, run the test, remove both
#   scripts/openbao-lab.sh sql <query>  used by the test
set -euo pipefail

openbao=openbao/openbao@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908 # 2.7.4
postgres=postgres@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 # 17-alpine
api=http://127.0.0.1:18200

query() {
  docker exec nerofs-lab-postgres psql -h 127.0.0.1 -p 15432 -U postgres -v ON_ERROR_STOP=1 -Atc "$1"
}

if [[ "${1:-}" == sql ]]; then
  query "$2"
  exit
fi

work="$(mktemp -d)"
clean_up() {
  docker rm -f nerofs-lab-openbao nerofs-lab-postgres >/dev/null 2>&1 || true
  rm -rf "$work"
}
wait_for() {
  for _ in $(seq 60); do
    if "$@" >/dev/null 2>&1; then return; fi
    sleep 0.5
  done
  echo "no answer: $*" >&2
  docker logs nerofs-lab-openbao >&2 || true
  exit 1
}
call() { # method, path, token, body
  curl -fsS -X "$1" -H "X-Vault-Token: $3" "$api/v1/$2" -d "$4"
}

if docker inspect nerofs-lab-openbao nerofs-lab-postgres >/dev/null 2>&1; then
  echo "another run is under way" >&2
  exit 1
fi
trap clean_up EXIT

docker run -d --name nerofs-lab-postgres --network host --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_HOST_AUTH_METHOD=trust "$postgres" -p 15432 -c listen_addresses=127.0.0.1 >/dev/null
wait_for query 'select 1'

cat > "$work/openbao.hcl" <<'EOF'
storage "postgresql" {
  connection_url = "postgres://postgres@127.0.0.1:15432/postgres?sslmode=disable"
}
listener "tcp" {
  address     = "127.0.0.1:18200"
  tls_disable = true
}
EOF
chmod 755 "$work"
chmod 644 "$work/openbao.hcl"
docker run -d --name nerofs-lab-openbao --network host -v "$work/openbao.hcl:/openbao.hcl:ro" \
  --entrypoint bao "$openbao" server -config=/openbao.hcl >/dev/null
wait_for curl -sS "$api/v1/sys/seal-status"

init="$(call PUT sys/init '' '{"secret_shares":1,"secret_threshold":1}')"
root="$(jq -r .root_token <<<"$init")"
call PUT sys/unseal '' "$(jq -c '{key: .keys[0]}' <<<"$init")" >/dev/null
wait_for call POST sys/mounts/transit "$root" '{"type":"transit"}'

# The least that NeroFS needs. `encrypt` without `create`: OpenBao would otherwise create a missing key.
policy='path "transit/keys/nerofs-wek-*" { capabilities = ["create", "read", "update", "delete"] }
path "transit/encrypt/nerofs-wek-*" { capabilities = ["update"] }
path "transit/decrypt/nerofs-wek-*" { capabilities = ["update"] }'
call PUT sys/policies/acl/nerofs "$root" "$(jq -nc --arg p "$policy" '{policy: $p}')"
token="$(call POST auth/token/create "$root" '{"policies":["nerofs"],"ttl":"1h"}' | jq -r .auth.client_token)"

NEROFS_LAB_OPENBAO_ADDR="$api" NEROFS_LAB_OPENBAO_TOKEN="$token" \
  NEROFS_LAB_OPENBAO_SCRIPT="$(realpath "$0")" \
  cargo test --locked -p nerofs-server --test erase -- --ignored --nocapture
