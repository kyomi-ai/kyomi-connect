#!/usr/bin/env bash
# Run the live SSH tunnel tests (crates/kyomi-datasource/tests/ssh_tunnel_live.rs)
# against a throwaway OpenSSH server and PostgreSQL in Docker. Everything it
# starts is removed on exit. Requires docker, ssh-keygen and cargo.
set -euo pipefail

name="kyomi-ssh-live-$$"
work="$(mktemp -d)"
ssh_port="${SSH_LIVE_PORT:-2299}"
pg_password="live-test-pw"

cleanup() {
  docker rm -f "$name-ssh" "$name-pg" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N "" -f "$work/ed25519"
ssh-keygen -q -t rsa -b 3072 -m PEM -N "" -f "$work/rsa"
ssh-keygen -q -t ed25519 -N "" -f "$work/unauthorised"

docker network create "$name" >/dev/null
docker run -d --name "$name-pg" --network "$name" \
  -e POSTGRES_PASSWORD="$pg_password" postgres:16 >/dev/null
docker run -d --name "$name-ssh" --network "$name" -p "127.0.0.1:$ssh_port:22" \
  -e AUTHORIZED_KEYS="$(cat "$work/ed25519.pub" "$work/rsa.pub")" alpine:latest sh -c '
    apk add -q openssh &&
    adduser -D tun && echo "tun:$(head -c 12 /dev/urandom | base64)" | chpasswd &&
    mkdir -p /home/tun/.ssh && echo "$AUTHORIZED_KEYS" > /home/tun/.ssh/authorized_keys &&
    chown -R tun /home/tun/.ssh && chmod 700 /home/tun/.ssh && chmod 600 /home/tun/.ssh/authorized_keys &&
    ssh-keygen -A && exec /usr/sbin/sshd -D -e -o AllowTcpForwarding=yes' >/dev/null

echo "Waiting for sshd and PostgreSQL..."
for _ in $(seq 1 60); do
  if docker exec "$name-ssh" sh -c 'test -f /etc/ssh/ssh_host_ed25519_key.pub && pgrep sshd >/dev/null' 2>/dev/null \
    && docker exec "$name-pg" pg_isready -U postgres >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
[ "${ready:-}" = 1 ] || { echo "servers did not start" >&2; exit 1; }

fingerprint="$(docker exec "$name-ssh" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')"

SSH_LIVE_HOST=127.0.0.1 SSH_LIVE_PORT="$ssh_port" SSH_LIVE_USER=tun \
SSH_LIVE_HOST_FINGERPRINT="$fingerprint" \
SSH_LIVE_KEY_ED25519="$work/ed25519" SSH_LIVE_KEY_RSA="$work/rsa" \
SSH_LIVE_KEY_UNAUTHORISED="$work/unauthorised" \
SSH_LIVE_TARGET_HOST="$name-pg" SSH_LIVE_TARGET_PORT=5432 \
SSH_LIVE_PG_PASSWORD="$pg_password" \
  cargo test --locked -p kyomi-datasource --features ssh,postgres \
    --test ssh_tunnel_live -- --ignored --test-threads=1 "$@"
