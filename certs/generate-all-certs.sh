#!/bin/bash
# Generate all mTLS certificates required for the MCP Biscuit Security PoC.
# Safe to run repeatedly: skips generation if all certificates exist and are
# unexpired, unless --force is passed.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

FORCE=false
if [[ "${1:-}" == "--force" || "${1:-}" == "-f" ]]; then
    FORCE=true
fi

REQUIRED_CERTS=(
    "ca-cert.pem"
    "server-cert.pem"
    "claude-client-cert.pem"
    "unauthorized-hacker-cert.pem"
    "hipaa-server-cert.pem"
    "rogue-client-cert.pem"
)

REQUIRED_KEYS=(
    "ca-key.pem"
    "server-key.pem"
    "claude-client-key.pem"
    "unauthorized-hacker-key.pem"
    "hipaa-server-key.pem"
    "rogue-client-key.pem"
)

certs_valid() {
    for f in "${REQUIRED_CERTS[@]}" "${REQUIRED_KEYS[@]}"; do
        [[ -f "$f" ]] || return 1
    done
    for cert in "${REQUIRED_CERTS[@]}"; do
        openssl x509 -checkend 0 -noout -in "$cert" >/dev/null 2>&1 || return 1
    done
    return 0
}

if [[ "$FORCE" == "false" ]] && certs_valid; then
    echo "✅ All mTLS certificates exist and are valid (use --force to regenerate)."
    exit 0
fi

echo "🔐 Generating mTLS certificates in $SCRIPT_DIR..."

# Existing keys are chmod 400; make writable before removing
for f in "${REQUIRED_CERTS[@]}" "${REQUIRED_KEYS[@]}" ca-cert.srl; do
    if [[ -e "$f" ]]; then
        chmod +w "$f" 2>/dev/null || true
        rm -f "$f"
    fi
done

./create-ca.sh
./create-server-cert.sh
./create-client-cert.sh claude-client
./create-client-cert.sh unauthorized-hacker
./create-client-cert.sh hipaa-server

echo "Creating self-signed untrusted certificate for: rogue-client"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout rogue-client-key.pem \
    -out rogue-client-cert.pem \
    -days 365 \
    -subj "/C=US/ST=Demo/L=Demo/O=Rogue-Client/CN=rogue-client" 2>/dev/null
chmod 400 rogue-client-key.pem
chmod 444 rogue-client-cert.pem

echo "✅ All mTLS certificates generated successfully."
