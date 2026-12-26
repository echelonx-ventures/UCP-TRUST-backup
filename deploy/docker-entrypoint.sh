#!/bin/sh
# Starts the server. For the development HSM (image built with INSTALL_SOFTHSM=true) it first initializes the
# SoftHSM token named by UCP_PKCS11_TOKEN if the token directory is empty. Real deployments use a network HSM or
# cloud KMS through its PKCS#11 module and skip this.
set -eu
if [ -n "${SOFTHSM2_CONF:-}" ] && command -v softhsm2-util >/dev/null 2>&1; then
  if [ ! -f "$SOFTHSM2_CONF" ]; then
    printf 'directories.tokendir = /var/lib/ucp-hsm/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' > "$SOFTHSM2_CONF"
  fi
  if ! softhsm2-util --show-slots 2>/dev/null | grep -q "Label:.*${UCP_PKCS11_TOKEN:-ucp}"; then
    softhsm2-util --init-token --free --label "${UCP_PKCS11_TOKEN:-ucp}" --so-pin "${UCP_PKCS11_SO_PIN:?set UCP_PKCS11_SO_PIN}" \
      --pin "${UCP_PKCS11_PIN:?set UCP_PKCS11_PIN}" >/dev/null
  fi
fi
exec python /app/modules/serve.py "$@"
