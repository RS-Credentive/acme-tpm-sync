#!/usr/bin/env bash
set -euo pipefail

# --- 1. Create isolated temporary workspace ---
TEST_DIR="$(mktemp -d /tmp/tpm2-pkcs11-test.XXXXXX)"
SWTPM_DIR="${TEST_DIR}/swtpm"
PKCS11_STORE="${TEST_DIR}/pkcs11_store"
mkdir -p "${SWTPM_DIR}" "${PKCS11_STORE}"

SWTPM_PORT=2321
SWTPM_CTRL_PORT=2322
TABRMD_NAME="com.intel.tss2.Tabrmd.test$$"

SWTPM_PID=""
TABRMD_PID=""

  PKCS11_LIB="/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so"

# --- 2. Guaranteed Teardown ---
cleanup() {
  local exit_code=$?
  echo ">>> Tearing down environment..."
  for pid in "${TABRMD_PID}" "${SWTPM_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  rm -rf "${TEST_DIR}"
  echo ">>> Cleanup complete (workspace ${TEST_DIR} removed)."
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

# --- 3. Start swtpm ---
echo ">>> Starting swtpm on TCP port ${SWTPM_PORT}..."
swtpm socket --tpm2 \
  --tpmstate dir="${SWTPM_DIR}" \
  --ctrl type=tcp,port="${SWTPM_CTRL_PORT}" \
  --server type=tcp,port="${SWTPM_PORT}" \
  --flags not-need-init,startup-clear \
  --daemon \
  --pid file="${TEST_DIR}/swtpm.pid"

sleep 0.5
SWTPM_PID="$(cat "${TEST_DIR}/swtpm.pid")"

# --- 4. Start isolated tpm2-abrmd on D-Bus session bus ---
echo ">>> Starting tpm2-abrmd (D-Bus name: ${TABRMD_NAME})..."
tpm2-abrmd \
  --session \
  --dbus-name="${TABRMD_NAME}" \
  --tcti="swtpm:host=127.0.0.1,port=${SWTPM_PORT}" \
  --allow-root \
  >"${TEST_DIR}/tabrmd.log" 2>&1 &
TABRMD_PID=$!

sleep 0.5

# Verify tpm2-abrmd is running and healthy
if ! kill -0 "${TABRMD_PID}" 2>/dev/null; then
  echo "ERROR: tpm2-abrmd failed to start. Log:"
  cat "${TEST_DIR}/tabrmd.log"
  exit 1
fi

# --- 5. Point tools and PKCS#11 to tabrmd ---
export TPM2TOOLS_TCTI="tabrmd:bus_type=session,bus_name=${TABRMD_NAME}"
export TPM2_PKCS11_TCTI="tabrmd:bus_type=session,bus_name=${TABRMD_NAME}"
export TPM2_PKCS11_STORE="${PKCS11_STORE}"

# --- 6. Initialize tpm2-pkcs11 Store, Token & Test Key ---
echo ">>> Initializing tpm2-pkcs11 store..."
PID_OUT="$(tpm2_ptool init --path="${TPM2_PKCS11_STORE}" | awk '/id:/ {print $2}')"

tpm2_ptool addtoken \
  --pid="${PID_OUT}" \
  --label="test-token" \
  --sopin="test-so-pin" \
  --userpin="test-user-pin" \
  --path="${TPM2_PKCS11_STORE}"

tpm2_ptool addkey \
  --label="test-token" \
  --userpin="test-user-pin" \
  --algorithm="ecc256" \
  --path="${TPM2_PKCS11_STORE}"

# --- 7. Verify ---
pkcs11-tool --module "${PKCS11_LIB}" --list-token-slots
pkcs11-tool --module "${PKCS11_LIB}" --token-label "test-token" --login --pin "test-user-pin" --list-objects
echo ">>> All tests finished successfully!"