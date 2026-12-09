#!/usr/bin/env bash
# Fails if insecure test-only code is compiled into a release build of
# bonghwa-core (docs/PHASE1_DESIGN.md section 2, decision Q2).
#
# InsecureTestVerifier and InsecureTestSigner must only exist under
# cfg(any(test, feature = "sim")). Item names are recorded in the rlib
# metadata, so a plain byte search on the rlib detects them.
set -euo pipefail

cd "$(dirname "$0")/.."

FORBIDDEN='InsecureTest(Verifier|Signer)'
RLIB=target/release/libbonghwa_core.rlib

check() {
    local label=$1
    shift
    cargo build -p bonghwa-core --release --quiet "$@"
    if grep -a -q -E "$FORBIDDEN" "$RLIB"; then
        echo "FAIL: $label release build contains $FORBIDDEN" >&2
        exit 1
    fi
    echo "ok: $label release build is free of test-only verifier/signer"
}

check "default"
check "unauthenticated" --features unauthenticated

# Positive control: once the test verifier exists, the sim build must contain
# it, otherwise the search above proves nothing.
if grep -rq -E "struct $FORBIDDEN" core/src; then
    cargo build -p bonghwa-core --release --quiet --features sim
    if ! grep -a -q -E "$FORBIDDEN" "$RLIB"; then
        echo "FAIL: positive control: sim build does not contain $FORBIDDEN; the check is ineffective" >&2
        exit 1
    fi
    echo "ok: positive control (sim build contains the test verifier)"
else
    echo "note: test verifier not defined yet; positive control skipped"
fi
