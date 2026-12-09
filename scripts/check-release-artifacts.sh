#!/usr/bin/env bash
# Fails if insecure test-only code is compiled into a release build of
# bonghwa-core (docs/PHASE1_DESIGN.md section 2, decision Q2).
#
# The insecure test verifier and signer must only exist under
# cfg(any(test, feature = "sim")). The check looks at compiled code, not at
# names: rustc records the names of cfg-stripped items in rlib metadata (for
# "item is gated behind feature" diagnostics), so a plain name search on the
# rlib also matches builds that do not contain the code. Two independent
# signals are used:
#   1. defined symbols (nm) whose path contains the test type names;
#   2. the fixed test secret string, which only appears in compiled code.
#
# Usage:
#   check-release-artifacts.sh                      check the release builds
#   check-release-artifacts.sh --extra-features F   same, with feature(s) F
#                                                   added to every build
#   check-release-artifacts.sh --self-test          positive control: run the
#       check with --extra-features sim (a build that deliberately includes
#       the test verifier) and succeed only if that check FAILS.
set -euo pipefail

cd "$(dirname "$0")/.."

FORBIDDEN_SYMBOL='InsecureTest(Verifier|Signer)'
SECRET_MARKER='bonghwa insecure test tag, public on purpose'
RLIB=target/release/libbonghwa_core.rlib

extra=""
case "${1:-}" in
    "") ;;
    --extra-features)
        extra=${2:?--extra-features needs a value}
        ;;
    --self-test)
        echo "self-test: running the check on a build that includes the test verifier"
        if "$0" --extra-features sim; then
            echo "FAIL: self-test: the check passed a build containing the test verifier; it is ineffective" >&2
            exit 1
        fi
        echo "ok: self-test: the check rejected a build containing the test verifier"
        exit 0
        ;;
    *)
        echo "usage: $0 [--extra-features F | --self-test]" >&2
        exit 2
        ;;
esac

command -v nm >/dev/null || { echo "FAIL: nm (binutils) is required" >&2; exit 1; }

check() {
    local label=$1 features=$2
    if [ -n "$extra" ]; then
        features="${features:+$features,}$extra"
        label="$label+$extra"
    fi
    rm -f "$RLIB"
    cargo build -p bonghwa-core --release --quiet ${features:+--features "$features"}
    if [ ! -f "$RLIB" ]; then
        echo "FAIL: $label: $RLIB was not produced" >&2
        exit 1
    fi
    local symbols
    symbols=$(nm --defined-only -C "$RLIB" 2>/dev/null || true)
    # Sanity: nm must see the crate's own code, or signal 1 proves nothing.
    if ! grep -q 'bonghwa_core::wire' <<<"$symbols"; then
        echo "FAIL: $label: nm found no bonghwa_core symbols; cannot check" >&2
        exit 1
    fi
    local bad=0
    if grep -q -E "$FORBIDDEN_SYMBOL" <<<"$symbols"; then
        echo "FAIL: $label release build defines symbols matching $FORBIDDEN_SYMBOL" >&2
        bad=1
    fi
    if grep -a -q -F "$SECRET_MARKER" "$RLIB"; then
        echo "FAIL: $label release build contains the insecure test secret" >&2
        bad=1
    fi
    if [ "$bad" -ne 0 ]; then
        exit 1
    fi
    echo "ok: $label release build is free of test-only verifier/signer code"
}

check "default" ""
check "unauthenticated" "unauthenticated"
