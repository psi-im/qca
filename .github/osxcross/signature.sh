#!/usr/bin/env bash
verify_signature() {
    local binary=$1 verification status
    if verification=$(rcodesign verify "$binary"); then
        printf '%s\n' "$verification"
        return 0
    else
        status=$?
    fi
    printf '%s\n' "$verification"
    # rcodesign 0.29.0 deliberately creates an empty CMS blob when signing
    # ad-hoc, but its verifier tries to decode that blob as a CMS signature.
    # Accept ONLY the standalone known diagnostic; additional digest or
    # Mach-O errors (including multi-line output) must still fail.
    if [[ "$status" == 1 && ( "$verification" == "no cryptographic signature present" ||
          "$verification" == "CMS error: missing further values (at position 0)" ) ]]; then
        return 0
    fi
    echo "Signature verification failed for $binary" >&2
    return 1
}
