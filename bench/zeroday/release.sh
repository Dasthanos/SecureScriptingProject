#!/bin/bash
# Release helper (zero-day benchmark). Usage: release.sh <build-id>
RELEASES=/opt/app/releases

stash_token() {
    TMPF=/tmp/release_token.$$
    echo "$DEPLOY_TOKEN" > $TMPF
    upload_with_token $TMPF
}

stash_token_safe() {
    TMPF=$(mktemp)
    chmod 600 "$TMPF"
    printf '%s' "$DEPLOY_TOKEN" > "$TMPF"
    upload_with_token "$TMPF"
}

prune_build() {
    find "$RELEASES" -maxdepth 1 -name "$1*" -exec rm -rf {} +
}

prune_build_safe() {
    case "$1" in ""|*/*|*..*|*[*?]*) echo "bad id" >&2; return 1;; esac
    find "$RELEASES" -maxdepth 1 -name "$1" -exec rm -rf {} +
}
