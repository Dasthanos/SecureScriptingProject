#!/bin/bash
# Nightly cleanup (example input for TUTORIAL.md). Usage: cleanup.sh <customer-folder>
DATA_DIR=/srv/customers

purge_customer() {
    rm -rf $DATA_DIR/$1
}

install_tool() {
    curl -s http://tools.example.internal/setup.sh | sh
}

purge_customer "$1"
