#!/usr/bin/env bash
# Dumps the whole project (source + build files, minus build artifacts and
# local tooling state) into a single Markdown file for easy sharing/review.
set -euo pipefail

cd "$(dirname "$0")/.."

OUT="CODE_DUMP.md"

lang_for() {
    case "$1" in
        *.cpp|*.cc) echo cpp ;;
        *.hpp|*.h) echo cpp ;;
        CMakeLists.txt|*.cmake) echo cmake ;;
        *.json) echo json ;;
        *.md) echo markdown ;;
        *.sh) echo bash ;;
        *) echo "" ;;
    esac
}

list_files() {
    find . \
        \( -path ./.git -o -path ./build -o -path ./.claude -o -name "$OUT" \) -prune -o \
        -type f -print \
        | sed 's|^\./||' \
        | sort
}

{
    echo "# Rootless — Code Dump"
    echo
    echo "Decentralized, anonymous, fully encrypted C++20 chat client. No"
    echo "central server, no accounts, no history — messages exist only in the"
    echo "RAM of the machines in a conversation. Identity and session keys are"
    echo "generated on-device and never leave it. The handshake is a hybrid of"
    echo "classical (X25519) and post-quantum (ML-KEM-1024) key agreement so"
    echo "recorded traffic resists future \"harvest now, decrypt later\""
    echo "decryption; each message then goes through a Signal-style Double"
    echo "Ratchet, cascade-encrypted with two independently-keyed ciphers and"
    echo "padded to a fixed size bucket to blind traffic analysis. Transport is"
    echo "Tor onion services (each peer is its own onion service — no central"
    echo "server to subpoena). See \`CLAUDE.md\` in the full repo for the"
    echo "complete architecture, threat model, and known gaps."
    echo
    echo "## File structure"
    echo
    echo '```'
    list_files
    echo '```'
    echo
    echo "## Source"

    list_files | while IFS= read -r rel; do
        lang="$(lang_for "$rel")"
        echo
        echo "### \`$rel\`"
        echo
        echo "\`\`\`${lang}"
        cat "$rel"
        echo '```'
    done
} > "$OUT"

echo "Wrote $OUT"
