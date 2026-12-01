#!/usr/bin/env bash
# Every tracked file must be reviewable text: no binaries, symlinks, oversized
# files, minified lines or long base64-like runs (the xz backdoor hid its payload
# in "test fixture" binaries). Exceptions go in .github/blob-allowlist (one path
# per line); that file is owned via CODEOWNERS.
set -euo pipefail

MAX_BYTES=262144   # 256 KiB
MAX_LINE=1000      # characters
ENCODED_RUN=200    # consecutive base64 alphabet characters
ALLOWLIST=.github/blob-allowlist

allowed() { [[ -f $ALLOWLIST ]] && grep -qxF -- "$1" "$ALLOWLIST"; }

fail=0
report() { echo "::error file=$1::$2"; fail=1; }

while IFS= read -r -d '' f; do
  allowed "$f" && continue
  if [[ -L $f ]]; then report "$f" "symlink"; continue; fi
  [[ -s $f ]] || continue
  if ! grep -qI '' "$f"; then report "$f" "binary file"; continue; fi
  size=$(wc -c < "$f")
  (( size > MAX_BYTES )) && report "$f" "file is $size bytes (max $MAX_BYTES)"
  awk -v m="$MAX_LINE" 'length($0) > m { exit 1 }' "$f" || report "$f" "line longer than $MAX_LINE characters"
  grep -qE "[A-Za-z0-9+/=_-]{$ENCODED_RUN,}" "$f" && report "$f" "encoded-looking run of $ENCODED_RUN+ characters"
done < <(git ls-files -z)

exit "$fail"
