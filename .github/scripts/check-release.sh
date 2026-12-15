#!/usr/bin/env bash
# Stops a release if a blocked word appears in a file, a file name or a commit e-mail address.
# The words are base64-encoded, so this file does not contain them itself.
# Add a word:  printf 'word' | base64
set -euo pipefail

blocked=(cm9zc2xpZ2h0)

# CI checks out only the latest commit; the e-mail check needs the history (without file contents).
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  git fetch --quiet --unshallow --filter=blob:none origin
fi

failed=0
for code in "${blocked[@]}"; do
  word=$(printf '%s' "$code" | base64 -d)
  files=$(git grep -ilF -e "$word" HEAD -- | sed 's/^HEAD://' || true)
  names=$(git ls-tree -r --name-only HEAD | grep -iF -e "$word" || true)
  mails=$(git log --format='%h %ae %ce' HEAD | grep -iF -e "$word" | cut -d' ' -f1 || true)
  if [ -n "$files$names$mails" ]; then
    failed=1
    echo "::error::A blocked word was found. The release is stopped."
    [ -z "$files" ] || printf 'In the file:\n%s\n' "$files"
    [ -z "$names" ] || printf 'In the file name:\n%s\n' "$names"
    [ -z "$mails" ] || printf 'In the e-mail address of the commit:\n%s\n' "$mails"
  fi
done
[ "$failed" = 0 ] && echo "No blocked words found."
exit "$failed"
