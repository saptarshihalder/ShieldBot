#!/usr/bin/env bash
set -euo pipefail

expected='https://github.com/saptarshihalder/ShieldBot.git'
actual="$(git remote get-url origin)"
if [[ "$actual" != "$expected" ]]; then
    printf '%s\n' 'Set origin to the ShieldBot repository before pushing.' >&2
    exit 1
fi

git diff --exit-code
git diff --cached --exit-code
git push origin HEAD:refs/heads/main
