#!/usr/bin/env bash
# Reads the log of a Native AOT publish (dotnet publish with PublishAot=true and TrimmerSingleWarn=false) and fails
# when a trim or AOT warning (IL2xxx, IL3xxx) comes from AuthEndpoints code. A warning is AuthEndpoints' when:
#   - its location is a file under src/AuthEndpoints*/ (the analyzers, and ILC when it has the source), or
#   - the member it is reported in starts with "AuthEndpoints." (ILC; generated code and lambdas included).
# Warnings from other code (EF Core, OpenIddict.EntityFrameworkCore, framework generics) are listed by origin and do
# not fail: they are upstream (#409, out of scope).
#
# Usage: check-aot-warnings.sh <publish-log>
# Used by the aot job in .github/workflows/dotnet.yml. Tested by AotWarningsScriptTests.
set -euo pipefail

fail() {
  echo "::error::$1" >&2
  exit 1
}

[ "$#" -eq 1 ] || fail "usage: check-aot-warnings.sh <publish-log>"
log="$1"
[ -f "$log" ] || fail "publish log not found: $log"

# MSBuild prints each warning again in its summary and appends the project in brackets; drop both.
warnings="$(grep -E 'warning IL[23][0-9]{3}' "$log" | sed -E 's/ +\[[^]]*\]$//' | sort -u || true)"

ours="$(printf '%s\n' "$warnings" \
  | grep -E '(^|/)src/AuthEndpoints[^/]*/|warning IL[23][0-9]{3}: AuthEndpoints\.' || true)"
upstream="$(printf '%s\n' "$warnings" \
  | grep -vE '(^|/)src/AuthEndpoints[^/]*/|warning IL[23][0-9]{3}: AuthEndpoints\.' | grep . || true)"

count() {
  if [ -z "$1" ]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi
}

echo "Trim and AOT warnings: $(count "$ours") from AuthEndpoints, $(count "$upstream") upstream."
if [ -n "$upstream" ]; then
  echo "Upstream, by origin (not failed):"
  printf '%s\n' "$upstream" \
    | sed -E -e 's/.*warning (IL[0-9]+): ([A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)?)[^ ]*: .*/  \2 \1/; t' \
        -e 's/.*warning (IL[0-9]+): .*/  (analyzer) \1/' \
    | sort | uniq -c | sort -rn
fi

if [ -n "$ours" ]; then
  while IFS= read -r line; do
    echo "::error::$line"
  done <<< "$ours"
  fail "$(count "$ours") trim or AOT warning(s) from AuthEndpoints code. Fix them or annotate them (see #409)."
fi
