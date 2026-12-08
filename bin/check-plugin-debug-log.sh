#!/bin/sh
# Fail when debug.log shows a PHP deprecation, notice, or warning whose
# stack mentions this plugin. Core-only noise is ignored.

set -eu

slug="${1:?plugin directory slug}"
log=$(mktemp)
trap 'rm -f "$log"' EXIT

if ! npx wp-env run tests-cli cat /var/www/html/wp-content/debug.log >"$log" 2>/dev/null; then
	echo "debug.log is absent."
	exit 0
fi

matches=$(grep -E 'PHP (Deprecated|Notice|Warning|Fatal error)' "$log" | grep -F "plugins/${slug}/" || true)
if [ -n "$matches" ]; then
	printf '%s\n' "$matches"
	echo "Plugin triggered PHP deprecations or notices."
	exit 1
fi

echo "No plugin deprecations or notices in debug.log."
