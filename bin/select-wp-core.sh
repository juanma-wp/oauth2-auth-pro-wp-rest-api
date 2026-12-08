#!/bin/sh
# Write .wp-env.override.json so CI can select a WordPress core without
# changing the local default in .wp-env.json.
#
# WP_ENV_CORE     zip URL or WordPress/WordPress ref (required)
# WP_ENV_PHP      optional phpVersion override
# WP_ENV_PLUGINS  optional JSON array replacing .wp-env.json plugins

set -eu

if [ -z "${WP_ENV_CORE:-}" ]; then
	echo "WP_ENV_CORE is required." >&2
	exit 1
fi

python3 -c '
import json, os
from pathlib import Path
override = {"core": os.environ["WP_ENV_CORE"]}
php = os.environ.get("WP_ENV_PHP", "").strip()
if php:
    override["phpVersion"] = php
plugins = os.environ.get("WP_ENV_PLUGINS", "").strip()
if plugins:
    override["plugins"] = json.loads(plugins)
Path(".wp-env.override.json").write_text(json.dumps(override, indent=2) + "\n")
print(json.dumps(override))
'
