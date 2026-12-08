#!/bin/sh
# Build the WordPress.org zip for OAuth2 Auth Pro.
# Installs production dependencies from composer.lock, then packages the
# plugin directory with .distignore (the same rules wp dist-archive reads).

set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
PLUGIN_DIR="$ROOT"
SLUG=oauth2-auth-pro-wp-rest-api
OUT="$ROOT/build/${SLUG}.zip"

if [ -L "$PLUGIN_DIR/vendor/wp-rest-auth/auth-toolkit" ]; then
	rm -f "$PLUGIN_DIR/vendor/wp-rest-auth/auth-toolkit"
	echo "Removed toolkit symlink"
fi

if [ ! -f "$PLUGIN_DIR/composer.lock" ]; then
	echo "Error: composer.lock is missing. Refusing to resolve floating versions." >&2
	exit 1
fi

echo "==> Installing production dependencies from composer.lock..."
composer install --no-dev --prefer-dist --no-interaction --optimize-autoloader --working-dir="$PLUGIN_DIR"

echo "==> Creating distribution archive..."
mkdir -p "$ROOT/build"
rm -f "$OUT"
php "$ROOT/bin/package-plugin.php" --dir "$PLUGIN_DIR" --slug "$SLUG" --out "$OUT"
echo "ZIP=$OUT"
