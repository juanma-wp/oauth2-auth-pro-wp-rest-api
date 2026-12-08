<?php
/**
 * Assert a release zip ships the prefixed toolkit and nothing that undoes it.
 *
 * Usage:
 *   php bin/assert-dist-zip.php --zip <file.zip> --lock <composer.lock> --prefix 'JuanmaJwtAuthPro\Vendor\'
 *
 * @package JM_JWTAuthPro
 */

if ( PHP_SAPI !== 'cli' ) {
	fwrite( STDERR, "assert-dist-zip.php is a CLI script.\n" );
	exit( 1 );
}

$options = getopt( '', array( 'zip:', 'lock:', 'prefix:' ) );
foreach ( array( 'zip', 'lock', 'prefix' ) as $required ) {
	if ( empty( $options[ $required ] ) ) {
		fwrite( STDERR, "Missing --{$required}\n" );
		exit( 1 );
	}
}

$failures = array();
$zip_path = $options['zip'];
$prefix   = $options['prefix'];

$lock = json_decode( file_get_contents( $options['lock'] ), true );
$locked   = null;
$expected = '';
foreach ( $lock['packages'] ?? array() as $package ) {
	if ( 'wp-rest-auth/auth-toolkit' === ( $package['name'] ?? '' ) ) {
		$locked = $package;
		break;
	}
}
if ( null === $locked ) {
	$failures[] = 'composer.lock does not contain wp-rest-auth/auth-toolkit.';
} else {
	$locked_version = (string) ( $locked['version'] ?? '' );
	$alias          = '';
	foreach ( $lock['aliases'] ?? array() as $entry ) {
		if ( ! is_array( $entry ) ) {
			continue;
		}
		if ( 'wp-rest-auth/auth-toolkit' === ( $entry['package'] ?? '' ) && $locked_version === ( $entry['version'] ?? '' ) ) {
			$alias = (string) ( $entry['alias'] ?? '' );
			break;
		}
	}
	$is_release = in_array( $locked_version, array( '1.3.0', 'v1.3.0' ), true );
	$is_branch  = 0 === strpos( $locked_version, 'dev-' ) && '1.3.0' === $alias;
	if ( $is_release || $is_branch ) {
		// installed.json records the lock version. A dev branch aliased as 1.3.0 stays dev-* there.
		$expected = $locked_version;
	} else {
		$failures[] = 'composer.lock toolkit version is ' . ( '' !== $locked_version ? $locked_version : 'missing' ) . ', expected v1.3.0 or a dev branch aliased as 1.3.0.';
	}
}

$zip = new ZipArchive();
if ( true !== $zip->open( $zip_path ) ) {
	fwrite( STDERR, "Could not open {$zip_path}\n" );
	exit( 1 );
}

$names            = array();
$saw_prefixed     = false;
$saw_manager      = false;
$installed_match  = false;
for ( $i = 0; $i < $zip->numFiles; $i++ ) {
	$name = str_replace( '\\', '/', $zip->getNameIndex( $i ) );
	$names[] = $name;

	if ( false !== strpos( $name, '/vendor/' ) ) {
		$failures[] = "Unprefixed vendor tree shipped: {$name}";
	}
	if ( 'strauss.phar' === basename( $name ) || 'autoload_aliases.php' === basename( $name ) ) {
		$failures[] = "Release file must not ship: {$name}";
	}
	foreach ( array( 'phpunit', 'phpstan', 'squizlabs', 'wp-coding-standards', 'dealerdirect', 'yoast' ) as $dev ) {
		if ( in_array( $dev, explode( '/', $name ), true ) ) {
			$failures[] = "Dev dependency shipped: {$name}";
		}
	}

	if ( false !== strpos( $name, 'vendor-prefixed/autoload.php' ) ) {
		$saw_prefixed = true;
	}
	if ( false !== strpos( $name, 'vendor-prefixed/wp-rest-auth/auth-toolkit/src/Token/RefreshTokenManager.php' ) ) {
		$saw_manager = true;
		$source      = $zip->getFromIndex( $i );
		$wanted      = 'namespace ' . $prefix . 'WPRestAuth\\AuthToolkit\\Token';
		if ( false === strpos( $source, $wanted ) ) {
			$failures[] = 'RefreshTokenManager.php is not in the prefixed namespace.';
		}
	}
	if ( '.php' === substr( $name, -4 ) ) {
		$source = $zip->getFromIndex( $i );
		if ( preg_match( '/^\s*(namespace|use)\s+WPRestAuth\\\\AuthToolkit\\\\/m', $source ) ) {
			$failures[] = "Unprefixed toolkit class file shipped: {$name}";
		}
	}
	if ( 'installed.json' === basename( $name ) && false !== strpos( $name, 'vendor-prefixed/' ) ) {
		$installed = json_decode( $zip->getFromIndex( $i ), true );
		$packages  = isset( $installed['packages'] ) ? $installed['packages'] : $installed;
		foreach ( (array) $packages as $package ) {
			if ( ! is_array( $package ) || 'wp-rest-auth/auth-toolkit' !== ( $package['name'] ?? '' ) ) {
				continue;
			}
			$installed_match = true;
			$installed_version = (string) ( $package['version'] ?? '' );
			if ( '' === $expected || $expected !== $installed_version ) {
				$wanted      = '' !== $expected ? $expected : 'v1.3.0 or a dev branch aliased as 1.3.0';
				$failures[] = 'Installed toolkit version is ' . ( '' !== $installed_version ? $installed_version : 'missing' ) . ", expected {$wanted}.";
			}
			$reference  = $package['dist']['reference'] ?? ( $package['source']['reference'] ?? '' );
			$locked_ref = '';
			if ( is_array( $locked ) ) {
				$locked_ref = $locked['dist']['reference'] ?? ( $locked['source']['reference'] ?? '' );
			}
			if ( '' === $reference || $reference !== $locked_ref ) {
				$failures[] = 'Installed toolkit commit does not match composer.lock.';
			}
		}
	}
}
$zip->close();

if ( ! $saw_prefixed ) {
	$failures[] = 'vendor-prefixed/autoload.php is missing from the zip.';
}
if ( ! $saw_manager ) {
	$failures[] = 'Prefixed RefreshTokenManager.php is missing from the zip.';
}
if ( ! $installed_match ) {
	$failures[] = 'vendor-prefixed/composer/installed.json does not record wp-rest-auth/auth-toolkit.';
}

if ( $failures ) {
	fwrite( STDERR, "Package check failed:\n- " . implode( "\n- ", $failures ) . "\n" );
	exit( 1 );
}

echo 'Package check passed (' . count( $names ) . " files, toolkit {$expected}).\n";
