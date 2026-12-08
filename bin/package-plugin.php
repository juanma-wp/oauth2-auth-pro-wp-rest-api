<?php
/**
 * Build a WordPress plugin zip from a directory and its .distignore.
 *
 * bin/build-plugin.sh runs this after `composer install --no-dev` so the
 * release archive and the CI package check are the same zip.
 *
 * Usage:
 *   php bin/package-plugin.php --dir <plugin-dir> --slug <slug> --out <file.zip>
 *
 * @package JM_JWTAuthPro
 */

if ( PHP_SAPI !== 'cli' ) {
	fwrite( STDERR, "package-plugin.php is a CLI script.\n" );
	exit( 1 );
}

$options = getopt( '', array( 'dir:', 'slug:', 'out:' ) );
foreach ( array( 'dir', 'slug', 'out' ) as $required ) {
	if ( empty( $options[ $required ] ) ) {
		fwrite( STDERR, "Missing --{$required}\n" );
		exit( 1 );
	}
}

$dir  = realpath( $options['dir'] );
$slug = $options['slug'];
$out  = $options['out'];

if ( false === $dir || ! is_dir( $dir ) ) {
	fwrite( STDERR, "Plugin directory not found.\n" );
	exit( 1 );
}

if ( ! class_exists( 'ZipArchive' ) ) {
	fwrite( STDERR, "PHP zip extension is required.\n" );
	exit( 1 );
}

$patterns = package_plugin_distignore( $dir . '/.distignore' );
$out_dir  = dirname( $out );
if ( ! is_dir( $out_dir ) && ! mkdir( $out_dir, 0755, true ) && ! is_dir( $out_dir ) ) {
	fwrite( STDERR, "Could not create " . $out_dir . "\n" );
	exit( 1 );
}
if ( is_file( $out ) ) {
	unlink( $out );
}

$zip = new ZipArchive();
if ( true !== $zip->open( $out, ZipArchive::CREATE ) ) {
	fwrite( STDERR, "Could not create {$out}\n" );
	exit( 1 );
}

$added = 0;
$iterator = new RecursiveIteratorIterator(
	new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS )
);
foreach ( $iterator as $file ) {
	if ( ! $file->isFile() ) {
		continue;
	}
	$full = $file->getPathname();
	$rel  = substr( $full, strlen( $dir ) + 1 );
	$rel  = str_replace( '\\', '/', $rel );
	if ( package_plugin_ignored( $rel, $patterns ) ) {
		continue;
	}
	$zip->addFile( $full, $slug . '/' . $rel );
	++$added;
}
$zip->close();

if ( 0 === $added ) {
	fwrite( STDERR, "Zip is empty.\n" );
	exit( 1 );
}

echo "Packaged {$added} files into {$out}\n";

/**
 * Read .distignore patterns.
 *
 * @param string $path Distignore path.
 * @return string[]
 */
function package_plugin_distignore( $path ) {
	if ( ! is_readable( $path ) ) {
		fwrite( STDERR, "Missing {$path}\n" );
		exit( 1 );
	}
	$patterns = array();
	foreach ( file( $path, FILE_IGNORE_NEW_LINES ) as $line ) {
		$line = trim( $line );
		if ( '' === $line || '#' === $line[0] ) {
			continue;
		}
		$patterns[] = $line;
	}
	return $patterns;
}

/**
 * Whether a relative path matches a distignore pattern.
 *
 * @param string   $rel      Path relative to the plugin root.
 * @param string[] $patterns Distignore patterns.
 * @return bool
 */
function package_plugin_ignored( $rel, $patterns ) {
	$rel = trim( str_replace( '\\', '/', $rel ), '/' );
	foreach ( $patterns as $raw ) {
		$anchored = '/' === $raw[0];
		$pat      = trim( $raw, '/' );
		if ( '' === $pat ) {
			continue;
		}
		$names = array( $rel );
		if ( ! $anchored ) {
			$parts = explode( '/', $rel );
			for ( $i = 1, $n = count( $parts ); $i < $n; $i++ ) {
				$names[] = implode( '/', array_slice( $parts, $i ) );
			}
		}
		foreach ( $names as $name ) {
			if ( $name === $pat || 0 === strpos( $name, $pat . '/' ) ) {
				return true;
			}
			$base = basename( $name );
			if ( fnmatch( $pat, $name ) || fnmatch( $pat, $base ) ) {
				return true;
			}
		}
	}
	return false;
}
