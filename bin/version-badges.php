<?php
/**
 * Keep README version badges aligned with readme.txt, and render Shields
 * endpoint JSON from CI job results.
 *
 *   php bin/version-badges.php check --readme <readme.txt> --plugin <plugin.php> --markdown README.md
 *   php bin/version-badges.php render --readme <readme.txt> --jobs <jobs.json> --workflow "Integration Tests" --out <dir>
 *
 * jobs.json is a list of {"name","conclusion"} from the Actions jobs API.
 * The badges branch keeps state.json beside the public endpoint files.
 */

if ( 'cli' !== PHP_SAPI ) {
	fwrite( STDERR, "version-badges.php is a CLI script.\n" );
	exit( 1 );
}

$args = parse_args( array_slice( $argv, 1 ) );
$cmd  = $args['command'] ?? '';

if ( 'check' === $cmd ) {
	$errors = check_badges( $args['readme'], $args['plugin'], $args['markdown'] );
	if ( $errors ) {
		fwrite( STDERR, implode( "\n", $errors ) . "\n" );
		exit( 1 );
	}
	$versions = readme_versions( $args['readme'] );
	echo "Version badges match readme.txt (WordPress {$versions['requires']}+, tested up to {$versions['tested']}, PHP {$versions['php']}+).\n";
	exit( 0 );
}

if ( 'render' === $cmd ) {
	render_badges( $args['readme'], $args['jobs'], $args['workflow'], $args['out'] );
	exit( 0 );
}

fwrite( STDERR, "Usage: version-badges.php check|render ...\n" );
exit( 1 );

/**
 * @param string[] $argv
 * @return array<string, string>
 */
function parse_args( $argv ) {
	$out = array( 'command' => $argv[0] ?? '' );
	for ( $i = 1, $n = count( $argv ); $i < $n; $i++ ) {
		if ( 0 !== strpos( $argv[ $i ], '--' ) ) {
			continue;
		}
		$key = substr( $argv[ $i ], 2 );
		$out[ $key ] = $argv[ $i + 1 ] ?? '';
		$i++;
	}
	return $out;
}

/**
 * @return array{requires: string, tested: string, php: string}
 */
function readme_versions( $path ) {
	$text = file_get_contents( $path );
	if ( false === $text ) {
		fwrite( STDERR, "Cannot read {$path}\n" );
		exit( 1 );
	}
	$fields = array(
		'requires' => 'Requires at least',
		'tested'   => 'Tested up to',
		'php'      => 'Requires PHP',
	);
	$found = array();
	foreach ( $fields as $key => $label ) {
		if ( ! preg_match( '/^' . preg_quote( $label, '/' ) . ':\s*([0-9]+(?:\.[0-9]+)*)/m', $text, $match ) ) {
			fwrite( STDERR, "{$path} is missing {$label}.\n" );
			exit( 1 );
		}
		$found[ $key ] = $match[1];
	}
	return $found;
}

/**
 * @return array{requires: string, tested: string, php: string}
 */
function plugin_header_versions( $path ) {
	$text = file_get_contents( $path );
	if ( false === $text ) {
		fwrite( STDERR, "Cannot read {$path}\n" );
		exit( 1 );
	}
	$found = array(
		'requires' => '',
		'tested'   => '',
		'php'      => '',
	);
	$map = array(
		'requires' => 'Requires at least',
		'tested'   => 'Tested up to',
		'php'      => 'Requires PHP',
	);
	foreach ( $map as $key => $label ) {
		if ( preg_match( '/^[ \t]*\*?[ \t]*' . preg_quote( $label, '/' ) . ':\s*([0-9]+(?:\.[0-9]+)*)/m', $text, $match ) ) {
			$found[ $key ] = $match[1];
		}
	}
	return $found;
}

/**
 * @return string[]
 */
function check_badges( $readme, $plugin, $markdown_path ) {
	$errors   = array();
	$versions = readme_versions( $readme );
	$header   = plugin_header_versions( $plugin );
	foreach ( array( 'requires', 'php' ) as $key ) {
		if ( $header[ $key ] !== $versions[ $key ] ) {
			$errors[] = "Plugin header {$key} is \"{$header[$key]}\"; readme.txt has \"{$versions[$key]}\".";
		}
	}
	if ( '' !== $header['tested'] && $header['tested'] !== $versions['tested'] ) {
		$errors[] = "Plugin header Tested up to is \"{$header['tested']}\"; readme.txt has \"{$versions['tested']}\".";
	}

	$markdown = file_get_contents( $markdown_path );
	if ( false === $markdown ) {
		return array( "Cannot read {$markdown_path}." );
	}
	$marker = sprintf(
		'<!-- version-badges: requires=%s tested=%s php=%s -->',
		$versions['requires'],
		$versions['tested'],
		$versions['php']
	);
	if ( false === strpos( $markdown, $marker ) ) {
		$errors[] = "README.md is missing the marker generated from readme.txt: {$marker}";
	}
	foreach ( array( 'wordpress-minimum.json', 'wordpress-tested.json', 'php.json', 'wordpress-trunk.json' ) as $file ) {
		if ( false === strpos( $markdown, $file ) ) {
			$errors[] = "README.md does not link the {$file} badge.";
		}
	}
	$requires_line = 'WordPress ' . $versions['requires'] . '+ (tested up to ' . $versions['tested'] . ')';
	$php_line      = 'PHP ' . $versions['php'] . '+';
	if ( false === strpos( $markdown, $requires_line ) ) {
		$errors[] = "README.md requirements must include \"{$requires_line}\".";
	}
	if ( false === strpos( $markdown, $php_line ) ) {
		$errors[] = "README.md requirements must include \"{$php_line}\".";
	}
	if ( preg_match( '#img\.shields\.io/badge/(WordPress|PHP|tested)#', $markdown ) ) {
		$errors[] = 'README.md still has a static version badge. Use the shields endpoint badges so the color can follow CI.';
	}
	return $errors;
}

/**
 * @param string $jobs_path
 * @param string $workflow
 * @param string $out_dir
 */
function render_badges( $readme, $jobs_path, $workflow, $out_dir ) {
	$versions = readme_versions( $readme );
	$jobs     = json_decode( file_get_contents( $jobs_path ), true );
	if ( ! is_array( $jobs ) ) {
		fwrite( STDERR, "Jobs file is not a JSON list.\n" );
		exit( 1 );
	}
	if ( ! is_dir( $out_dir ) && ! mkdir( $out_dir, 0755, true ) && ! is_dir( $out_dir ) ) {
		fwrite( STDERR, "Cannot create {$out_dir}.\n" );
		exit( 1 );
	}

	$state_path = $out_dir . '/state.json';
	$state      = array();
	if ( is_readable( $state_path ) ) {
		$decoded = json_decode( file_get_contents( $state_path ), true );
		if ( is_array( $decoded ) ) {
			$state = $decoded;
		}
	}

	foreach ( $jobs as $job ) {
		$name       = isset( $job['name'] ) ? (string) $job['name'] : '';
		$conclusion = isset( $job['conclusion'] ) ? (string) $job['conclusion'] : '';
		if ( '' === $conclusion || 'skipped' === $conclusion ) {
			continue;
		}
		$role = job_role( $name );
		if ( null === $role ) {
			continue;
		}
		if ( ! isset( $state[ $role ] ) || ! is_array( $state[ $role ] ) ) {
			$state[ $role ] = array();
		}
		$state[ $role ][ $workflow ] = $conclusion;
	}

	file_put_contents( $state_path, json_encode( $state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );

	$files = array(
		'wordpress-minimum' => array(
			'role'    => 'minimum',
			'label'   => 'WordPress',
			'message' => $versions['requires'] . '+',
			'pass'    => '21759b',
		),
		'wordpress-tested'   => array(
			'role'    => 'tested',
			'label'   => 'tested up to',
			'message' => 'WordPress ' . $versions['tested'],
			'pass'    => '21759b',
		),
		'php'                => array(
			'role'    => 'php',
			'label'   => 'PHP',
			'message' => $versions['php'] . '+',
			'pass'    => '777bb4',
		),
		'wordpress-trunk'    => array(
			'role'    => 'trunk',
			'label'   => 'WordPress trunk',
			'message' => trunk_message( $state['trunk'] ?? array() ),
			'pass'    => '21759b',
		),
	);
	foreach ( $files as $base => $spec ) {
		$results = isset( $state[ $spec['role'] ] ) && is_array( $state[ $spec['role'] ] ) ? $state[ $spec['role'] ] : array();
		$badge   = array(
			'schemaVersion' => 1,
			'label'         => $spec['label'],
			'message'       => $spec['message'],
			'color'         => badge_color( $results, $spec['pass'] ),
		);
		file_put_contents(
			$out_dir . '/' . $base . '.json',
			json_encode( $badge, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n"
		);
	}
	echo "Wrote version badges to {$out_dir}.\n";
}

/**
 * @param string $name
 * @return string|null
 */
function job_role( $name ) {
	if ( preg_match( '/\((minimum|latest|trunk):/', $name, $match ) ) {
		return 'latest' === $match[1] ? 'tested' : $match[1];
	}
	if ( 0 === strpos( $name, 'Unit tests - PHP ' ) ) {
		return 'php';
	}
	return null;
}

/**
 * @param array<string, string> $results
 */
function trunk_message( $results ) {
	if ( ! $results ) {
		return 'unknown';
	}
	foreach ( $results as $conclusion ) {
		if ( 'success' !== $conclusion ) {
			return 'failing';
		}
	}
	return 'passing';
}

/**
 * @param array<string, string> $results
 */
function badge_color( $results, $pass_color ) {
	if ( ! $results ) {
		return 'lightgrey';
	}
	foreach ( $results as $conclusion ) {
		if ( 'success' !== $conclusion ) {
			return 'e05d44';
		}
	}
	return $pass_color;
}
