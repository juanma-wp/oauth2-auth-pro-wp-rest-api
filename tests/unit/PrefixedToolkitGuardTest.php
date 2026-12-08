<?php
/**
 * Missing prefixed autoload must not fatal the plugin.
 *
 * @package WP_REST_Auth_OAuth2
 */

use PHPUnit\Framework\TestCase;

/**
 * The plugin stays inert and shows an admin notice without the Strauss build.
 */
class PrefixedToolkitGuardTest extends TestCase {

	/**
	 * A copy of the plugin file with no vendor-prefixed directory does not boot.
	 */
	public function testMissingPrefixedAutoloadShowsNoticeAndStaysInert(): void {
		$root = dirname( __DIR__, 2 );
		$dir  = sys_get_temp_dir() . '/oauth2-missing-' . uniqid( '', true );
		mkdir( $dir );
		mkdir( $dir . '/includes' );
		copy( $root . '/oauth2-auth-pro-wp-rest-api.php', $dir . '/oauth2-auth-pro-wp-rest-api.php' );
		copy( $root . '/includes/class-oauth2-prefixed-toolkit.php', $dir . '/includes/class-oauth2-prefixed-toolkit.php' );

		$runner = $dir . '/run.php';
		file_put_contents(
			$runner,
			<<<'PHP'
<?php
define( 'ABSPATH', '/tmp/wp/' );
$GLOBALS['hooks'] = array();
function add_action( $tag, $callback, $priority = 10, $accepted_args = 1 ) {
	$GLOBALS['hooks'][ $tag ][] = $callback;
	return true;
}
function esc_html__( $text, $domain = 'default' ) {
	return $text;
}
$GLOBALS['constructed'] = false;
function register_activation_hook( $file, $callback ) {
	$GLOBALS['constructed'] = true;
	return true;
}
function register_deactivation_hook( $file, $callback ) {
	return true;
}
require $argv[1];
echo $GLOBALS['constructed'] ? "booted\n" : "inert\n";
if ( empty( $GLOBALS['hooks']['admin_notices'] ) ) {
	fwrite( STDERR, "no notice\n" );
	exit( 1 );
}
ob_start();
foreach ( $GLOBALS['hooks']['admin_notices'] as $callback ) {
	call_user_func( $callback );
}
$notice = ob_get_clean();
if ( false === strpos( $notice, 'vendor-prefixed/autoload.php' ) ) {
	fwrite( STDERR, "notice missing text\n" );
	exit( 1 );
}
echo "notice-ok\n";
PHP
		);

		$command = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $runner ) . ' ' . escapeshellarg( $dir . '/oauth2-auth-pro-wp-rest-api.php' );
		exec( $command . ' 2>&1', $output, $code );
		$text = implode( "\n", $output );

		$this->assertSame( 0, $code, $text );
		$this->assertStringContainsString( 'inert', $text );
		$this->assertStringContainsString( 'notice-ok', $text );
	}

	/**
	 * The loader reports success only when the prefixed autoload exists.
	 */
	public function testLoadPrefixedToolkitRejectsAnEmptyDirectory(): void {
		$this->load_plugin_file();

		$dir = sys_get_temp_dir() . '/oauth2-empty-' . uniqid( '', true );
		mkdir( $dir );

		$this->assertFalse( OAuth2_Prefixed_Toolkit::load( $dir ) );
		$this->assertTrue( OAuth2_Prefixed_Toolkit::load( dirname( __DIR__, 2 ) ) );
	}

	/**
	 * Load the plugin file once the few WordPress functions it calls exist.
	 */
	private function load_plugin_file(): void {
		if ( class_exists( 'OAuth2_Prefixed_Toolkit', false ) ) {
			return;
		}
		if ( ! function_exists( 'register_activation_hook' ) ) {
			/**
			 * @param string   $file     Plugin file.
			 * @param callable $callback Callback.
			 * @return true
			 */
			function register_activation_hook( $file, $callback ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
				return true;
			}
		}
		if ( ! function_exists( 'register_deactivation_hook' ) ) {
			/**
			 * @param string   $file     Plugin file.
			 * @param callable $callback Callback.
			 * @return true
			 */
			function register_deactivation_hook( $file, $callback ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
				return true;
			}
		}
		if ( ! function_exists( 'plugin_dir_path' ) ) {
			/**
			 * @param string $file File.
			 * @return string
			 */
			function plugin_dir_path( $file ) {
				return rtrim( dirname( $file ), '/\\' ) . '/';
			}
		}
		if ( ! function_exists( 'plugin_dir_url' ) ) {
			/**
			 * @param string $file File.
			 * @return string
			 */
			function plugin_dir_url( $file ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found
				return 'http://example.test/';
			}
		}
		require_once dirname( __DIR__, 2 ) . '/oauth2-auth-pro-wp-rest-api.php';
	}
}
