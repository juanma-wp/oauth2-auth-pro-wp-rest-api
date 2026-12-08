<?php
/**
 * Load the Strauss-prefixed toolkit or leave the plugin inactive.
 *
 * @package WP_REST_Auth_OAuth2
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Loads the Strauss build and explains when it is missing.
 */
class OAuth2_Prefixed_Toolkit {

	/**
	 * Load vendor-prefixed/autoload.php.
	 *
	 * @param string $plugin_dir Plugin directory.
	 * @return bool True when the prefixed autoload was loaded.
	 */
	public static function load( $plugin_dir ) {
		$autoload = rtrim( (string) $plugin_dir, '/\\' ) . '/vendor-prefixed/autoload.php';
		if ( is_readable( $autoload ) ) {
			require_once $autoload;
			return true;
		}
		return false;
	}

	/**
	 * Admin notice when the prefixed toolkit was not built.
	 *
	 * @return void
	 */
	public static function notice() {
		echo '<div class="notice notice-error"><p>';
		echo esc_html__( 'OAuth2 Auth Pro is inactive because vendor-prefixed/autoload.php is missing. Run composer install in the plugin directory.', 'oauth2-auth-pro-wp-rest-api' );
		echo '</p></div>';
	}
}
