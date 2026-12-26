<?php
/**
 * PHPUnit Bootstrap for Unit Tests
 *
 * This bootstrap file is designed for testing isolated PHP functions without WordPress
 * dependencies. It loads only the minimum required components to test core OAuth2 helper
 * functions and other standalone utilities.
 *
 * Unit tests using this bootstrap should focus on testing individual functions and
 * methods without relying on WordPress core functionality, database connections,
 * or complex integrations.
 *
 * @package WP_REST_Auth_OAuth2
 */

// Prefer the Strauss build so tests exercise the prefixed toolkit.
$oauth2_autoload_candidates = array(
	dirname( __DIR__ ) . '/vendor-prefixed/autoload.php',
	dirname( __DIR__ ) . '/vendor/autoload.php',
);
foreach ( $oauth2_autoload_candidates as $oauth2_autoload ) {
	if ( is_readable( $oauth2_autoload ) ) {
		require_once $oauth2_autoload;
		break;
	}
}

// Define minimal constants needed for helpers.php.
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', '/tmp/' );
}

if ( ! defined( 'WP_OAUTH2_SECRET' ) ) {
	define( 'WP_OAUTH2_SECRET', 'test-oauth2-secret-key-for-testing-only' );
}

// Mock only essential WordPress functions needed by helpers.php.
if ( ! function_exists( 'wp_json_encode' ) ) {
	/**
	 * Mock wp_json_encode function
	 *
	 * @param mixed $data    Variable to encode.
	 * @param int   $options Optional. Options to be passed to json_encode(). Default 0.
	 * @param int   $depth   Optional. Maximum depth. Default 512.
	 * @return string|false JSON string on success, false on failure.
	 */
	function wp_json_encode( $data, $options = 0, $depth = 512 ) {
		return json_encode( $data, $options, $depth );
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	/**
	 * Mock wp_parse_url function
	 *
	 * @param string $url       The URL to parse.
	 * @param int    $component Optional. Component to retrieve. Default -1.
	 * @return mixed Array or component value on success, false on failure.
	 */
	function wp_parse_url( $url, $component = -1 ) {
		return parse_url( $url, $component );
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	/**
	 * Mock sanitize_text_field function
	 *
	 * @param string $str String to sanitize.
	 * @return string Sanitized string.
	 */
	function sanitize_text_field( $str ) {
		return trim( strip_tags( $str ) );
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	/**
	 * Mock add_filter function
	 *
	 * @param string   $hook_name    The name of the filter.
	 * @param callable $callback     The callback function.
	 * @param int      $priority     Optional. Priority. Default 10.
	 * @param int      $accepted_args Optional. Number of arguments. Default 1.
	 * @return bool Always returns true.
	 */
	function add_filter( $hook_name, $callback, $priority = 10, $accepted_args = 1 ) {
		return true;
	}
}

if ( ! function_exists( 'add_action' ) ) {
	/**
	 * Mock add_action function
	 *
	 * @param string   $hook_name    The name of the action.
	 * @param callable $callback     The callback function.
	 * @param int      $priority     Optional. Priority. Default 10.
	 * @param int      $accepted_args Optional. Number of arguments. Default 1.
	 * @return bool Always returns true.
	 */
	function add_action( $hook_name, $callback, $priority = 10, $accepted_args = 1 ) {
		return true;
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	/**
	 * Mock apply_filters function
	 *
	 * @param string $hook_name The name of the filter.
	 * @param mixed  $value     The value to filter.
	 * @param mixed  ...$args   Additional arguments.
	 * @return mixed The filtered value.
	 */
	function apply_filters( $hook_name, $value, ...$args ) {
		return $value;
	}
}

if ( ! function_exists( 'sanitize_key' ) ) {
	/**
	 * Mock sanitize_key function.
	 *
	 * @param string $key Key to sanitize.
	 * @return string Sanitized key.
	 */
	function sanitize_key( $key ) {
		return preg_replace( '/[^a-z0-9_-]/', '', strtolower( (string) $key ) );
	}
}

if ( ! function_exists( 'sanitize_text_field' ) ) {
	/**
	 * Mock sanitize_text_field function.
	 *
	 * @param string $str String to sanitize.
	 * @return string Sanitized string.
	 */
	function sanitize_text_field( $str ) {
		return trim( strip_tags( (string) $str ) );
	}
}

if ( ! function_exists( 'wp_unslash' ) ) {
	/**
	 * Mock wp_unslash function.
	 *
	 * @param mixed $value Value.
	 * @return mixed Unslashed value.
	 */
	function wp_unslash( $value ) {
		return $value;
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	/**
	 * Minimal WP_Error for unit tests.
	 */
	class WP_Error {
		/**
		 * Error code.
		 *
		 * @var string
		 */
		private $code;

		/**
		 * Error message.
		 *
		 * @var string
		 */
		private $message;

		/**
		 * Error data.
		 *
		 * @var mixed
		 */
		private $data;

		/**
		 * Constructor.
		 *
		 * @param string $code    Code.
		 * @param string $message Message.
		 * @param mixed  $data    Data.
		 */
		public function __construct( $code = '', $message = '', $data = array() ) {
			$this->code    = (string) $code;
			$this->message = (string) $message;
			$this->data    = $data;
		}

		/**
		 * Get error code.
		 *
		 * @return string
		 */
		public function get_error_code() {
			return $this->code;
		}

		/**
		 * Get error message.
		 *
		 * @return string
		 */
		public function get_error_message() {
			return $this->message;
		}

		/**
		 * Get error data.
		 *
		 * @return mixed
		 */
		public function get_error_data() {
			return $this->data;
		}
	}
}

if ( ! class_exists( 'WP_REST_Response' ) ) {
	/**
	 * Minimal WP_REST_Response for unit tests.
	 */
	class WP_REST_Response {
		/**
		 * Response data.
		 *
		 * @var mixed
		 */
		private $data;

		/**
		 * Status code.
		 *
		 * @var int
		 */
		private $status;

		/**
		 * Constructor.
		 *
		 * @param mixed $data   Data.
		 * @param int   $status Status.
		 */
		public function __construct( $data = null, $status = 200 ) {
			$this->data   = $data;
			$this->status = (int) $status;
		}

		/**
		 * Get data.
		 *
		 * @return mixed
		 */
		public function get_data() {
			return $this->data;
		}

		/**
		 * Get status.
		 *
		 * @return int
		 */
		public function get_status() {
			return $this->status;
		}
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	/**
	 * Mock is_wp_error.
	 *
	 * @param mixed $thing Thing.
	 * @return bool
	 */
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}

if ( ! isset( $GLOBALS['oauth_transients'] ) ) {
	$GLOBALS['oauth_transients'] = array();
}

if ( ! function_exists( 'get_transient' ) ) {
	/**
	 * Mock get_transient.
	 *
	 * @param string $key Key.
	 * @return mixed
	 */
	function get_transient( $key ) {
		return $GLOBALS['oauth_transients'][ $key ] ?? false;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	/**
	 * Mock set_transient.
	 *
	 * @param string $key   Key.
	 * @param mixed  $value Value.
	 * @param int    $ttl   TTL.
	 * @return bool
	 */
	function set_transient( $key, $value, $ttl ) {
		$GLOBALS['oauth_transients'][ $key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'delete_transient' ) ) {
	/**
	 * Mock delete_transient.
	 *
	 * @param string $key Key.
	 * @return bool
	 */
	function delete_transient( $key ) {
		unset( $GLOBALS['oauth_transients'][ $key ] );
		return true;
	}
}

if ( ! isset( $GLOBALS['wpdb'] ) ) {
	$GLOBALS['wpdb']         = new stdClass();
	$GLOBALS['wpdb']->prefix = 'wp_';
}

if ( ! function_exists( 'wp_hash_password' ) ) {
	/**
	 * Mock wp_hash_password.
	 *
	 * @param string $password Password.
	 * @return string Hash.
	 */
	function wp_hash_password( $password ) {
		return password_hash( (string) $password, PASSWORD_DEFAULT );
	}
}

if ( ! function_exists( 'wp_check_password' ) ) {
	/**
	 * Mock wp_check_password.
	 *
	 * @param string $password Password.
	 * @param string $hash     Hash.
	 * @return bool
	 */
	function wp_check_password( $password, $hash ) {
		return password_verify( (string) $password, (string) $hash );
	}
}

if ( ! function_exists( 'do_action' ) ) {
	/**
	 * Mock do_action function
	 *
	 * @param string $hook_name The name of the action.
	 * @param mixed  ...$args   Additional arguments.
	 * @return void
	 */
	function do_action( $hook_name, ...$args ) {
		// Do nothing.
	}
}

// Load only the helpers.php file for basic function testing.
require_once dirname( __DIR__ ) . '/includes/helpers.php';

echo "WP REST Auth OAuth2 Unit Test environment loaded successfully!\n";
echo 'PHP version: ' . PHP_VERSION . "\n\n";
