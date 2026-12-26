<?php
/**
 * Bearer tokens that are not this plugin's access tokens pass through.
 *
 * @package WP_REST_Auth_OAuth2
 */

use PHPUnit\Framework\TestCase;

if ( ! defined( 'WP_OAUTH2_SECRET' ) ) {
	define( 'WP_OAUTH2_SECRET', 'test-oauth2-secret-key-for-testing-only-never-use' );
}

if ( ! isset( $GLOBALS['wpdb'] ) ) {
	$GLOBALS['wpdb']         = new stdClass();
	$GLOBALS['wpdb']->prefix = 'wp_';
}

if ( ! function_exists( 'plugin_dir_path' ) ) {
	/**
	 * @param string $file File.
	 * @return string
	 */
	function plugin_dir_path( $file ) {
		return dirname( $file ) . '/';
	}
}

if ( ! function_exists( 'plugin_dir_url' ) ) {
	/**
	 * @param string $file File.
	 * @return string
	 */
	function plugin_dir_url( $file ) {
		return 'http://example.test/';
	}
}

if ( ! function_exists( 'register_activation_hook' ) ) {
	/**
	 * @param string   $file     File.
	 * @param callable $callback Callback.
	 * @return bool
	 */
	function register_activation_hook( $file, $callback ) {
		return true;
	}
}

if ( ! function_exists( 'register_deactivation_hook' ) ) {
	/**
	 * @param string   $file     File.
	 * @param callable $callback Callback.
	 * @return bool
	 */
	function register_deactivation_hook( $file, $callback ) {
		return true;
	}
}

if ( ! function_exists( 'is_admin' ) ) {
	/**
	 * @return bool
	 */
	function is_admin() {
		return false;
	}
}

if ( ! function_exists( 'get_option' ) ) {
	/**
	 * @param string $name    Option.
	 * @param mixed  $default Default.
	 * @return mixed
	 */
	function get_option( $name, $default = false ) {
		return $GLOBALS['oauth_options'][ $name ] ?? $default;
	}
}

if ( ! function_exists( 'get_transient' ) ) {
	/**
	 * @param string $key Key.
	 * @return mixed
	 */
	function get_transient( $key ) {
		return $GLOBALS['oauth_transients'][ $key ] ?? false;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	/**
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

if ( ! function_exists( 'get_user_by' ) ) {
	/**
	 * @param string $field Field.
	 * @param mixed  $value Value.
	 * @return object
	 */
	function get_user_by( $field, $value ) {
		$user     = new stdClass();
		$user->ID = (int) $value;
		return $user;
	}
}

if ( ! function_exists( 'wp_set_current_user' ) ) {
	/**
	 * @param int $user_id User ID.
	 * @return int
	 */
	function wp_set_current_user( $user_id ) {
		$GLOBALS['oauth_current_user_id'] = (int) $user_id;
		return (int) $user_id;
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	/**
	 * Minimal WP_Error.
	 */
	class WP_Error {
		/**
		 * @var string
		 */
		private $code;

		/**
		 * @var array
		 */
		private $data;

		/**
		 * @param string $code    Code.
		 * @param string $message Message.
		 * @param mixed  $data    Data.
		 */
		public function __construct( $code = '', $message = '', $data = array() ) {
			$this->code = (string) $code;
			$this->data = is_array( $data ) ? $data : array();
		}

		/**
		 * @return string
		 */
		public function get_error_code() {
			return $this->code;
		}

		/**
		 * @return array
		 */
		public function get_error_data() {
			return $this->data;
		}
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	/**
	 * @param mixed $thing Thing.
	 * @return bool
	 */
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}

/**
 * Foreign, expired, and valid OAuth bearer handling.
 */
class BearerPassthroughTest extends TestCase {

	/**
	 * Plugin instance.
	 *
	 * @var WP_REST_Auth_OAuth2
	 */
	private $plugin;

	/**
	 * Boot the plugin once the prefixed toolkit is installed.
	 */
	public static function setUpBeforeClass(): void {
		if ( ! class_exists( 'WP_REST_Auth_OAuth2' ) ) {
			require_once dirname( __DIR__, 2 ) . '/oauth2-auth-pro-wp-rest-api.php';
		}
	}

	/**
	 * Fresh plugin and empty token store.
	 */
	protected function setUp(): void {
		parent::setUp();
		$GLOBALS['oauth_transients']      = array();
		$GLOBALS['oauth_current_user_id'] = 0;
		unset( $_SERVER['HTTP_AUTHORIZATION'] );
		$this->plugin = new WP_REST_Auth_OAuth2();
		$this->plugin->init();
	}

	/**
	 * @return Auth_OAuth2
	 */
	private function auth(): Auth_OAuth2 {
		$property = new ReflectionProperty( WP_REST_Auth_OAuth2::class, 'auth_oauth2' );
		$property->setAccessible( true );
		$auth = $property->getValue( $this->plugin );
		$this->assertInstanceOf( Auth_OAuth2::class, $auth );
		return $auth;
	}

	/**
	 * A JWT-shaped token is not an OAuth access token.
	 */
	public function testForeignTokenPassesThrough(): void {
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer aaa.bbb.ccc';
		$this->assertNull( $this->plugin->maybe_auth_bearer( null ) );
		$this->assertSame( 0, $GLOBALS['oauth_current_user_id'] );
	}

	/**
	 * A prefixed token that is not stored is ours, and it is rejected.
	 */
	public function testOwnMissingTokenIsUnauthorized(): void {
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . Auth_OAuth2::ACCESS_TOKEN_PREFIX . 'expired';
		$result                        = $this->plugin->maybe_auth_bearer( null );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 401, $result->get_error_data()['status'] );
	}

	/**
	 * A token issued by this plugin sets the user.
	 */
	public function testOwnValidTokenAuthenticates(): void {
		$token = $this->auth()->issue_access_token( 9, 'coexist-client', array( 'read' ) );

		$this->assertSame( 0, strpos( $token, Auth_OAuth2::ACCESS_TOKEN_PREFIX ) );
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$this->assertTrue( $this->plugin->maybe_auth_bearer( null ) );
		$this->assertSame( 9, $GLOBALS['oauth_current_user_id'] );
	}

	/**
	 * An older unprefixed token still works while its transient exists.
	 */
	public function testLegacyUnprefixedTokenAuthenticates(): void {
		$token = wp_auth_oauth2_generate_token( 48 );
		set_transient(
			wp_auth_oauth2_transient_key( 'oauth2_token_', $token ),
			array(
				'user_id'   => 9,
				'scopes'    => array( 'read' ),
				'client_id' => 'legacy',
			),
			60
		);

		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$this->assertTrue( $this->plugin->maybe_auth_bearer( null ) );
		$this->assertSame( 9, $GLOBALS['oauth_current_user_id'] );
	}
}
