<?php
/**
 * The OAuth plugin must call the 3-arg RefreshTokenManager constructor.
 *
 * @package WP_REST_Auth_OAuth2
 */

use PHPUnit\Framework\TestCase;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Token\RefreshTokenManager;

/**
 * Locks the toolkit constructor contract used by Auth_OAuth2.
 */
class RefreshTokenManagerCtorTest extends TestCase {

	/**
	 * Toolkit 1.0.1 dropped the cache group and cache TTL parameters.
	 */
	public function testToolkitConstructorTakesThreeArguments(): void {
		$method = new ReflectionMethod( RefreshTokenManager::class, '__construct' );

		$this->assertCount( 3, $method->getParameters() );
		$this->assertSame(
			array( 'table_name', 'secret', 'token_type' ),
			array_map(
				static function ( ReflectionParameter $parameter ) {
					return $parameter->getName();
				},
				$method->getParameters()
			)
		);
	}

	/**
	 * Auth_OAuth2 can be constructed against the 3-arg manager.
	 */
	public function testAuthOAuth2ConstructsRefreshTokenManager(): void {
		if ( ! defined( 'WP_OAUTH2_SECRET' ) ) {
			define( 'WP_OAUTH2_SECRET', 'test-oauth2-secret-key-for-testing-only-never-use' );
		}

		$wpdb         = new stdClass();
		$wpdb->prefix = 'wp_';
		$GLOBALS['wpdb'] = $wpdb;

		if ( ! class_exists( 'Auth_OAuth2' ) ) {
			require_once dirname( __DIR__, 2 ) . '/includes/class-auth-oauth2.php';
		}

		$auth = new Auth_OAuth2();

		$this->assertInstanceOf( Auth_OAuth2::class, $auth );
	}
}
