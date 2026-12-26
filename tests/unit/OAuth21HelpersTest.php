<?php
/**
 * Unit tests for OAuth 2.1 helper behavior that does not need WordPress.
 *
 * @package WP_REST_Auth_OAuth2
 */

use PHPUnit\Framework\TestCase;

/**
 * PKCE S256-only checks, HMAC transient keys, scopes, and CORS route scoping.
 */
class OAuth21HelpersTest extends TestCase {

	/**
	 * Load helpers when the unit bootstrap has not already done so.
	 */
	protected function setUp(): void {
		parent::setUp();

		if ( ! function_exists( 'wp_auth_oauth2_generate_token' ) ) {
			require_once dirname( __DIR__, 2 ) . '/includes/helpers.php';
		}

		if ( ! defined( 'WP_OAUTH2_SECRET' ) ) {
			define( 'WP_OAUTH2_SECRET', 'test-oauth2-secret-key-for-testing-only' );
		}
	}

	/**
	 * Only S256 is a valid PKCE challenge method.
	 */
	public function testPkceRejectsPlainAndAcceptsS256(): void {
		$this->assertTrue( wp_auth_oauth2_validate_code_challenge_method( 'S256' ) );
		$this->assertFalse( wp_auth_oauth2_validate_code_challenge_method( 'plain' ) );
		$this->assertFalse( wp_auth_oauth2_validate_code_challenge_method( 'PLAIN' ) );
		$this->assertFalse( wp_auth_oauth2_validate_code_challenge_method( '' ) );
	}

	/**
	 * Challenge generation and verification refuse the plain method.
	 */
	public function testPkceHelpersRefusePlainChallengeRoundTrip(): void {
		$verifier = str_repeat( 'a', 43 );

		$this->assertFalse( wp_auth_oauth2_generate_code_challenge( $verifier, 'plain' ) );
		$this->assertFalse( wp_auth_oauth2_verify_code_challenge( $verifier, $verifier, 'plain' ) );

		$challenge = wp_auth_oauth2_generate_code_challenge( $verifier, 'S256' );
		$this->assertIsString( $challenge );
		$this->assertTrue( wp_auth_oauth2_verify_code_challenge( $verifier, $challenge, 'S256' ) );
		$this->assertFalse( wp_auth_oauth2_verify_code_challenge( $verifier, $challenge, 'plain' ) );
	}

	/**
	 * Transient keys use HMAC-SHA256 and never include the raw token or MD5.
	 */
	public function testTransientKeysUseHmacSha256(): void {
		$token = 'raw-access-token-value-do-not-leak';
		$key   = wp_auth_oauth2_transient_key( 'oauth2_token_', $token );
		$hmac  = hash_hmac( 'sha256', $token, WP_OAUTH2_SECRET );

		$this->assertSame( 'oauth2_token_' . $hmac, $key );
		$this->assertSame( 64, strlen( $hmac ) );
		$this->assertStringNotContainsString( $token, $key );
		$this->assertStringNotContainsString( md5( $token ), $key );
		$this->assertNotSame( 'oauth2_token_' . md5( $token ), $key );
	}

	/**
	 * Authorization code keys use the same HMAC construction.
	 */
	public function testAuthorizationCodeKeysUseHmacSha256(): void {
		$code = 'raw-authorization-code';
		$key  = wp_auth_oauth2_transient_key( 'oauth2_code_', $code );

		$this->assertSame( 'oauth2_code_' . hash_hmac( 'sha256', $code, WP_OAUTH2_SECRET ), $key );
		$this->assertStringNotContainsString( $code, $key );
	}

	/**
	 * MCP and Abilities scopes are published with descriptions.
	 */
	public function testMcpAndAbilitiesScopesAreListed(): void {
		$scopes = wp_auth_oauth2_get_available_scopes();

		$this->assertArrayHasKey( 'mcp', $scopes );
		$this->assertArrayHasKey( 'abilities:read', $scopes );
		$this->assertArrayHasKey( 'abilities:execute', $scopes );
		$this->assertNotSame( '', $scopes['mcp'] );
		$this->assertTrue( wp_auth_oauth2_validate_scope( 'abilities:read' ) );
		$this->assertTrue( wp_auth_oauth2_validate_scope( 'abilities:execute' ) );
	}

	/**
	 * Strict CORS is limited to OAuth routes.
	 */
	public function testStrictCorsAppliesOnlyToOauthRoutes(): void {
		$this->assertTrue( wp_auth_oauth2_request_uses_strict_cors( null, '/oauth2/v1/token' ) );
		$this->assertTrue( wp_auth_oauth2_request_uses_strict_cors( null, '/oauth2/v1/authorize' ) );
		$this->assertFalse( wp_auth_oauth2_request_uses_strict_cors( null, '/mcp/mcp-adapter-default-server' ) );
		$this->assertFalse( wp_auth_oauth2_request_uses_strict_cors( null, '/wp-abilities/v1/abilities' ) );
		$this->assertFalse( wp_auth_oauth2_request_uses_strict_cors( null, '/.well-known/oauth-authorization-server' ) );
		$this->assertFalse( wp_auth_oauth2_request_uses_strict_cors( null, '/wp/v2/posts' ) );
	}
}
