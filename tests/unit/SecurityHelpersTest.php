<?php
/**
 * Regression tests for OAuth2 security helpers.
 *
 * @package WP_REST_Auth_OAuth2
 */

use PHPUnit\Framework\TestCase;

/**
 * PKCE, state, redaction, and rate-limit helpers.
 */
class SecurityHelpersTest extends TestCase {

	/**
	 * Reset transient store.
	 */
	protected function setUp(): void {
		parent::setUp();
		$GLOBALS['oauth_transients'] = array();
		unset( $_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_X_FORWARDED_FOR'] );
	}

	/**
	 * Only S256 is accepted.
	 */
	public function testPkceRejectsPlainAndUnknownMethods(): void {
		$this->assertTrue( wp_auth_oauth2_validate_code_challenge_method( 'S256' ) );
		$this->assertFalse( wp_auth_oauth2_validate_code_challenge_method( 'plain' ) );
		$this->assertFalse( wp_auth_oauth2_validate_code_challenge_method( '' ) );
		$this->assertFalse( wp_auth_oauth2_validate_code_challenge_method( 's256' ) );
	}

	/**
	 * S256 challenges must be 43-character base64url values.
	 */
	public function testPkceChallengeFormat(): void {
		$verifier  = rtrim( strtr( base64_encode( hash( 'sha256', 'unit-test-verifier-value-0123456789ab', true ) ), '+/', '-_' ), '=' );
		$challenge = wp_auth_oauth2_generate_code_challenge( str_repeat( 'a', 43 ), 'S256' );

		$this->assertIsString( $challenge );
		$this->assertTrue( wp_auth_oauth2_validate_code_challenge( $challenge ) );
		$this->assertFalse( wp_auth_oauth2_validate_code_challenge( 'short' ) );
		$this->assertFalse( wp_auth_oauth2_generate_code_challenge( str_repeat( 'a', 43 ), 'plain' ) );
		$this->assertNotSame( '', $verifier );
	}

	/**
	 * PKCE verification uses S256 and rejects plain.
	 */
	public function testPkceVerifyRequiresS256(): void {
		$verifier  = str_repeat( 'b', 43 );
		$challenge = wp_auth_oauth2_generate_code_challenge( $verifier, 'S256' );

		$this->assertTrue( wp_auth_oauth2_verify_code_challenge( $verifier, $challenge, 'S256' ) );
		$this->assertFalse( wp_auth_oauth2_verify_code_challenge( $verifier, $challenge, 'plain' ) );
		$this->assertFalse( wp_auth_oauth2_verify_code_challenge( str_repeat( 'c', 43 ), $challenge, 'S256' ) );
	}

	/**
	 * State must be present and well formed.
	 */
	public function testStateValidation(): void {
		$this->assertTrue( wp_auth_oauth2_validate_state( 'csrf-state-01' ) );
		$this->assertFalse( wp_auth_oauth2_validate_state( '' ) );
		$this->assertFalse( wp_auth_oauth2_validate_state( 'short' ) );
		$this->assertFalse( wp_auth_oauth2_validate_state( "bad state" ) );
	}

	/**
	 * Constant-time compare helper.
	 */
	public function testHashEquals(): void {
		$this->assertTrue( wp_auth_oauth2_hash_equals( 'https://app.example/callback', 'https://app.example/callback' ) );
		$this->assertFalse( wp_auth_oauth2_hash_equals( 'https://app.example/callback', 'https://evil.example/callback' ) );
	}

	/**
	 * Secrets are redacted from log context.
	 */
	public function testDebugRedaction(): void {
		$redacted = wp_auth_oauth2_redact_log_data(
			array(
				'client_id'     => 'demo-client',
				'access_token'  => 'secret-token',
				'code'          => 'auth-code',
				'cookie'        => 'wp_oauth2_refresh_token=abc',
				'nested'        => array(
					'refresh_token' => 'refresh',
					'user_id'       => 4,
				),
			)
		);

		$this->assertSame( 'demo-client', $redacted['client_id'] );
		$this->assertSame( '[redacted]', $redacted['access_token'] );
		$this->assertSame( '[redacted]', $redacted['code'] );
		$this->assertSame( '[redacted]', $redacted['cookie'] );
		$this->assertSame( '[redacted]', $redacted['nested']['refresh_token'] );
		$this->assertSame( 4, $redacted['nested']['user_id'] );
	}

	/**
	 * Debug logging stays off unless opted in.
	 */
	public function testDebugLoggingIsOptIn(): void {
		$this->assertFalse( wp_auth_oauth2_is_debug_logging_enabled() );
	}

	/**
	 * Rate limiter allows traffic under the max and then returns 429.
	 */
	public function testRateLimitTripsAfterConfiguredMax(): void {
		$_SERVER['REMOTE_ADDR'] = '203.0.113.10';

		$this->assertTrue( wp_auth_oauth2_rate_limit( 'token-test' ) );

		$ip  = wp_auth_oauth2_get_ip_address();
		$key = 'oauth2_rl_' . md5( 'token-test|' . $ip );
		set_transient(
			$key,
			array(
				'count' => 30,
				'start' => time(),
			),
			60
		);

		$limited = wp_auth_oauth2_rate_limit( 'token-test' );

		$this->assertInstanceOf( WP_Error::class, $limited );
		$this->assertSame( 429, $limited->get_error_data()['status'] );
	}
}
