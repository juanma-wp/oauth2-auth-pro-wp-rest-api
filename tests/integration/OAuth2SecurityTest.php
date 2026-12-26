<?php
/**
 * Integration regressions for OAuth2 security fixes.
 *
 * @package WP_REST_Auth_OAuth2
 */

/**
 * Authorize, token, PKCE, consent, scopes, and rate limits.
 */
class OAuth2SecurityTest extends WP_UnitTestCase {

	/**
	 * Auth handler.
	 *
	 * @var Auth_OAuth2
	 */
	private $auth_oauth2;

	/**
	 * REST server.
	 *
	 * @var WP_REST_Server
	 */
	private $server;

	/**
	 * Test user ID.
	 *
	 * @var int
	 */
	private $user_id;

	/**
	 * PKCE verifier.
	 *
	 * @var string
	 */
	private $verifier;

	/**
	 * PKCE challenge.
	 *
	 * @var string
	 */
	private $challenge;

	/**
	 * Set up users, client, and REST routes.
	 */
	public function setUp(): void {
		parent::setUp();

		global $wp_rest_server;
		$this->server = $wp_rest_server = new WP_REST_Server();
		do_action( 'rest_api_init' );

		$this->auth_oauth2 = new Auth_OAuth2();
		$this->auth_oauth2->register_routes();

		$this->user_id = $this->factory->user->create(
			array(
				'role' => 'editor',
			)
		);

		update_option(
			'wp_rest_auth_oauth2_settings',
			array(
				'clients' => array(
					'test-client' => array(
						'name'          => 'Test OAuth2 Client',
						'client_secret' => wp_hash_password( 'test-secret' ),
						'redirect_uris' => array( 'https://client.example/callback' ),
					),
				),
			)
		);

		$this->verifier  = str_repeat( 'd', 43 );
		$this->challenge = wp_auth_oauth2_generate_code_challenge( $this->verifier, 'S256' );

		if ( ! defined( 'WP_OAUTH2_RATE_LIMIT_MAX' ) ) {
			// Leave defaults in place; individual tests can fill transients.
		}
	}

	/**
	 * Reset REST server.
	 */
	public function tearDown(): void {
		global $wp_rest_server;
		$wp_rest_server = null;
		wp_set_current_user( 0 );
		parent::tearDown();
	}

	/**
	 * REST authorize requires PKCE and state. Missing values fail closed.
	 */
	public function testRestAuthorizeRequiresPkceAndState(): void {
		$request = new WP_REST_Request( 'GET', '/oauth2/v1/authorize' );
		$request->set_param( 'response_type', 'code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'redirect_uri', 'https://client.example/callback' );

		$response = $this->server->dispatch( $request );
		$this->assertGreaterThanOrEqual( 400, $response->get_status() );
	}

	/**
	 * Unknown clients never redirect to the caller URI.
	 */
	public function testUnknownClientDoesNotRedirect(): void {
		$request = new WP_REST_Request( 'GET', '/oauth2/v1/authorize' );
		$request->set_param( 'response_type', 'code' );
		$request->set_param( 'client_id', 'missing-client' );
		$request->set_param( 'redirect_uri', 'https://evil.example/steal' );
		$request->set_param( 'state', 'csrf-state-01' );
		$request->set_param( 'code_challenge', $this->challenge );
		$request->set_param( 'code_challenge_method', 'S256' );

		$response = $this->server->dispatch( $request );

		$this->assertGreaterThanOrEqual( 400, $response->get_status() );
		$this->assertNotSame( 302, $response->get_status() );
	}

	/**
	 * Unregistered redirect URIs are rejected by REST authorize without a client redirect.
	 */
	public function testRestAuthorizeRejectsUnregisteredRedirect(): void {
		$request = new WP_REST_Request( 'GET', '/oauth2/v1/authorize' );
		$request->set_param( 'response_type', 'code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'redirect_uri', 'https://evil.example/steal' );
		$request->set_param( 'state', 'csrf-state-01' );
		$request->set_param( 'code_challenge', $this->challenge );
		$request->set_param( 'code_challenge_method', 'S256' );

		$response = $this->server->dispatch( $request );
		$this->assertGreaterThanOrEqual( 400, $response->get_status() );
		$this->assertNotSame( 302, $response->get_status() );
	}

	/**
	 * Unregistered redirect URIs are rejected locally.
	 */
	public function testUnregisteredRedirectUriIsRejected(): void {
		$this->assertFalse( $this->auth_oauth2->validate_redirect_uri( 'test-client', 'https://evil.example/steal' ) );
		$this->assertTrue( $this->auth_oauth2->validate_redirect_uri( 'test-client', 'https://client.example/callback' ) );
	}

	/**
	 * Token endpoint requires PKCE and rejects a missing verifier.
	 */
	public function testTokenEndpointRequiresPkceVerifier(): void {
		$code = $this->store_code();

		$request = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$request->set_param( 'grant_type', 'authorization_code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'code', $code );
		$request->set_param( 'redirect_uri', 'https://client.example/callback' );

		$response = $this->server->dispatch( $request );
		$this->assertGreaterThanOrEqual( 400, $response->get_status() );
	}

	/**
	 * Authorization codes are single-use.
	 */
	public function testAuthorizationCodeIsSingleUse(): void {
		$code = $this->store_code();

		$first = $this->exchange_code( $code );
		$this->assertSame( 200, $first->get_status() );

		$second = $this->exchange_code( $code );
		$this->assertGreaterThanOrEqual( 400, $second->get_status() );
	}

	/**
	 * Unmapped REST routes are denied for OAuth tokens.
	 */
	public function testUnmappedRouteIsDefaultDenied(): void {
		$token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'read' ) );
		$this->auth_oauth2->authenticate_bearer( $token );

		$request = new WP_REST_Request( 'GET', '/wp/v2/settings' );
		$result  = $this->auth_oauth2->validate_request_scopes( null, $this->server, $request );

		$this->assertTrue( is_wp_error( $result ) );
		$this->assertSame( 403, $result->get_error_data()['status'] );
	}

	/**
	 * Mapped read routes still succeed with the read scope.
	 */
	public function testMappedReadRouteAllowsReadScope(): void {
		$token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'read' ) );
		$this->auth_oauth2->authenticate_bearer( $token );

		$request = new WP_REST_Request( 'GET', '/wp/v2/posts' );
		$result  = $this->auth_oauth2->validate_request_scopes( null, $this->server, $request );

		$this->assertNull( $result );
	}

	/**
	 * Store a valid PKCE authorization code.
	 *
	 * @return string Authorization code.
	 */
	private function store_code(): string {
		$code = wp_auth_oauth2_generate_token( 32 );
		$key  = 'oauth2_code_' . wp_auth_oauth2_hash_token( $code, WP_OAUTH2_SECRET );
		set_transient(
			$key,
			array(
				'client_id'             => 'test-client',
				'user_id'               => $this->user_id,
				'redirect_uri'          => 'https://client.example/callback',
				'scopes'                => array( 'read' ),
				'created'               => time(),
				'code_challenge'        => $this->challenge,
				'code_challenge_method' => 'S256',
			),
			300
		);

		return $code;
	}

	/**
	 * Exchange a code with PKCE.
	 *
	 * @param string $code Authorization code.
	 * @return WP_REST_Response Response.
	 */
	private function exchange_code( string $code ) {
		$request = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$request->set_param( 'grant_type', 'authorization_code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'code', $code );
		$request->set_param( 'redirect_uri', 'https://client.example/callback' );
		$request->set_param( 'code_verifier', $this->verifier );

		return $this->server->dispatch( $request );
	}
}
