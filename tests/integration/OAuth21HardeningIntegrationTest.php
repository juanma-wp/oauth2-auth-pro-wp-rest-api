<?php
/**
 * Integration tests for OAuth 2.1 hardening, refresh grants, scopes, and CORS.
 *
 * @package WP_REST_Auth_OAuth2
 */

/**
 * End-to-end coverage for Phase 1 OAuth 2.1 and MCP bridge behavior.
 */
class OAuth21HardeningIntegrationTest extends WP_UnitTestCase {

	/**
	 * OAuth handler.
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
	 * Boot REST, routes, client, user, and refresh-token table.
	 */
	public function setUp(): void {
		parent::setUp();

		global $wp_rest_server;
		$this->server = $wp_rest_server = new WP_REST_Server();
		do_action( 'rest_api_init' );

		$this->auth_oauth2 = new Auth_OAuth2();
		$this->auth_oauth2->register_routes();
		$this->register_probe_routes();
		$this->create_refresh_token_table();

		$this->user_id = $this->factory->user->create(
			array(
				'user_login' => 'oauth21user',
				'user_pass'  => 'testpass123',
				'user_email' => 'oauth21@example.com',
				'role'       => 'editor',
			)
		);

		update_option(
			'wp_rest_auth_oauth2_settings',
			array(
				'clients' => array(
					'test-client' => array(
						'name'          => 'Test OAuth2 Client',
						'client_secret' => wp_hash_password( 'test-secret' ),
						'redirect_uris' => array( 'http://localhost:3000/callback' ),
						'created_at'    => current_time( 'mysql' ),
					),
				),
			)
		);
	}

	/**
	 * Reset REST server.
	 */
	public function tearDown(): void {
		global $wp_rest_server;
		$wp_rest_server = null;
		remove_all_filters( 'wp_auth_oauth2_endpoint_scopes' );
		remove_all_filters( 'wp_auth_oauth2_strict_cors_request' );
		remove_all_filters( 'rest_pre_dispatch' );
		parent::tearDown();
	}

	/**
	 * REST authorize rejects PKCE plain with invalid_request.
	 */
	public function testAuthorizeEndpointRejectsPlainPkce(): void {
		wp_set_current_user( $this->user_id );

		$request = new WP_REST_Request( 'GET', '/oauth2/v1/authorize' );
		$request->set_param( 'response_type', 'code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'redirect_uri', 'http://localhost:3000/callback' );
		$request->set_param( 'code_challenge', str_repeat( 'a', 43 ) );
		$request->set_param( 'code_challenge_method', 'plain' );

		$request->set_param( 'state', 'csrf-state-01' );

		$response = $this->server->dispatch( $request );

		$this->assertSame( 400, $response->get_status() );
		$error = $response->as_error();
		$this->assertInstanceOf( 'WP_Error', $error );
	}

	/**
	 * Token verification rejects a stored plain PKCE method.
	 */
	public function testTokenEndpointRejectsStoredPlainPkce(): void {
		$code     = 'plain-pkce-code';
		$verifier = str_repeat( 'b', 43 );

		set_transient(
			wp_auth_oauth2_transient_key( 'oauth2_code_', $code ),
			array(
				'client_id'             => 'test-client',
				'user_id'               => $this->user_id,
				'redirect_uri'          => 'http://localhost:3000/callback',
				'scopes'                => array( 'read' ),
				'code_challenge'        => $verifier,
				'code_challenge_method' => 'plain',
				'created'               => time(),
			),
			300
		);

		$request = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$request->set_param( 'grant_type', 'authorization_code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'code', $code );
		$request->set_param( 'redirect_uri', 'http://localhost:3000/callback' );
		$request->set_param( 'code_verifier', $verifier );

		$response = $this->server->dispatch( $request );

		$this->assertSame( 400, $response->get_status() );
		$this->assertContains( $response->as_error()->get_error_code(), array( 'invalid_request', 'invalid_grant' ) );
	}

	/**
	 * S256 PKCE still exchanges successfully.
	 */
	public function testTokenEndpointAcceptsS256Pkce(): void {
		$verifier  = str_repeat( 'c', 43 );
		$challenge = wp_auth_oauth2_generate_code_challenge( $verifier, 'S256' );
		$code      = 's256-pkce-code';

		set_transient(
			wp_auth_oauth2_transient_key( 'oauth2_code_', $code ),
			array(
				'client_id'             => 'test-client',
				'user_id'               => $this->user_id,
				'redirect_uri'          => 'http://localhost:3000/callback',
				'scopes'                => array( 'read' ),
				'code_challenge'        => $challenge,
				'code_challenge_method' => 'S256',
				'created'               => time(),
			),
			300
		);

		$request = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$request->set_param( 'grant_type', 'authorization_code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'code', $code );
		$request->set_param( 'redirect_uri', 'http://localhost:3000/callback' );
		$request->set_param( 'code_verifier', $verifier );

		$response = $this->server->dispatch( $request );
		$data     = $response->get_data();

		$this->assertSame( 200, $response->get_status() );
		$this->assertArrayHasKey( 'access_token', $data['data'] );
		$this->assertArrayHasKey( 'refresh_token', $data['data'] );
	}

	/**
	 * Access tokens are stored under HMAC keys, not MD5 or raw values.
	 */
	public function testAccessTokensAreStoredUnderHmacKeys(): void {
		$token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'read' ) );

		$hmac_key = wp_auth_oauth2_transient_key( 'oauth2_token_', $token );
		$md5_key  = 'oauth2_token_' . md5( $token );

		$this->assertIsArray( get_transient( $hmac_key ) );
		$this->assertStringNotContainsString( $token, $hmac_key );
		$this->assertNotSame( $hmac_key, $md5_key );
		$this->assertTrue( $this->auth_oauth2->authenticate_bearer( $token ) );
	}

	/**
	 * grant_type=refresh_token returns standard JSON and rotates the refresh token.
	 */
	public function testRefreshTokenGrantRotatesAndReturnsStandardJson(): void {
		$issued = $this->issue_tokens_via_code_exchange();

		$request = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$request->set_param( 'grant_type', 'refresh_token' );
		$request->set_param( 'refresh_token', $issued['refresh_token'] );
		$request->set_param( 'client_id', 'test-client' );

		$response = $this->server->dispatch( $request );
		$data     = $response->get_data();

		$this->assertSame( 200, $response->get_status() );
		$this->assertArrayHasKey( 'access_token', $data );
		$this->assertSame( 'Bearer', $data['token_type'] );
		$this->assertArrayHasKey( 'expires_in', $data );
		$this->assertArrayHasKey( 'refresh_token', $data );
		$this->assertArrayHasKey( 'scope', $data );
		$this->assertNotSame( $issued['refresh_token'], $data['refresh_token'] );
		$this->assertArrayNotHasKey( 'success', $data );

		$reuse = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$reuse->set_param( 'grant_type', 'refresh_token' );
		$reuse->set_param( 'refresh_token', $issued['refresh_token'] );
		$reuse->set_param( 'client_id', 'test-client' );
		$reuse_response = $this->server->dispatch( $reuse );

		$this->assertSame( 400, $reuse_response->get_status() );
		$this->assertSame( 'invalid_grant', $reuse_response->as_error()->get_error_code() );
	}

	/**
	 * Confidential clients can authenticate the refresh grant with client_secret.
	 */
	public function testRefreshTokenGrantAcceptsOptionalClientSecret(): void {
		$issued = $this->issue_tokens_via_code_exchange();

		$bad = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$bad->set_param( 'grant_type', 'refresh_token' );
		$bad->set_param( 'refresh_token', $issued['refresh_token'] );
		$bad->set_param( 'client_id', 'test-client' );
		$bad->set_param( 'client_secret', 'wrong-secret' );
		$bad_response = $this->server->dispatch( $bad );
		$this->assertSame( 401, $bad_response->get_status() );

		$good = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$good->set_param( 'grant_type', 'refresh_token' );
		$good->set_param( 'refresh_token', $issued['refresh_token'] );
		$good->set_param( 'client_id', 'test-client' );
		$good->set_param( 'client_secret', 'test-secret' );
		$good_response = $this->server->dispatch( $good );

		$this->assertSame( 200, $good_response->get_status() );
		$this->assertArrayHasKey( 'refresh_token', $good_response->get_data() );
	}

	/**
	 * Cookie refresh endpoint still works for SPA clients.
	 */
	public function testCookieRefreshEndpointStillIssuesAccessToken(): void {
		$issued = $this->issue_tokens_via_code_exchange();
		$_COOKIE[ Auth_OAuth2::OAUTH2_REFRESH_COOKIE_NAME ] = $issued['refresh_token'];

		$request  = new WP_REST_Request( 'POST', '/oauth2/v1/refresh' );
		$response = $this->server->dispatch( $request );
		$data     = $response->get_data();

		unset( $_COOKIE[ Auth_OAuth2::OAUTH2_REFRESH_COOKIE_NAME ] );

		$this->assertSame( 200, $response->get_status() );
		$this->assertArrayHasKey( 'access_token', $data['data'] );
	}

	/**
	 * Scopes endpoint lists MCP and Abilities scopes.
	 */
	public function testScopesEndpointListsMcpAndAbilitiesScopes(): void {
		$request  = new WP_REST_Request( 'GET', '/oauth2/v1/scopes' );
		$response = $this->server->dispatch( $request );
		$scopes   = $response->get_data()['data'];

		$this->assertArrayHasKey( 'mcp', $scopes );
		$this->assertArrayHasKey( 'abilities:read', $scopes );
		$this->assertArrayHasKey( 'abilities:execute', $scopes );
	}

	/**
	 * MCP routes require the mcp scope.
	 */
	public function testMcpRouteRequiresMcpScope(): void {
		$read_token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'read' ) );
		$this->authenticate_token( $read_token );

		$denied = $this->server->dispatch( new WP_REST_Request( 'POST', '/mcp/probe' ) );
		$this->assertSame( 403, $denied->get_status() );
		$this->assertSame( 'rest_forbidden_scope', $denied->as_error()->get_error_code() );

		$mcp_token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'mcp' ) );
		$this->authenticate_token( $mcp_token );
		$allowed = $this->server->dispatch( new WP_REST_Request( 'POST', '/mcp/probe' ) );
		$this->assertSame( 200, $allowed->get_status() );
	}

	/**
	 * Abilities metadata requires abilities:read; execution requires abilities:execute.
	 */
	public function testAbilitiesRoutesEnforceReadAndExecuteScopes(): void {
		$read_token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'abilities:read' ) );
		$this->authenticate_token( $read_token );

		$list = $this->server->dispatch( new WP_REST_Request( 'GET', '/wp-abilities/v1/abilities' ) );
		$this->assertSame( 200, $list->get_status() );

		$run_denied = $this->server->dispatch( new WP_REST_Request( 'GET', '/wp-abilities/v1/abilities/demo/run' ) );
		$this->assertSame( 403, $run_denied->get_status() );

		$execute_token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'abilities:execute' ) );
		$this->authenticate_token( $execute_token );
		$run_allowed = $this->server->dispatch( new WP_REST_Request( 'POST', '/wp-abilities/v1/abilities/demo/run' ) );
		$this->assertNotSame( 403, $run_allowed->get_status() );
		$this->assertContains( $run_allowed->get_status(), array( 200, 400, 404 ) );
	}

	/**
	 * Unmapped routes fail closed unless a filter maps them.
	 */
	public function testUnmappedRoutesFailClosedAndHonorFilter(): void {
		$token = $this->auth_oauth2->issue_access_token( $this->user_id, 'test-client', array( 'read' ) );
		$this->authenticate_token( $token );

		$denied = $this->server->dispatch( new WP_REST_Request( 'GET', '/custom/v1/widgets' ) );
		$this->assertSame( 403, $denied->get_status() );

		add_filter(
			'wp_auth_oauth2_endpoint_scopes',
			static function ( $endpoint_scopes, $route ) {
				if ( 0 === strpos( $route, '/custom/v1/' ) ) {
					$endpoint_scopes['GET:/custom/v1/widgets'] = array( 'read' );
				}
				return $endpoint_scopes;
			},
			10,
			2
		);

		$allowed = $this->server->dispatch( new WP_REST_Request( 'GET', '/custom/v1/widgets' ) );
		$this->assertSame( 200, $allowed->get_status() );
	}

	/**
	 * Core CORS remains registered; strict CORS is OAuth-only.
	 */
	public function testCorsIsScopedToOauthRoutes(): void {
		if ( false === has_filter( 'rest_pre_serve_request', 'rest_send_cors_headers' ) ) {
			add_filter( 'rest_pre_serve_request', 'rest_send_cors_headers' );
		}

		$this->assertNotFalse( has_filter( 'rest_pre_serve_request', 'rest_send_cors_headers' ) );

		$oauth = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$mcp   = new WP_REST_Request( 'POST', '/mcp/probe' );
		$ably  = new WP_REST_Request( 'GET', '/wp-abilities/v1/abilities' );

		$this->assertTrue( wp_auth_oauth2_request_uses_strict_cors( $oauth ) );
		$this->assertFalse( wp_auth_oauth2_request_uses_strict_cors( $mcp ) );
		$this->assertFalse( wp_auth_oauth2_request_uses_strict_cors( $ably ) );

		$this->auth_oauth2->maybe_disable_core_cors_for_oauth( false, null, $mcp, $this->server );
		$this->assertNotFalse( has_filter( 'rest_pre_serve_request', 'rest_send_cors_headers' ) );

		$this->auth_oauth2->maybe_disable_core_cors_for_oauth( false, null, $oauth, $this->server );
		$this->assertFalse( has_filter( 'rest_pre_serve_request', 'rest_send_cors_headers' ) );
	}

	/**
	 * Register probe routes used by scope and CORS tests.
	 */
	private function register_probe_routes(): void {
		register_rest_route(
			'mcp',
			'/probe',
			array(
				'methods'             => 'POST',
				'callback'            => static function () {
					return array( 'ok' => true );
				},
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			'wp-abilities/v1',
			'/abilities',
			array(
				'methods'             => 'GET',
				'callback'            => static function () {
					return array( 'ok' => true );
				},
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			'wp-abilities/v1',
			'/abilities/(?P<name>[a-z]+)/run',
			array(
				'methods'             => array( 'GET', 'POST' ),
				'callback'            => static function () {
					return array( 'ok' => true );
				},
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			'custom/v1',
			'/widgets',
			array(
				'methods'             => 'GET',
				'callback'            => static function () {
					return array( 'ok' => true );
				},
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Create the refresh-token table used by grant tests.
	 */
	private function create_refresh_token_table(): void {
		global $wpdb;

		$table_name      = $wpdb->prefix . 'oauth2_refresh_tokens';
		$charset_collate = $wpdb->get_charset_collate();
		$sql             = "CREATE TABLE $table_name (
            id bigint(20) NOT NULL AUTO_INCREMENT,
            user_id bigint(20) NOT NULL,
            token_hash varchar(255) NOT NULL,
            expires_at bigint(20) NOT NULL,
            revoked_at bigint(20) DEFAULT NULL,
            issued_at bigint(20) NOT NULL,
            user_agent varchar(500) DEFAULT NULL,
            ip_address varchar(45) DEFAULT NULL,
            created_at bigint(20) DEFAULT NULL,
            is_revoked tinyint(1) DEFAULT 0,
            client_id varchar(255) DEFAULT NULL,
            scopes text DEFAULT NULL,
            token_type varchar(50) DEFAULT 'oauth2',
            PRIMARY KEY (id),
            KEY user_id (user_id),
            KEY token_hash (token_hash),
            KEY expires_at (expires_at),
            KEY client_id (client_id),
            KEY token_type (token_type)
        ) $charset_collate;";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
	}

	/**
	 * Exchange a stored authorization code for tokens.
	 *
	 * @return array{access_token:string,refresh_token:string}
	 */
	private function issue_tokens_via_code_exchange(): array {
		$code      = 'grant-code-' . wp_generate_password( 12, false );
		$verifier  = str_repeat( 'e', 43 );
		$challenge = wp_auth_oauth2_generate_code_challenge( $verifier, 'S256' );

		set_transient(
			wp_auth_oauth2_transient_key( 'oauth2_code_', $code ),
			array(
				'client_id'             => 'test-client',
				'user_id'               => $this->user_id,
				'redirect_uri'          => 'http://localhost:3000/callback',
				'scopes'                => array( 'read' ),
				'code_challenge'        => $challenge,
				'code_challenge_method' => 'S256',
				'created'               => time(),
			),
			300
		);

		$request = new WP_REST_Request( 'POST', '/oauth2/v1/token' );
		$request->set_param( 'grant_type', 'authorization_code' );
		$request->set_param( 'client_id', 'test-client' );
		$request->set_param( 'client_secret', 'test-secret' );
		$request->set_param( 'code', $code );
		$request->set_param( 'redirect_uri', 'http://localhost:3000/callback' );
		$request->set_param( 'code_verifier', $verifier );

		$response = $this->server->dispatch( $request );
		$this->assertSame( 200, $response->get_status(), wp_json_encode( $response->get_data() ) );

		$data = $response->get_data();
		return array(
			'access_token'  => $data['data']['access_token'],
			'refresh_token' => $data['data']['refresh_token'],
		);
	}

	/**
	 * Authenticate a bearer token and install the scope filter.
	 *
	 * @param string $token Access token.
	 */
	private function authenticate_token( string $token ): void {
		$result = $this->auth_oauth2->authenticate_bearer( $token );
		$this->assertTrue( $result );
	}
}
