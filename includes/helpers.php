<?php
/**
 * Helper functions for WP REST Auth OAuth2
 * Utilities for OAuth2 authentication
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Token\Generator;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Token\Hasher;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Token\RefreshTokenManager;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Security\IpResolver;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Security\UserAgent;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Http\Cookie;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Http\Cors;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Http\Response;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\OAuth2\Pkce;
use OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\OAuth2\Scope;

/**
 * Generate a secure random token
 *
 * @param int $length Token length in bytes.
 * @return string Generated token.
 */
function wp_auth_oauth2_generate_token( int $length = 64 ): string {
	return Generator::generate( $length );
}

/**
 * Hash a token for database storage
 *
 * @param string $token  Token to hash.
 * @param string $secret Secret key for hashing.
 * @return string Hashed token.
 */
function wp_auth_oauth2_hash_token( string $token, string $secret ): string {
	return Hasher::make( $token, $secret );
}

/**
 * Build an HMAC-SHA256 transient key for an authorization code or access token.
 *
 * @param string $prefix Transient key prefix, such as oauth2_code_ or oauth2_token_.
 * @param string $value  Raw authorization code or access token.
 * @return string Transient key.
 */
function wp_auth_oauth2_transient_key( string $prefix, string $value ): string {
	$secret = defined( 'WP_OAUTH2_SECRET' ) ? (string) WP_OAUTH2_SECRET : '';
	if ( '' === $secret ) {
		$secret = 'wp-oauth2-unconfigured-hmac-secret';
	}

	return $prefix . wp_auth_oauth2_hash_token( $value, $secret );
}

/**
 * Get client IP address
 */
function wp_auth_oauth2_get_ip_address(): string {
	return IpResolver::get();
}

/**
 * Get user agent
 */
function wp_auth_oauth2_get_user_agent(): string {
	return UserAgent::get();
}

/**
 * Set HTTPOnly cookie
 *
 * @param string    $name     Cookie name.
 * @param string    $value    Cookie value.
 * @param int       $expires  Expiration timestamp.
 * @param string    $path     Cookie path.
 * @param bool      $httponly HTTPOnly flag.
 * @param bool|null $secure   Secure flag (null = auto-detect).
 * @return bool True on success.
 */
function wp_auth_oauth2_set_cookie(
	string $name,
	string $value,
	int $expires,
	string $path = '/',
	bool $httponly = true,
	?bool $secure = null
): bool {
	$options = array(
		'expires'  => $expires,
		'path'     => $path,
		'httponly' => $httponly,
	);

	if ( null !== $secure ) {
		$options['secure'] = $secure;
	}

	return Cookie::set( $name, $value, $options );
}

/**
 * Delete cookie
 *
 * @param string $name Cookie name.
 * @param string $path Cookie path.
 * @return bool True on success.
 */
function wp_auth_oauth2_delete_cookie( string $name, string $path = '/' ): bool {
	return Cookie::delete( $name, $path );
}

/**
 * CORS allowlist from settings, after the wp_auth_oauth2_cors_origins filter.
 *
 * An empty setting stays an empty list and does not run the filter, matching
 * the previous early return. The toolkit denies cross-origin requests for an
 * empty list. A bare "*" is ignored and is never combined with credentials.
 * A "*" matches one DNS label (https://*.example.com), and the scheme and
 * port must match exactly.
 *
 * @return array<int, string>
 */
function wp_auth_oauth2_get_cors_allowlist(): array {
	$general_settings = class_exists( 'WP_REST_Auth_OAuth2_Admin_Settings' )
		? WP_REST_Auth_OAuth2_Admin_Settings::get_general_settings()
		: array();
	$allowed_origins  = $general_settings['cors_allowed_origins'] ?? '';

	if ( ! is_string( $allowed_origins ) || '' === $allowed_origins ) {
		return array();
	}

	$allowed_list = array_map( 'trim', explode( "\n", $allowed_origins ) );

	return apply_filters( 'wp_auth_oauth2_cors_origins', $allowed_list );
}

/**
 * Check if origin is allowed for CORS.
 *
 * Delegates to the toolkit so wildcards, case, and a bare "*" follow the
 * same rules as the headers this plugin sends.
 *
 * @param string $origin Origin to check.
 * @return bool True if allowed.
 */
function wp_auth_oauth2_is_valid_origin( string $origin ): bool {
	if ( '' === $origin ) {
		return false;
	}

	return Cors::originIsAllowed( $origin, wp_auth_oauth2_get_cors_allowlist() );
}

/**
 * Normalize a REST route for prefix comparisons.
 *
 * @param string $route REST route.
 * @return string Normalized route beginning with a slash.
 */
function wp_auth_oauth2_normalize_rest_route( string $route ): string {
	$route = '/' . ltrim( $route, '/' );
	if ( '/' !== $route ) {
		$route = rtrim( $route, '/' );
	}

	return '' === $route ? '/' : $route;
}

/**
 * Whether a REST route should use this plugin's strict OAuth CORS policy.
 *
 * Strict allowlist CORS applies to /oauth2/v1/* only. MCP, Abilities, and
 * discovery routes keep WordPress core CORS so browser-based agent clients
 * are not blocked by the OAuth origin allowlist.
 *
 * @param object|null $request REST request.
 * @param string      $route   Optional route when no request object exists.
 * @return bool True when strict OAuth CORS should be applied.
 */
function wp_auth_oauth2_request_uses_strict_cors( $request = null, string $route = '' ): bool {
	if ( is_object( $request ) && method_exists( $request, 'get_route' ) ) {
		$route = (string) $request->get_route();
	}

	$route  = wp_auth_oauth2_normalize_rest_route( $route );
	$strict = ( '/oauth2/v1' === $route || 0 === strpos( $route, '/oauth2/v1/' ) );

	/**
	 * Filters whether the current REST request uses strict OAuth CORS.
	 *
	 * @param bool        $strict  Whether strict CORS applies.
	 * @param string      $route   Normalized REST route.
	 * @param object|null $request REST request, if available.
	 */
	return (bool) apply_filters( 'wp_auth_oauth2_strict_cors_request', $strict, $route, $request );
}

/**
 * Add CORS headers if needed.
 *
 * Callers must invoke this only for routes that opted into strict OAuth CORS.
 * The toolkit then removes WordPress core's rest_send_cors_headers callback
 * for that request and emits credentialed headers only for an allowlisted origin.
 *
 * @return void
 */
function wp_auth_oauth2_maybe_add_cors_headers(): void {
	Cors::handleRequest( wp_auth_oauth2_get_cors_allowlist() );
}

/**
 * Create success response
 *
 * @param array       $data    Response data.
 * @param string|null $message Optional message.
 * @param int         $status  HTTP status code.
 * @return WP_REST_Response Response object.
 */
function wp_auth_oauth2_success_response( array $data = array(), ?string $message = null, int $status = 200 ): WP_REST_Response {
	$response_data = array(
		'success' => true,
		'data'    => $data,
	);

	if ( $message ) {
		$response_data['message'] = $message;
	}

	return new WP_REST_Response( $response_data, $status );
}

/**
 * Create error response
 *
 * @param string $code    Error code.
 * @param string $message Error message.
 * @param int    $status  HTTP status code.
 * @param array  $data    Additional error data.
 * @return WP_Error Error object.
 */
function wp_auth_oauth2_error_response( string $code, string $message, int $status = 400, array $data = array() ): WP_Error {
	return new WP_Error( $code, $message, array_merge( array( 'status' => $status ), $data ) );
}

/**
 * Format user data for API responses
 *
 * @param WP_User $user              User object.
 * @param bool    $include_sensitive Include sensitive data.
 * @return array Formatted user data.
 */
function wp_auth_oauth2_format_user_data( WP_User $user, bool $include_sensitive = false ): array {
	$user_data = array(
		'id'           => $user->ID,
		'username'     => $user->user_login,
		'email'        => $user->user_email,
		'display_name' => $user->display_name,
		'first_name'   => $user->first_name,
		'last_name'    => $user->last_name,
		'registered'   => $user->user_registered,
		'roles'        => $user->roles,
		'avatar_url'   => get_avatar_url( $user->ID ),
	);

	if ( $include_sensitive ) {
		$user_data['capabilities'] = $user->get_role_caps();
		$user_data['meta']         = array(
			'nickname'    => get_user_meta( $user->ID, 'nickname', true ),
			'description' => get_user_meta( $user->ID, 'description', true ),
		);
	}

	return apply_filters( 'wp_auth_oauth2_user_data', $user_data, $user, $include_sensitive );
}

/**
 * Validate OAuth2 scope format
 *
 * @param string $scope Scope to validate.
 * @return bool True if valid.
 */
function wp_auth_oauth2_validate_scope( string $scope ): bool {
	// OAuth2 scope must be alphanumeric with underscores, colons, and dots.
	return preg_match( '/^[a-zA-Z0-9_:.-]+$/', $scope );
}

/**
 * Parse OAuth2 scopes from string
 *
 * @param string $scope_string Space-separated scopes.
 * @return array Array of valid scopes.
 */
function wp_auth_oauth2_parse_scopes( string $scope_string ): array {
	$scopes = array_filter( array_map( 'trim', explode( ' ', $scope_string ) ) );
	return array_filter( $scopes, 'wp_auth_oauth2_validate_scope' );
}

/**
 * Generate OAuth2 authorization code
 */
function wp_auth_oauth2_generate_auth_code(): string {
	return wp_auth_oauth2_generate_token( 32 );
}

/**
 * Generate OAuth2 access token
 */
function wp_auth_oauth2_generate_access_token(): string {
	return wp_auth_oauth2_generate_token( 48 );
}

/**
 * Generate OAuth2 refresh token
 */
function wp_auth_oauth2_generate_refresh_token(): string {
	return wp_auth_oauth2_generate_token( 64 );
}

/**
 * Sanitize OAuth2 client ID
 *
 * @param string $client_id Client ID to sanitize.
 * @return string Sanitized client ID.
 */
function wp_auth_oauth2_sanitize_client_id( string $client_id ): string {
	// Client ID should be alphanumeric with dashes and underscores.
	return sanitize_key( $client_id );
}

/**
 * Validate redirect URI
 *
 * @param string $uri URI to validate.
 * @return bool True if valid.
 */
function wp_auth_oauth2_validate_redirect_uri( string $uri ): bool {
	$parsed = wp_parse_url( $uri );

	if ( ! $parsed || ! isset( $parsed['scheme'] ) || ! isset( $parsed['host'] ) ) {
		return false;
	}

	// Allow http for localhost development.
	if ( 'localhost' === $parsed['host'] || 0 === strpos( $parsed['host'], '127.0.0.1' ) ) {
		return in_array( $parsed['scheme'], array( 'http', 'https' ), true );
	}

	// Production should use https.
	return 'https' === $parsed['scheme'];
}

/**
 * Get available OAuth2 scopes with descriptions
 *
 * @return array Array of scopes with descriptions.
 */
function wp_auth_oauth2_get_available_scopes(): array {
	$scopes = array(
		'read'              => 'View your posts, pages, and profile information',
		'write'             => 'Create and edit posts and pages',
		'delete'            => 'Delete posts and pages',
		'manage_users'      => 'View and manage user accounts (admin only)',
		'upload_files'      => 'Upload and manage media files',
		'edit_theme'        => 'Modify theme and appearance settings (admin only)',
		'moderate_comments' => 'Moderate and manage comments',
		'view_stats'        => 'Access website statistics and analytics',
		'manage_categories' => 'Create and manage categories and tags',
		'manage_plugins'    => 'Install and manage plugins (admin only)',
		'manage_options'    => 'Modify site settings and options (admin only)',
		'mcp'               => 'Connect MCP clients and agent workflows to this site',
		'abilities:read'    => 'List and inspect WordPress Abilities',
		'abilities:execute' => 'Execute WordPress Abilities',
	);

	return apply_filters( 'wp_auth_oauth2_available_scopes', $scopes );
}

/**
 * Check if user can access specific OAuth2 scope
 *
 * @param WP_User $user  User object.
 * @param string  $scope Scope to check.
 * @return bool True if user can access scope.
 */
function wp_auth_oauth2_user_can_access_scope( WP_User $user, string $scope ): bool {
	$scope_capabilities = array(
		'read'              => 'read',
		'write'             => 'edit_posts',
		'delete'            => 'delete_posts',
		'manage_users'      => 'list_users',
		'upload_files'      => 'upload_files',
		'edit_theme'        => 'edit_theme_options',
		'moderate_comments' => 'moderate_comments',
		'view_stats'        => 'view_query_monitor',
		'manage_categories' => 'manage_categories',
		'manage_plugins'    => 'activate_plugins',
		'manage_options'    => 'manage_options',
		'mcp'               => 'read',
		'abilities:read'    => 'read',
		'abilities:execute' => 'read',
	);

	$capability = $scope_capabilities[ $scope ] ?? false;

	if ( ! $capability ) {
		return false;
	}

	return user_can( $user, $capability );
}

/**
 * Log debug information for OAuth2
 *
 * @param string $message Debug message.
 * @param mixed  $data    Optional data to log.
 * @return void
 */
function wp_auth_oauth2_debug_log( string $message, $data = null ): void {
	if ( ! wp_auth_oauth2_is_debug_logging_enabled() ) {
		return;
	}

	$log_message = 'OAuth2 Debug: ' . $message;
	if ( null !== $data ) {
		$log_message .= ' - ' . wp_json_encode( wp_auth_oauth2_redact_log_data( $data ) );
	}
	error_log( $log_message ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
}

/**
 * Get OAuth2 error descriptions
 *
 * @param string $error_code Error code.
 * @return string Error description.
 */
function wp_auth_oauth2_get_error_description( string $error_code ): string {
	$errors = array(
		'invalid_request'           => 'The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed.',
		'unauthorized_client'       => 'The client is not authorized to request an authorization code using this method.',
		'access_denied'             => 'The resource owner or authorization server denied the request.',
		'unsupported_response_type' => 'The authorization server does not support obtaining an authorization code using this method.',
		'invalid_scope'             => 'The requested scope is invalid, unknown, or malformed.',
		'server_error'              => 'The authorization server encountered an unexpected condition that prevented it from fulfilling the request.',
		'temporarily_unavailable'   => 'The authorization server is currently unable to handle the request due to a temporary overloading or maintenance of the server.',
		'invalid_client'            => 'Client authentication failed.',
		'invalid_grant'             => 'The provided authorization grant is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client.',
		'unsupported_grant_type'    => 'The authorization grant type is not supported by the authorization server.',
		'insufficient_scope'        => 'The request requires higher privileges than provided by the access token.',
	);

	return $errors[ $error_code ] ?? 'Unknown error occurred.';
}

/**
 * Create OAuth2 error response with proper format
 *
 * @param string      $error       Error code.
 * @param string|null $description Error description.
 * @param string|null $uri         Error URI.
 * @param string|null $state       State parameter.
 * @return array Error response array.
 */
function wp_auth_oauth2_create_error_response( string $error, ?string $description = null, ?string $uri = null, ?string $state = null ): array {
	$response = array( 'error' => $error );

	if ( $description ) {
		$response['error_description'] = $description;
	} else {
		$response['error_description'] = wp_auth_oauth2_get_error_description( $error );
	}

	if ( $uri ) {
		$response['error_uri'] = $uri;
	}

	if ( $state ) {
		$response['state'] = $state;
	}

	return $response;
}

/**
 * Validate PKCE code challenge method.
 *
 * Only S256 is accepted. The plain method is rejected per RFC 7636 guidance
 * and the OAuth 2.0 Security Best Current Practice.
 *
 * @param string $method Challenge method to validate.
 * @return bool True if valid.
 */
function wp_auth_oauth2_validate_code_challenge_method( string $method ): bool {
	return 'S256' === $method;
}

/**
 * Validate a PKCE S256 code challenge.
 *
 * @param string $code_challenge Code challenge from the client.
 * @return bool True if the challenge looks like an S256 value.
 */
function wp_auth_oauth2_validate_code_challenge( string $code_challenge ): bool {
	return 1 === preg_match( '/^[A-Za-z0-9\-_]{43}$/', $code_challenge );
}

/**
 * Generate PKCE code challenge from verifier
 *
 * @param string $code_verifier The code verifier (43-128 characters).
 * @param string $method        The challenge method. Only S256 is accepted.
 * @return string|false The code challenge, or false on error.
 */
function wp_auth_oauth2_generate_code_challenge( string $code_verifier, string $method = 'S256' ) {
	if ( ! wp_auth_oauth2_validate_code_challenge_method( $method ) ) {
		return false;
	}

	try {
		return Pkce::generateChallenge( $code_verifier, 'S256' );
	} catch ( \InvalidArgumentException $e ) {
		return false;
	}
}

/**
 * Validate PKCE code verifier format
 * Must be 43-128 characters of [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
 *
 * @param string $code_verifier Code verifier to validate.
 * @return bool True if valid.
 */
function wp_auth_oauth2_validate_code_verifier( string $code_verifier ): bool {
	return Pkce::validateVerifier( $code_verifier );
}

/**
 * Verify PKCE code challenge matches verifier
 *
 * @param string $code_verifier  The code verifier provided by client.
 * @param string $code_challenge The stored code challenge.
 * @param string $method         The challenge method used ('S256' or 'plain').
 * @return bool True if verification succeeds.
 */
function wp_auth_oauth2_verify_code_challenge( string $code_verifier, string $code_challenge, string $method = 'S256' ): bool {
	if ( ! wp_auth_oauth2_validate_code_challenge_method( $method ) ) {
		return false;
	}

	return Pkce::verify( $code_verifier, $code_challenge, 'S256' );
}

/**
 * Constant-time string comparison.
 *
 * @param string $known   Known value.
 * @param string $given   User-supplied value.
 * @return bool True when the strings match.
 */
function wp_auth_oauth2_hash_equals( string $known, string $given ): bool {
	return hash_equals( $known, $given );
}

/**
 * Validate the OAuth state parameter.
 *
 * @param string $state State value.
 * @return bool True when state is present and well formed.
 */
function wp_auth_oauth2_validate_state( string $state ): bool {
	$length = strlen( $state );
	if ( $length < 8 || $length > 512 ) {
		return false;
	}

	return 1 === preg_match( '/^[A-Za-z0-9._~+\/=-]+$/', $state );
}

/**
 * Whether debug logging is opted in.
 *
 * Logging stays off unless the admin setting or WP_OAUTH2_DEBUG is enabled.
 *
 * @return bool True when debug logging may write.
 */
function wp_auth_oauth2_is_debug_logging_enabled(): bool {
	if ( defined( 'WP_OAUTH2_DEBUG' ) && WP_OAUTH2_DEBUG ) {
		return true;
	}

	if ( class_exists( 'WP_REST_Auth_OAuth2_Admin_Settings' ) ) {
		$settings = WP_REST_Auth_OAuth2_Admin_Settings::get_general_settings();
		return ! empty( $settings['enable_debug_logging'] );
	}

	return false;
}

/**
 * Redact secrets from log context.
 *
 * @param mixed $data Log context.
 * @return mixed Redacted context.
 */
function wp_auth_oauth2_redact_log_data( $data ) {
	if ( ! is_array( $data ) ) {
		return $data;
	}

	$sensitive = array(
		'access_token',
		'refresh_token',
		'client_secret',
		'code',
		'code_verifier',
		'code_challenge',
		'authorization',
		'cookie',
		'cookies',
		'password',
		'secret',
		'token',
		'nonce',
	);

	$redacted = array();
	foreach ( $data as $key => $value ) {
		$normalized = strtolower( (string) $key );
		$is_secret  = false;
		foreach ( $sensitive as $needle ) {
			if ( false !== strpos( $normalized, $needle ) ) {
				$is_secret = true;
				break;
			}
		}

		if ( $is_secret ) {
			$redacted[ $key ] = '[redacted]';
			continue;
		}

		$redacted[ $key ] = is_array( $value ) ? wp_auth_oauth2_redact_log_data( $value ) : $value;
	}

	return $redacted;
}

/**
 * Rate-limit a credential endpoint.
 *
 * Uses transients keyed by bucket and client IP. Set WP_OAUTH2_RATE_LIMIT_MAX
 * to 0 to disable. Defaults: 30 requests per 60 seconds.
 *
 * @param string $bucket Endpoint bucket name.
 * @return true|WP_Error True when allowed, or an error when limited.
 */
function wp_auth_oauth2_rate_limit( string $bucket ) {
	$max    = defined( 'WP_OAUTH2_RATE_LIMIT_MAX' ) ? (int) WP_OAUTH2_RATE_LIMIT_MAX : 30;
	$window = defined( 'WP_OAUTH2_RATE_LIMIT_WINDOW' ) ? (int) WP_OAUTH2_RATE_LIMIT_WINDOW : 60;

	if ( function_exists( 'apply_filters' ) ) {
		$max    = (int) apply_filters( 'wp_auth_oauth2_rate_limit_max', $max, $bucket );
		$window = (int) apply_filters( 'wp_auth_oauth2_rate_limit_window', $window, $bucket );
	}

	if ( $max <= 0 || $window <= 0 ) {
		return true;
	}

	if ( ! function_exists( 'get_transient' ) || ! function_exists( 'set_transient' ) ) {
		return true;
	}

	$ip  = function_exists( 'wp_auth_oauth2_get_ip_address' ) ? wp_auth_oauth2_get_ip_address() : '0.0.0.0';
	$key = 'oauth2_rl_' . md5( $bucket . '|' . $ip );
	$hit = get_transient( $key );

	if ( ! is_array( $hit ) || empty( $hit['start'] ) || ( time() - (int) $hit['start'] ) >= $window ) {
		set_transient(
			$key,
			array(
				'count' => 1,
				'start' => time(),
			),
			$window
		);
		return true;
	}

	$count = (int) $hit['count'] + 1;
	set_transient(
		$key,
		array(
			'count' => $count,
			'start' => (int) $hit['start'],
		),
		$window
	);

	if ( $count > $max ) {
		return wp_auth_oauth2_error_response(
			'temporarily_unavailable',
			'Too many requests. Try again later.',
			429
		);
	}

	return true;
}

/**
 * Apply OAuth2 cookie configuration settings
 * Uses OAuth2_Cookie_Config for environment-aware cookie settings
 */
add_filter(
	'wp_rest_auth_cookie_samesite',
	function ( $samesite ) {
		if ( ! class_exists( 'OAuth2_Cookie_Config' ) ) {
			return $samesite;
		}

		$config = OAuth2_Cookie_Config::get_config();
		return $config['samesite'];
	},
	10,
	1
);

add_filter(
	'wp_rest_auth_cookie_secure',
	function ( $secure ) {
		if ( ! class_exists( 'OAuth2_Cookie_Config' ) ) {
			return $secure;
		}

		$config = OAuth2_Cookie_Config::get_config();
		return $config['secure'];
	},
	10,
	1
);

add_filter(
	'wp_rest_auth_cookie_path',
	function ( $path ) {
		if ( ! class_exists( 'OAuth2_Cookie_Config' ) ) {
			return $path;
		}

		$config = OAuth2_Cookie_Config::get_config();
		return $config['path'];
	},
	10,
	1
);

add_filter(
	'wp_rest_auth_cookie_domain',
	function ( $domain ) {
		if ( ! class_exists( 'OAuth2_Cookie_Config' ) ) {
			return $domain;
		}

		$config = OAuth2_Cookie_Config::get_config();
		return $config['domain'];
	},
	10,
	1
);
