<?php
/**
 * Cross-authentication check for the coexistence workflow.
 *
 * Both plugins are active. A real JWT and a real OAuth access token must
 * each authenticate /wp/v2/users/me, and a garbage Bearer token must be
 * rejected by WordPress rather than by either plugin.
 *
 * @package WP_REST_Auth_OAuth2
 */

$user_id = wp_insert_user(
	array(
		'user_login' => 'coexist_user',
		'user_pass'  => 'Coexist-pass-12345',
		'user_email' => 'coexist@example.com',
		'role'       => 'subscriber',
	)
);
if ( is_wp_error( $user_id ) ) {
	fwrite( STDERR, $user_id->get_error_message() . PHP_EOL );
	exit( 1 );
}

$settings = get_option( 'wp_rest_auth_oauth2_settings', array() );
if ( ! is_array( $settings ) ) {
	$settings = array();
}
if ( ! isset( $settings['clients'] ) || ! is_array( $settings['clients'] ) ) {
	$settings['clients'] = array();
}
$settings['clients']['coexist-client'] = array(
	'name'          => 'Coexist',
	'client_secret' => wp_hash_password( 'coexist-secret' ),
	'redirect_uris' => array( 'https://example.com/callback' ),
	'created_at'    => current_time( 'mysql' ),
);
update_option( 'wp_rest_auth_oauth2_settings', $settings );

$jwt_token   = ( new JuanMa_JWT_Auth_Pro() )->generate_access_token( (int) $user_id );
$oauth_token = ( new Auth_OAuth2() )->issue_access_token( (int) $user_id, 'coexist-client', array( 'read' ) );

/**
 * Call a protected route with one Bearer token.
 *
 * @param string $token Bearer token.
 * @return array{0:int,1:array}
 */
function coexist_users_me( $token ) {
	wp_set_current_user( 0 );
	$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;

	// rest_do_request() only dispatches the route. A real HTTP request runs
	// WP_REST_Server::check_authentication() first, which is this filter.
	$auth = apply_filters( 'rest_authentication_errors', null );
	if ( is_wp_error( $auth ) ) {
		$data   = $auth->get_error_data();
		$status = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 401;
		return array(
			$status,
			array( 'code' => $auth->get_error_code() ),
		);
	}

	$response = rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/users/me' ) );
	$status   = $response instanceof WP_REST_Response ? (int) $response->get_status() : 0;
	$data     = $response instanceof WP_REST_Response ? $response->get_data() : array();
	return array( $status, is_array( $data ) ? $data : array() );
}

list( $jwt_status, $jwt_data )         = coexist_users_me( $jwt_token );
list( $oauth_status, $oauth_data )     = coexist_users_me( $oauth_token );
list( $garbage_status, $garbage_data ) = coexist_users_me( 'not-a-token' );

echo "jwt={$jwt_status} oauth={$oauth_status} garbage={$garbage_status}" . PHP_EOL;

$jwt_id   = isset( $jwt_data['id'] ) ? (int) $jwt_data['id'] : 0;
$oauth_id = isset( $oauth_data['id'] ) ? (int) $oauth_data['id'] : 0;

if ( 200 !== $jwt_status || $jwt_id !== (int) $user_id ) {
	fwrite( STDERR, "JWT token was not accepted\n" . wp_json_encode( $jwt_data ) . PHP_EOL );
	exit( 1 );
}
if ( 200 !== $oauth_status || $oauth_id !== (int) $user_id ) {
	fwrite( STDERR, "OAuth token was not accepted\n" . wp_json_encode( $oauth_data ) . PHP_EOL );
	exit( 1 );
}
if ( 401 !== $garbage_status ) {
	fwrite( STDERR, "Garbage bearer should be 401 from WordPress\n" . wp_json_encode( $garbage_data ) . PHP_EOL );
	exit( 1 );
}
