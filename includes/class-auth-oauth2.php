<?php
/**
 * OAuth2 Authentication class (Authorization Code flow simplified)
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * OAuth2 Authentication Class
 *
 * Implements OAuth2 Authorization Code flow with PKCE support,
 * token management, and scope-based authorization.
 */
class Auth_OAuth2 {

	const CODE_TTL                   = 300;     // 5 minutes.
	const TOKEN_TTL                  = 3600;   // 1 hour.
	const ACCESS_TOKEN_PREFIX        = 'wpoauth2_';
	const OPTION_CLIENTS             = 'oauth2_clients';
	const OAUTH2_REFRESH_COOKIE_NAME = 'wp_oauth2_refresh_token';
	const REFRESH_TTL                = 2592000; // 30 days.

	/**
	 * Store current token scopes for request validation.
	 *
	 * @var array
	 */
	private array $current_token_scopes = array();

	/**
	 * Refresh token manager instance
	 *
	 * @var \OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Token\RefreshTokenManager
	 */
	private $refresh_token_manager;

	/**
	 * Available OAuth2 scopes and their descriptions
	 */
	const AVAILABLE_SCOPES = array(
		'read'              => 'View your posts, pages, and profile information',
		'write'             => 'Create and edit posts and pages',
		'delete'            => 'Delete posts and pages',
		'manage_users'      => 'View and manage user accounts (admin only)',
		'upload_files'      => 'Upload and manage media files',
		'edit_theme'        => 'Modify theme and appearance settings (admin only)',
		'moderate_comments' => 'Moderate and manage comments',
		'view_stats'        => 'Access website statistics and analytics',
		'mcp'               => 'Connect MCP clients and agent workflows to this site',
		'abilities:read'    => 'List and inspect WordPress Abilities',
		'abilities:execute' => 'Execute WordPress Abilities',
	);

	/**
	 * Constructor
	 *
	 * Initializes refresh token manager and registers authorization page handler.
	 */
	public function __construct() {
		global $wpdb;

		// Initialize refresh token manager.
		$this->refresh_token_manager = new \OAuth2AuthPro\Vendor\WPRestAuth\AuthToolkit\Token\RefreshTokenManager(
			$wpdb->prefix . 'oauth2_refresh_tokens',
			WP_OAUTH2_SECRET,
			'oauth2'
		);

		add_action( 'init', array( $this, 'handle_authorize_page' ) );
	}

	/**
	 * Register OAuth2 REST API routes
	 *
	 * Registers endpoints for authorization, token, userinfo, refresh, and logout.
	 *
	 * @return void
	 */
	public function register_routes(): void {
		register_rest_route(
			'oauth2/v1',
			'/authorize',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'authorize_endpoint' ),
				'permission_callback' => '__return_true',
				'args'                => array(
					'response_type'         => array(
						'required' => true,
						'type'     => 'string',
						'enum'     => array( 'code' ),
					),
					'client_id'             => array(
						'required' => true,
						'type'     => 'string',
					),
					'redirect_uri'          => array(
						'required' => true,
						'type'     => 'string',
						'format'   => 'uri',
					),
					'state'                 => array(
						'required' => false,
						'type'     => 'string',
					),
					'code_challenge'        => array(
						'required'    => false,
						'type'        => 'string',
						'description' => 'PKCE code challenge',
					),
					'code_challenge_method' => array(
						'required'    => false,
						'type'        => 'string',
						'description' => 'PKCE code challenge method. OAuth 2.1 requires S256.',
					),
				),
			)
		);

		register_rest_route(
			'oauth2/v1',
			'/token',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'token_endpoint' ),
				'permission_callback' => '__return_true',
				'args'                => array(
					'grant_type'    => array(
						'required' => true,
						'type'     => 'string',
						'enum'     => array( 'authorization_code', 'refresh_token' ),
					),
					'code'          => array(
						'required' => false,
						'type'     => 'string',
					),
					'redirect_uri'  => array(
						'required' => false,
						'type'     => 'string',
					),
					'client_id'     => array(
						'required' => true,
						'type'     => 'string',
					),
					'client_secret' => array(
						'required'    => false,
						'type'        => 'string',
						'description' => 'Required for confidential clients unless using PKCE',
					),
					'code_verifier' => array(
						'required'    => false,
						'type'        => 'string',
						'description' => 'PKCE code verifier (required if code_challenge was used)',
					),
					'refresh_token' => array(
						'required'    => false,
						'type'        => 'string',
						'description' => 'Refresh token for grant_type=refresh_token',
					),
					'scope'         => array(
						'required'    => false,
						'type'        => 'string',
						'description' => 'Optional subset of originally granted scopes',
					),
				),
			)
		);

		register_rest_route(
			'oauth2/v1',
			'/userinfo',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'userinfo_endpoint' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			'oauth2/v1',
			'/refresh',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'refresh_token_endpoint' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			'oauth2/v1',
			'/logout',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'logout_endpoint' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			'oauth2/v1',
			'/revoke',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'revoke_endpoint' ),
				'permission_callback' => '__return_true',
				'args'                => array(
					'token'           => array(
						'required' => true,
						'type'     => 'string',
					),
					'token_type_hint' => array(
						'required' => false,
						'type'     => 'string',
						'enum'     => array( 'access_token', 'refresh_token' ),
					),
				),
			)
		);

		register_rest_route(
			'oauth2/v1',
			'/scopes',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'scopes_endpoint' ),
				'permission_callback' => '__return_true',
			)
		);

		// Add CORS support.
		add_action( 'rest_api_init', array( $this, 'add_cors_support' ) );
	}

	/**
	 * Handle authorization page request
	 *
	 * Checks if current request is an OAuth2 authorization request.
	 *
	 * @return void
	 */
	public function handle_authorize_page(): void {
		// Check if this is an OAuth authorize request.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['oauth2_authorize'] ) ) {
			$this->process_authorize_request();
		}
	}

	/**
	 * Process OAuth2 authorization request
	 *
	 * Validates OAuth2 parameters, client credentials, and displays consent screen.
	 *
	 * @return void
	 */
	private function process_authorize_request(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$response_type         = $_GET['response_type'] ?? '';
		$client_id             = $_GET['client_id'] ?? '';
		$redirect_uri          = $_GET['redirect_uri'] ?? '';
		$state                 = $_GET['state'] ?? '';
		$requested_scope       = $_GET['scope'] ?? 'read';
		$code_challenge        = $_GET['code_challenge'] ?? '';
		$code_challenge_method = $_GET['code_challenge_method'] ?? 'S256';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		// Validate parameters.
		if ( 'code' !== $response_type ) {
			$this->redirect_with_error( $redirect_uri, 'unsupported_response_type', $state );
			return;
		}

		// OAuth 2.1 requires S256 whenever PKCE is used, and rejects plain.
		if ( ! empty( $code_challenge_method ) && ! wp_auth_oauth2_validate_code_challenge_method( $code_challenge_method ) ) {
			$this->redirect_with_error( $redirect_uri, 'invalid_request', $state );
			return;
		}

		if ( ! empty( $code_challenge ) ) {
			$code_challenge_method = $code_challenge_method ? $code_challenge_method : 'S256';
			if ( ! wp_auth_oauth2_validate_code_challenge_method( $code_challenge_method ) ) {
				$this->redirect_with_error( $redirect_uri, 'invalid_request', $state );
				return;
			}
		}

		if ( empty( $client_id ) || empty( $redirect_uri ) ) {
			$this->redirect_with_error( $redirect_uri, 'invalid_request', $state );
			return;
		}

		$client = $this->get_client( $client_id );
		if ( ! $client ) {
			$this->redirect_with_error( $redirect_uri, 'unauthorized_client', $state );
			return;
		}

		if ( ! in_array( $redirect_uri, $client['redirect_uris'], true ) ) {
			$this->redirect_with_error(
				$client['redirect_uris'][0] ?? null,
				'invalid_redirect_uri',
				$state
			);
			return;
		}

		// Validate requested scopes.
		$scopes       = $this->parse_scopes( $requested_scope );
		$valid_scopes = $this->validate_scopes( $scopes );

		if ( empty( $valid_scopes ) ) {
			$this->redirect_with_error( $redirect_uri, 'invalid_scope', $state );
			return;
		}

		if ( ! is_user_logged_in() ) {
			$query_args = array(
				'oauth2_authorize' => '1',
				'response_type'    => $response_type,
				'client_id'        => $client_id,
				'redirect_uri'     => $redirect_uri,
				'state'            => $state,
				'scope'            => $requested_scope,
			);

			// Preserve PKCE parameters if provided.
			if ( ! empty( $code_challenge ) ) {
				$query_args['code_challenge']        = $code_challenge;
				$query_args['code_challenge_method'] = $code_challenge_method;
			}

			$login_url = wp_login_url( add_query_arg( $query_args, home_url() ) );

			wp_safe_redirect( $login_url );
			exit;
		}

		$user = wp_get_current_user();

		// Check if user has already consented or if consent is being processed.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( isset( $_POST['oauth2_consent'] ) ) {
			$this->handle_consent_response( $client_id, $redirect_uri, $state, $valid_scopes, $user->ID, $code_challenge, $code_challenge_method );
			return;
		}

		// Show consent screen (pass PKCE params to preserve them in the form).
		$this->show_consent_screen( $client_id, $redirect_uri, $state, $valid_scopes, $code_challenge, $code_challenge_method );
	}

	/**
	 * Parse scope string
	 *
	 * Converts space-separated scope string into array.
	 *
	 * @param string $scope_string Space-separated scopes.
	 * @return array Parsed scopes.
	 */
	private function parse_scopes( string $scope_string ): array {
		return array_filter( array_map( 'trim', explode( ' ', $scope_string ) ) );
	}

	/**
	 * Validate requested scopes
	 *
	 * Filters scopes based on user capabilities.
	 *
	 * @param array $requested_scopes Requested OAuth2 scopes.
	 * @return array Valid scopes for user.
	 */
	private function validate_scopes( array $requested_scopes ): array {
		$valid_scopes = array();
		$user         = wp_get_current_user();

		$available_scopes = wp_auth_oauth2_get_available_scopes();

		foreach ( $requested_scopes as $scope ) {
			if ( ! array_key_exists( $scope, $available_scopes ) ) {
				continue;
			}

			// Check if user has capability for this scope.
			if ( $this->user_can_access_scope( $user, $scope ) ) {
				$valid_scopes[] = $scope;
			}
		}

		return $valid_scopes;
	}

	/**
	 * Check if user can access scope
	 *
	 * Maps OAuth2 scopes to WordPress capabilities.
	 *
	 * @param WP_User $user  WordPress user.
	 * @param string  $scope OAuth2 scope.
	 * @return bool True if user has required capability.
	 */
	private function user_can_access_scope( WP_User $user, string $scope ): bool {
		switch ( $scope ) {
			case 'read':
				return true; // Everyone can read.
			case 'write':
				return user_can( $user, 'edit_posts' );
			case 'delete':
				return user_can( $user, 'delete_posts' );
			case 'manage_users':
				return user_can( $user, 'list_users' );
			case 'upload_files':
				return user_can( $user, 'upload_files' );
			case 'edit_theme':
				return user_can( $user, 'edit_theme_options' );
			case 'moderate_comments':
				return user_can( $user, 'moderate_comments' );
			case 'view_stats':
				// phpcs:ignore WordPress.WP.Capabilities.Unknown -- view_query_monitor is a custom capability.
				return user_can( $user, 'view_query_monitor' ); // Or custom capability.
			case 'mcp':
			case 'abilities:read':
			case 'abilities:execute':
				return user_can( $user, 'read' );
			default:
				return wp_auth_oauth2_user_can_access_scope( $user, $scope );
		}
	}

	/**
	 * Show consent screen
	 *
	 * Displays OAuth2 authorization consent page to user.
	 *
	 * @param string $client_id              Client identifier.
	 * @param string $redirect_uri           Redirect URI.
	 * @param string $state                  State parameter.
	 * @param array  $scopes                 Requested scopes.
	 * @param string $code_challenge         PKCE code challenge.
	 * @param string $code_challenge_method  PKCE challenge method.
	 * @return void
	 */
	private function show_consent_screen( string $client_id, string $redirect_uri, string $state, array $scopes, string $code_challenge = '', string $code_challenge_method = 'S256' ): void {
		$user     = wp_get_current_user();
		$app_name = $this->get_app_name( $client_id );

		// Set content type and start output.
		header( 'Content-Type: text/html; charset=utf-8' );

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- render_consent_page() already escapes all output internally.
		echo $this->render_consent_page( $app_name, $user, $scopes, $client_id, $redirect_uri, $state, $code_challenge, $code_challenge_method );
		exit;
	}

	/**
	 * Get application name
	 *
	 * Retrieves friendly name for OAuth2 client.
	 *
	 * @param string $client_id Client identifier.
	 * @return string Application name.
	 */
	private function get_app_name( string $client_id ): string {
		// In a real implementation, this would be stored in the client data.
		$app_names = array(
			'demo-client' => 'React WordPress OAuth2 Demo',
		);

		return $app_names[ $client_id ] ?? 'Third-Party Application';
	}

	/**
	 * Render consent page HTML
	 *
	 * Generates OAuth2 authorization consent screen with WordPress styling.
	 *
	 * @param string  $app_name              Application name.
	 * @param WP_User $user                  WordPress user.
	 * @param array   $scopes                Requested scopes.
	 * @param string  $client_id             Client identifier.
	 * @param string  $redirect_uri          Redirect URI.
	 * @param string  $state                 State parameter.
	 * @param string  $code_challenge        PKCE code challenge.
	 * @param string  $code_challenge_method PKCE challenge method.
	 * @return string HTML content.
	 */
	private function render_consent_page( string $app_name, WP_User $user, array $scopes, string $client_id, string $redirect_uri, string $state, string $code_challenge = '', string $code_challenge_method = 'S256' ): string {
		$site_name          = get_bloginfo( 'name' );
		$user_name          = $user->display_name ? $user->display_name : $user->user_login;
		$scope_descriptions = wp_auth_oauth2_get_available_scopes();

		ob_start();
		?>
		<!DOCTYPE html>
		<html <?php language_attributes(); ?>>
		<head>
			<meta charset="<?php bloginfo( 'charset' ); ?>">
			<meta name="viewport" content="width=device-width, initial-scale=1.0">
			<title>Authorize <?php echo esc_html( $app_name ); ?> - <?php echo esc_html( $site_name ); ?></title>
			<?php
			// Load WordPress admin CSS.
			wp_admin_css( 'login' );
			wp_admin_css( 'buttons' );
			?>
			<style>
				/* WordPress-styled OAuth Consent (Google-inspired layout) */
				body {
					font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
					background: #f6f7f7;
					margin: 0;
					padding: 20px;
					min-height: 100vh;
					display: flex;
					align-items: center;
					justify-content: center;
				}

				.oauth-container {
					background: #fff;
					border: 1px solid #c3c4c7;
					border-radius: 8px;
					box-shadow: 0 2px 4px rgba(0,0,0,.1);
					max-width: 450px;
					width: 100%;
					padding: 48px 40px 36px;
					box-sizing: border-box;
				}

				.wp-header {
					display: flex;
					align-items: center;
					padding: 0 0 24px;
					border-bottom: 1px solid #e0e0e0;
					margin-bottom: 32px;
				}

				.wp-logo {
					width: 24px;
					height: 24px;
					background: #0073aa;
					border-radius: 3px;
					display: flex;
					align-items: center;
					justify-content: center;
					margin-right: 12px;
					color: #fff;
					font-weight: bold;
					font-size: 14px;
				}

				.wp-header-text {
					font-size: 16px;
					color: #5f6368;
					margin: 0;
				}

				.oauth-title {
					font-size: 24px;
					color: #1d2327;
					margin: 0 0 8px;
					font-weight: 400;
					line-height: 1.3;
				}

				.oauth-subtitle {
					font-size: 16px;
					color: #5f6368;
					margin: 0 0 24px;
					line-height: 1.5;
				}

				.user-account {
					display: flex;
					align-items: center;
					padding: 12px;
					background: #f8f9fa;
					border-radius: 4px;
					margin-bottom: 32px;
				}

				.user-avatar {
					width: 32px;
					height: 32px;
					background: #0073aa;
					border-radius: 50%;
					display: flex;
					align-items: center;
					justify-content: center;
					color: #fff;
					font-weight: 500;
					margin-right: 12px;
				}

				.user-details {
					flex: 1;
				}

				.user-name {
					font-size: 14px;
					color: #1d2327;
					margin: 0 0 2px;
				}

				.user-email {
					font-size: 12px;
					color: #5f6368;
					margin: 0;
				}

				.permissions-intro {
					font-size: 14px;
					color: #1d2327;
					margin: 0 0 20px;
					line-height: 1.5;
				}

				.app-name {
					color: #0073aa;
					font-weight: 500;
				}

				.permissions-list {
					margin-bottom: 32px;
				}

				.permission-item {
					display: flex;
					align-items: flex-start;
					padding: 16px 0;
					border-bottom: 1px solid #f0f0f0;
				}

				.permission-item:last-child {
					border-bottom: none;
				}

				.permission-bullet {
					width: 8px;
					height: 8px;
					background: #0073aa;
					border-radius: 50%;
					margin-right: 16px;
					margin-top: 6px;
					flex-shrink: 0;
				}

				.permission-text {
					font-size: 14px;
					color: #1d2327;
					line-height: 1.5;
				}

				.trust-section {
					background: #f8f9fa;
					border-radius: 4px;
					padding: 16px;
					margin-bottom: 32px;
				}

				.trust-title {
					font-size: 14px;
					font-weight: 500;
					color: #1d2327;
					margin: 0 0 8px;
				}

				.trust-text {
					font-size: 13px;
					color: #5f6368;
					line-height: 1.4;
					margin: 0 0 12px;
				}

				.trust-link {
					color: #0073aa;
					text-decoration: none;
					font-size: 13px;
				}

				.trust-link:hover {
					text-decoration: underline;
				}

				.oauth-actions {
					display: flex;
					justify-content: flex-end;
					gap: 12px;
					padding-top: 16px;
				}

				.btn {
					padding: 8px 24px;
					border-radius: 4px;
					font-size: 14px;
					font-weight: 500;
					cursor: pointer;
					border: 1px solid;
					text-decoration: none;
					display: inline-block;
					text-align: center;
					min-width: 80px;
				}

				.btn-cancel {
					background: transparent;
					color: #0073aa;
					border-color: #c3c4c7;
				}

				.btn-cancel:hover {
					background: #f6f7f7;
				}

				.btn-allow {
					background: #0073aa;
					color: #fff;
					border-color: #0073aa;
				}

				.btn-allow:hover {
					background: #135e96;
					border-color: #135e96;
				}

				@media screen and (max-width: 480px) {
					body {
						padding: 16px;
					}

					.oauth-container {
						padding: 32px 24px 24px;
					}

					.oauth-actions {
						flex-direction: column-reverse;
					}

					.btn {
						width: 100%;
						margin-bottom: 8px;
					}
				}
			</style>
		</head>
		<body>
			<div class="oauth-container">
				<!-- WordPress Header (similar to Google's "Sign in with Google") -->
				<div class="wp-header">
					<div class="wp-logo">W</div>
					<span class="wp-header-text">Sign in with WordPress</span>
				</div>

				<!-- Main Title -->
				<h1 class="oauth-title"><?php echo esc_html( $app_name ); ?> wants to access your WordPress Account</h1>

				<!-- User Account Info -->
				<div class="user-account">
					<div class="user-avatar">
						<?php echo esc_html( strtoupper( substr( $user_name, 0, 1 ) ) ); ?>
					</div>
					<div class="user-details">
						<div class="user-name"><?php echo esc_html( $user_name ); ?></div>
						<div class="user-email"><?php echo esc_html( $user->user_email ); ?></div>
					</div>
				</div>

				<!-- Permissions Introduction -->
				<div class="permissions-intro">
					This will allow <span class="app-name"><?php echo esc_html( $app_name ); ?></span> to:
				</div>

				<!-- Permissions List -->
				<div class="permissions-list">
					<?php foreach ( $scopes as $scope ) : ?>
						<div class="permission-item">
							<div class="permission-bullet"></div>
							<div class="permission-text">
								<?php echo esc_html( $scope_descriptions[ $scope ] ?? $scope ); ?>
							</div>
						</div>
					<?php endforeach; ?>
				</div>

				<!-- Trust Section -->
				<div class="trust-section">
					<div class="trust-title">Make sure you trust <?php echo esc_html( $app_name ); ?></div>
					<div class="trust-text">
						You may be sharing sensitive info with this site or app.
						Learn about how <?php echo esc_html( $app_name ); ?> will handle your data by
						reviewing its terms of service and privacy policies. You can always
						see or remove access in your <a href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>" class="trust-link">WordPress Account</a>.
					</div>
					<a href="#" class="trust-link" onclick="return false;">Learn about the risks</a>
				</div>

				<!-- Actions -->
				<form method="POST" action="">
					<input type="hidden" name="client_id" value="<?php echo esc_attr( $client_id ); ?>">
					<input type="hidden" name="redirect_uri" value="<?php echo esc_attr( $redirect_uri ); ?>">
					<input type="hidden" name="state" value="<?php echo esc_attr( $state ); ?>">
					<input type="hidden" name="scope" value="<?php echo esc_attr( implode( ' ', $scopes ) ); ?>">
					<?php if ( ! empty( $code_challenge ) ) : ?>
						<input type="hidden" name="code_challenge" value="<?php echo esc_attr( $code_challenge ); ?>">
						<input type="hidden" name="code_challenge_method" value="<?php echo esc_attr( $code_challenge_method ); ?>">
					<?php endif; ?>

					<div class="oauth-actions">
						<button type="submit" name="oauth2_consent" value="deny" class="btn btn-cancel">
							Cancel
						</button>
						<button type="submit" name="oauth2_consent" value="approve" class="btn btn-allow">
							Allow
						</button>
					</div>
				</form>
			</div>
		</body>
		</html>
		<?php
		return ob_get_clean();
	}

	/**
	 * Get scope icon
	 *
	 * Returns emoji icon for OAuth2 scope.
	 *
	 * @param string $scope OAuth2 scope.
	 * @return string Emoji icon.
	 */
	private function get_scope_icon( string $scope ): string {
		$icons = array(
			'read'              => '👁️',
			'write'             => '✏️',
			'delete'            => '🗑️',
			'manage_users'      => '👥',
			'upload_files'      => '📁',
			'edit_theme'        => '🎨',
			'moderate_comments' => '💬',
			'view_stats'        => '📊',
		);

		return $icons[ $scope ] ?? '🔧';
	}

	/**
	 * Handle consent response
	 *
	 * Processes user's approval/denial of OAuth2 authorization.
	 *
	 * @param string $client_id              Client identifier.
	 * @param string $redirect_uri           Redirect URI.
	 * @param string $state                  State parameter.
	 * @param array  $scopes                 Requested scopes.
	 * @param int    $user_id                WordPress user ID.
	 * @param string $code_challenge         PKCE code challenge.
	 * @param string $code_challenge_method  PKCE challenge method.
	 * @return void
	 */
	private function handle_consent_response( string $client_id, string $redirect_uri, string $state, array $scopes, int $user_id, string $code_challenge = '', string $code_challenge_method = 'S256' ): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$consent = $_POST['oauth2_consent'] ?? '';

		// Retrieve PKCE params from POST if not passed (from form submission).
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( empty( $code_challenge ) && ! empty( $_POST['code_challenge'] ) ) {
			$code_challenge        = $_POST['code_challenge'];
			$code_challenge_method = $_POST['code_challenge_method'] ?? 'S256';
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		if ( ! empty( $code_challenge_method ) && ! wp_auth_oauth2_validate_code_challenge_method( $code_challenge_method ) ) {
			$this->redirect_with_error( $redirect_uri, 'invalid_request', $state );
			return;
		}

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log(
			'OAuth2 Debug: Handling consent response - ' . wp_json_encode(
				array(
					'consent'      => $consent,
					'client_id'    => $client_id,
					'redirect_uri' => $redirect_uri,
					'state'        => $state,
					'scopes'       => $scopes,
					'user_id'      => $user_id,
					'has_pkce'     => ! empty( $code_challenge ),
				)
			)
		);

		if ( 'approve' !== $consent ) {
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			error_log( 'OAuth2 Debug: Access denied by user' );
			$this->redirect_with_error( $redirect_uri, 'access_denied', $state );
			return;
		}

		// Generate authorization code.
		$code = wp_auth_oauth2_generate_token( 32 );

		// Store authorization code with approved scopes and PKCE params.
		$code_data = array(
			'client_id'    => $client_id,
			'user_id'      => $user_id,
			'redirect_uri' => $redirect_uri,
			'scopes'       => $scopes,
			'created'      => time(),
		);

		// Add PKCE parameters if present.
		if ( ! empty( $code_challenge ) ) {
			$code_data['code_challenge']        = $code_challenge;
			$code_data['code_challenge_method'] = $code_challenge_method;
		}

		set_transient( $this->code_key( $code ), $code_data, self::CODE_TTL );

		// Redirect back to application with authorization code.
		$location = add_query_arg(
			array_filter(
				array(
					'code'  => $code,
					'state' => $state,
				)
			),
			$redirect_uri
		);

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log(
			'OAuth2 Debug: Redirecting to callback with code - ' . wp_json_encode(
				array(
					'code'              => substr( $code, 0, 10 ) . '...',
					'state'             => $state,
					'redirect_location' => $location,
				)
			)
		);

		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
		wp_redirect( $location );
		exit;
	}

	/**
	 * Redirect with OAuth2 error
	 *
	 * Redirects to client with error parameter.
	 *
	 * @param string|null $redirect_uri Redirect URI.
	 * @param string      $error        Error code.
	 * @param string|null $state        State parameter.
	 * @return void
	 */
	private function redirect_with_error( ?string $redirect_uri, string $error, ?string $state ): void {
		if ( ! $redirect_uri ) {
			wp_die( esc_html( "OAuth2 error: $error" ) );
		}

		$params = array_filter(
			array(
				'error' => $error,
				'state' => $state,
			)
		);

		$location = add_query_arg( $params, $redirect_uri );
		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
		wp_redirect( $location );
		exit;
	}

	/**
	 * Add CORS support
	 *
	 * Adds CORS headers to REST API responses for OAuth2 endpoints.
	 *
	 * @return void
	 */
	public function add_cors_support(): void {
		// Keep WordPress core CORS for non-OAuth REST routes, including MCP,
		// Abilities, and discovery. Strict allowlist CORS is applied only to
		// /oauth2/v1/* unless a site overrides wp_auth_oauth2_strict_cors_request.
		add_filter(
			'rest_pre_serve_request',
			array( $this, 'maybe_disable_core_cors_for_oauth' ),
			0,
			4
		);

		add_filter(
			'rest_pre_serve_request',
			function ( $served, $result, $request, $server ) {
				if ( wp_auth_oauth2_request_uses_strict_cors( $request ) ) {
					wp_auth_oauth2_maybe_add_cors_headers();
				}
				return $served;
			},
			15,
			4
		);
	}

	/**
	 * Remove core's reflect-any-origin CORS callback for OAuth routes only.
	 *
	 * @param mixed           $served  Whether the request has already been served.
	 * @param mixed           $result  Dispatch result.
	 * @param WP_REST_Request $request REST request.
	 * @param WP_REST_Server  $server  REST server.
	 * @return mixed Unchanged serve flag.
	 */
	public function maybe_disable_core_cors_for_oauth( $served, $result, $request, $server ) {
		if ( wp_auth_oauth2_request_uses_strict_cors( $request ) ) {
			remove_filter( 'rest_pre_serve_request', 'rest_send_cors_headers', 10 );
		}

		return $served;
	}

	/**
	 * Authorization endpoint
	 *
	 * REST API endpoint for OAuth2 authorization flow.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return mixed Response or redirect.
	 */
	public function authorize_endpoint( WP_REST_Request $request ) {
		wp_auth_oauth2_maybe_add_cors_headers();

		$response_type         = $request->get_param( 'response_type' );
		$client_id             = $request->get_param( 'client_id' );
		$redirect_uri          = $request->get_param( 'redirect_uri' );
		$state                 = $request->get_param( 'state' );
		$code_challenge        = (string) $request->get_param( 'code_challenge' );
		$code_challenge_method = (string) $request->get_param( 'code_challenge_method' );

		if ( 'code' !== $response_type ) {
			return $this->oauth_error_redirect( $redirect_uri, 'unsupported_response_type', $state );
		}

		if ( '' !== $code_challenge_method && ! wp_auth_oauth2_validate_code_challenge_method( $code_challenge_method ) ) {
			return wp_auth_oauth2_error_response(
				'invalid_request',
				'code_challenge_method must be S256',
				400
			);
		}

		if ( '' !== $code_challenge ) {
			$code_challenge_method = '' !== $code_challenge_method ? $code_challenge_method : 'S256';
			if ( ! wp_auth_oauth2_validate_code_challenge_method( $code_challenge_method ) ) {
				return wp_auth_oauth2_error_response(
					'invalid_request',
					'code_challenge_method must be S256',
					400
				);
			}
		}

		$client = $this->get_client( $client_id );
		if ( ! $client ) {
			return $this->oauth_error_redirect( $redirect_uri, 'unauthorized_client', $state );
		}

		if ( ! in_array( $redirect_uri, $client['redirect_uris'], true ) ) {
			return $this->oauth_error_redirect(
				$client['redirect_uris'][0] ?? null,
				'invalid_redirect_uri',
				$state
			);
		}

		if ( ! is_user_logged_in() ) {
			$login_url = wp_login_url( add_query_arg( $request->get_query_params(), rest_url( 'oauth2/v1/authorize' ) ) );
			wp_safe_redirect( $login_url );
			exit;
		}

		$user = wp_get_current_user();
		$code = wp_auth_oauth2_generate_token( 32 );

		$code_data = array(
			'client_id'    => $client_id,
			'user_id'      => $user->ID,
			'redirect_uri' => $redirect_uri,
			'created'      => time(),
		);

		if ( '' !== $code_challenge ) {
			$code_data['code_challenge']        = $code_challenge;
			$code_data['code_challenge_method'] = $code_challenge_method;
		}

		// Store authorization code.
		set_transient(
			$this->code_key( $code ),
			$code_data,
			self::CODE_TTL
		);

		// Auto-approve for demo (in production, show consent screen).
		$location = add_query_arg(
			array_filter(
				array(
					'code'  => $code,
					'state' => $state,
				)
			),
			$redirect_uri
		);

		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- OAuth2 requires redirecting to client redirect_uri.
		wp_redirect( $location );
		exit;
	}

	/**
	 * Token endpoint
	 *
	 * REST API endpoint to exchange authorization code for access token.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response|WP_Error Token response or error.
	 */
	public function token_endpoint( WP_REST_Request $request ) {
		wp_auth_oauth2_maybe_add_cors_headers();

		$grant_type    = $request->get_param( 'grant_type' );
		$code          = $request->get_param( 'code' );
		$redirect_uri  = $request->get_param( 'redirect_uri' );
		$client_id     = $request->get_param( 'client_id' );
		$client_secret = $request->get_param( 'client_secret' );
		$code_verifier = $request->get_param( 'code_verifier' );

		if ( 'refresh_token' === $grant_type ) {
			return $this->handle_refresh_token_grant( $request );
		}

		if ( 'authorization_code' !== $grant_type ) {
			return wp_auth_oauth2_error_response(
				'unsupported_grant_type',
				'Supported grant types are authorization_code and refresh_token',
				400
			);
		}

		if ( empty( $code ) || empty( $redirect_uri ) ) {
			return wp_auth_oauth2_error_response(
				'invalid_request',
				'code and redirect_uri are required for the authorization_code grant',
				400
			);
		}

		$client = $this->get_client( $client_id );
		if ( ! $client ) {
			return wp_auth_oauth2_error_response(
				'invalid_client',
				'Invalid client',
				401
			);
		}

		$code_data = get_transient( $this->code_key( $code ) );
		if ( ! $code_data ) {
			return wp_auth_oauth2_error_response(
				'invalid_grant',
				'Invalid or expired authorization code',
				400
			);
		}

		// Check if PKCE was used in the authorization request.
		$pkce_required = ! empty( $code_data['code_challenge'] );

		if ( $pkce_required ) {
			// PKCE flow: validate code_verifier.
			if ( empty( $code_verifier ) ) {
				return wp_auth_oauth2_error_response(
					'invalid_request',
					'code_verifier is required when PKCE is used',
					400
				);
			}

			$code_challenge        = $code_data['code_challenge'];
			$code_challenge_method = $code_data['code_challenge_method'] ?? 'S256';

			if ( ! wp_auth_oauth2_validate_code_challenge_method( $code_challenge_method ) ) {
				return wp_auth_oauth2_error_response(
					'invalid_request',
					'code_challenge_method must be S256',
					400
				);
			}

			if ( ! wp_auth_oauth2_verify_code_challenge( $code_verifier, $code_challenge, $code_challenge_method ) ) {
				return wp_auth_oauth2_error_response(
					'invalid_grant',
					'Invalid code_verifier',
					400
				);
			}

			// PKCE validated successfully - client_secret not required.
		} else {
			// Traditional flow: require client_secret.
			if ( empty( $client_secret ) ) {
				return wp_auth_oauth2_error_response(
					'invalid_request',
					'client_secret is required when PKCE is not used',
					400
				);
			}

			if ( ! wp_check_password( $client_secret, $client['client_secret'] ) ) {
				return wp_auth_oauth2_error_response(
					'invalid_client',
					'Invalid client credentials',
					401
				);
			}
		}

		if ( $code_data['client_id'] !== $client_id ) {
			return wp_auth_oauth2_error_response(
				'invalid_grant',
				'Authorization code was issued to another client',
				400
			);
		}

		if ( $code_data['redirect_uri'] !== $redirect_uri ) {
			return wp_auth_oauth2_error_response(
				'invalid_grant',
				'Redirect URI does not match',
				400
			);
		}

		// Consume the authorization code.
		delete_transient( $this->code_key( $code ) );

		$approved_scopes = $code_data['scopes'] ?? array( 'read' );
		$access_token    = $this->issue_access_token( (int) $code_data['user_id'], $client_id, $approved_scopes );

		// Generate refresh token.
		$now             = time();
		$refresh_token   = wp_auth_oauth2_generate_token( 64 );
		$refresh_expires = $now + self::REFRESH_TTL;

		// Store refresh token in database.
		$this->store_oauth2_refresh_token( $code_data['user_id'], $refresh_token, $refresh_expires, $client_id, $approved_scopes );

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log(
			'OAuth2 Debug: About to set refresh token cookie - ' . wp_json_encode(
				array(
					'cookie_name' => self::OAUTH2_REFRESH_COOKIE_NAME,
					'expires_at'  => gmdate( 'Y-m-d H:i:s', $refresh_expires ),
					'path'        => '/wp-json/oauth2/v1/',
					'user_id'     => $code_data['user_id'],
					'client_id'   => $client_id,
				)
			)
		);

		// Set refresh token as HttpOnly cookie.
		$cookie_set = wp_auth_oauth2_set_cookie(
			self::OAUTH2_REFRESH_COOKIE_NAME,
			$refresh_token,
			$refresh_expires,
			'/wp-json/oauth2/v1/',
			true,
			true
		);

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log( 'OAuth2 Debug: OAuth2 token exchange successful, cookie set result: ' . ( $cookie_set ? 'SUCCESS' : 'FAILED' ) );

		return wp_auth_oauth2_success_response(
			array(
				'access_token'  => $access_token,
				'token_type'    => 'Bearer',
				'expires_in'    => self::TOKEN_TTL,
				'refresh_token' => $refresh_token,
				'scope'         => implode( ' ', $approved_scopes ),
			),
			'Token generated successfully',
			200
		);
	}

	/**
	 * Handle grant_type=refresh_token on the token endpoint.
	 *
	 * Issues a rotated refresh token and returns a standard OAuth 2.1 JSON body
	 * for non-browser MCP, CLI, and mobile clients. The HttpOnly cookie refresh
	 * endpoint remains available for SPAs.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response|WP_Error Token response or error.
	 */
	private function handle_refresh_token_grant( WP_REST_Request $request ) {
		$refresh_token   = (string) $request->get_param( 'refresh_token' );
		$client_id       = (string) $request->get_param( 'client_id' );
		$client_secret   = $request->get_param( 'client_secret' );
		$requested_scope = $request->get_param( 'scope' );

		if ( '' === $refresh_token || '' === $client_id ) {
			return wp_auth_oauth2_error_response(
				'invalid_request',
				'refresh_token and client_id are required',
				400
			);
		}

		$client = $this->get_client( $client_id );
		if ( ! $client ) {
			return wp_auth_oauth2_error_response(
				'invalid_client',
				'Invalid client',
				401
			);
		}

		if ( ! empty( $client_secret ) && ! wp_check_password( (string) $client_secret, $client['client_secret'] ) ) {
			return wp_auth_oauth2_error_response(
				'invalid_client',
				'Invalid client credentials',
				401
			);
		}

		$token_data = $this->refresh_token_manager->validate( $refresh_token );
		if ( ! $token_data ) {
			return wp_auth_oauth2_error_response(
				'invalid_grant',
				'Invalid or expired refresh token',
				400
			);
		}

		if ( (string) $token_data['client_id'] !== $client_id ) {
			return wp_auth_oauth2_error_response(
				'invalid_grant',
				'Refresh token was issued to another client',
				400
			);
		}

		$user = get_user_by( 'id', $token_data['user_id'] );
		if ( ! $user ) {
			return wp_auth_oauth2_error_response(
				'invalid_grant',
				'User not found',
				400
			);
		}

		$approved_scopes = json_decode( (string) $token_data['scopes'], true );
		if ( ! is_array( $approved_scopes ) || empty( $approved_scopes ) ) {
			$approved_scopes = array( 'read' );
		}

		if ( ! empty( $requested_scope ) ) {
			$requested_scopes = $this->parse_scopes( (string) $requested_scope );
			foreach ( $requested_scopes as $scope ) {
				if ( ! in_array( $scope, $approved_scopes, true ) ) {
					return wp_auth_oauth2_error_response(
						'invalid_scope',
						'Requested scope exceeds the original grant',
						400
					);
				}
			}
			if ( ! empty( $requested_scopes ) ) {
				$approved_scopes = $requested_scopes;
			}
		}

		$access_token      = $this->issue_access_token( (int) $token_data['user_id'], $client_id, $approved_scopes );
		$new_refresh_token = wp_auth_oauth2_generate_token( 64 );
		$refresh_expires   = time() + self::REFRESH_TTL;

		$this->rotate_oauth2_refresh_token(
			$refresh_token,
			$new_refresh_token,
			(int) $token_data['user_id'],
			$refresh_expires,
			$client_id,
			$approved_scopes
		);

		return new WP_REST_Response(
			array(
				'access_token'  => $access_token,
				'token_type'    => 'Bearer',
				'expires_in'    => self::TOKEN_TTL,
				'refresh_token' => $new_refresh_token,
				'scope'         => implode( ' ', $approved_scopes ),
			),
			200
		);
	}

	/**
	 * Userinfo endpoint
	 *
	 * REST API endpoint to retrieve authenticated user information.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response|WP_Error User data or error.
	 */
	public function userinfo_endpoint( WP_REST_Request $request ) {
		wp_auth_oauth2_maybe_add_cors_headers();

		$user = wp_get_current_user();

		if ( ! $user || ! $user->ID ) {
			return wp_auth_oauth2_error_response(
				'unauthorized',
				'Not authenticated',
				401
			);
		}

		// Get scopes from the current access token.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$auth_header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
		$token       = '';
		if ( 0 === stripos( $auth_header, 'Bearer ' ) ) {
			$token = trim( substr( $auth_header, 7 ) );
		}

		$token_data     = get_transient( $this->token_key( $token ) );
		$granted_scopes = $token_data['scopes'] ?? array( 'read' );

		// Build response data based on granted scopes.
		$response_data = array(
			'user_id'        => (string) $user->ID,
			'granted_scopes' => $granted_scopes,
		);

		// Add user info only if 'read' scope is granted.
		if ( in_array( 'read', $granted_scopes, true ) ) {
			$response_data['user'] = wp_auth_oauth2_format_user_data( $user, true );
		}

		// Add management info if 'manage_users' scope is granted.
		if ( in_array( 'manage_users', $granted_scopes, true ) && user_can( $user, 'list_users' ) ) {
			$response_data['capabilities'] = array(
				'can_manage_users' => true,
				'can_edit_users'   => user_can( $user, 'edit_users' ),
				'can_create_users' => user_can( $user, 'create_users' ),
			);
		}

		return wp_auth_oauth2_success_response( $response_data, 'User info retrieved successfully', 200 );
	}

	/**
	 * Refresh token endpoint
	 *
	 * REST API endpoint to generate new access token from refresh token.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response|WP_Error Token response or error.
	 */
	public function refresh_token_endpoint( WP_REST_Request $request ) {
		wp_auth_oauth2_maybe_add_cors_headers();

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$refresh_token = $_COOKIE[ self::OAUTH2_REFRESH_COOKIE_NAME ] ?? '';

		if ( empty( $refresh_token ) ) {
			return wp_auth_oauth2_error_response(
				'missing_refresh_token',
				'Refresh token not found',
				401
			);
		}

		$token_data = $this->validate_oauth2_refresh_token( $refresh_token );

		if ( is_wp_error( $token_data ) ) {
			return $token_data;
		}

		$user = get_user_by( 'id', $token_data['user_id'] );
		if ( ! $user ) {
			return wp_auth_oauth2_error_response(
				'invalid_user',
				'User not found',
				401
			);
		}

		$approved_scopes = json_decode( $token_data['scopes'], true ) ?? array( 'read' );
		$access_token    = $this->issue_access_token( (int) $token_data['user_id'], (string) $token_data['client_id'], $approved_scopes );

		// Optionally rotate refresh token for better security.
		if ( apply_filters( 'wp_auth_oauth2_rotate_oauth2_refresh_token', true ) ) {
			$now               = time();
			$new_refresh_token = wp_auth_oauth2_generate_token( 64 );
			$refresh_expires   = $now + self::REFRESH_TTL;

			// Rotate refresh token (revoke old, create new).
			$this->rotate_oauth2_refresh_token(
				$refresh_token,
				$new_refresh_token,
				$token_data['user_id'],
				$refresh_expires,
				$token_data['client_id'],
				$approved_scopes
			);

			// Set new refresh token cookie.
			wp_auth_oauth2_set_cookie(
				self::OAUTH2_REFRESH_COOKIE_NAME,
				$new_refresh_token,
				$refresh_expires,
				'/wp-json/oauth2/v1/',
				true,
				true
			);
		}

		return wp_auth_oauth2_success_response(
			array(
				'access_token' => $access_token,
				'token_type'   => 'Bearer',
				'expires_in'   => self::TOKEN_TTL,
				'scope'        => implode( ' ', $approved_scopes ),
			),
			'Token refreshed successfully',
			200
		);
	}

	/**
	 * Logout endpoint
	 *
	 * REST API endpoint to revoke refresh token and logout user.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response Logout response.
	 */
	public function logout_endpoint( WP_REST_Request $request ) {
		wp_auth_oauth2_maybe_add_cors_headers();

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$refresh_token = $_COOKIE[ self::OAUTH2_REFRESH_COOKIE_NAME ] ?? '';

		if ( ! empty( $refresh_token ) ) {
			$this->revoke_oauth2_refresh_token( $refresh_token );
		}

		// Delete refresh token cookie.
		wp_auth_oauth2_delete_cookie( self::OAUTH2_REFRESH_COOKIE_NAME, '/wp-json/oauth2/v1/' );

		return wp_auth_oauth2_success_response( array(), 'Logout successful', 200 );
	}

	/**
	 * Revoke endpoint
	 *
	 * REST API endpoint to revoke access or refresh token.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response Revoke response.
	 */
	public function revoke_endpoint( WP_REST_Request $request ) {
		wp_auth_oauth2_maybe_add_cors_headers();

		$token           = $request->get_param( 'token' );
		$token_type_hint = $request->get_param( 'token_type_hint' );

		if ( empty( $token ) ) {
			return wp_auth_oauth2_error_response(
				'invalid_request',
				'Token parameter is required',
				400
			);
		}

		// Attempt to revoke the token.
		if ( 'refresh_token' === $token_type_hint || empty( $token_type_hint ) ) {
			$this->revoke_oauth2_refresh_token( $token );
		}

		// Also try to revoke as access token (transient).
		$this->revoke_token( $token );

		return wp_auth_oauth2_success_response( array(), 'Token revoked successfully', 200 );
	}

	/**
	 * Scopes endpoint
	 *
	 * REST API endpoint to retrieve available OAuth2 scopes.
	 *
	 * @param WP_REST_Request $request REST request.
	 * @return WP_REST_Response Scopes response.
	 */
	public function scopes_endpoint( WP_REST_Request $request ) {
		wp_auth_oauth2_maybe_add_cors_headers();

		$scopes = wp_auth_oauth2_get_available_scopes();

		return wp_auth_oauth2_success_response( $scopes, 'Available scopes retrieved successfully', 200 );
	}

	/**
	 * Issue an access token and store it for this plugin.
	 *
	 * New tokens start with ACCESS_TOKEN_PREFIX. Tokens issued before that
	 * prefix still authenticate while their transient exists.
	 *
	 * @param int    $user_id   User ID.
	 * @param string $client_id Client ID.
	 * @param array  $scopes    Granted scopes.
	 * @return string Access token.
	 */
	public function issue_access_token( int $user_id, string $client_id, array $scopes ): string {
		$access_token = self::ACCESS_TOKEN_PREFIX . wp_auth_oauth2_generate_token( 48 );

		set_transient(
			$this->token_key( $access_token ),
			array(
				'user_id'   => $user_id,
				'client_id' => $client_id,
				'scopes'    => $scopes,
				'created'   => time(),
			),
			self::TOKEN_TTL
		);

		return $access_token;
	}

	/**
	 * Whether this plugin should handle the Bearer token.
	 *
	 * A prefixed token is ours even after it expires. An older unprefixed
	 * token is ours only while its transient is still stored.
	 *
	 * @param string $token Access token.
	 * @return bool
	 */
	public function is_plugin_access_token( string $token ): bool {
		if ( 0 === strpos( $token, self::ACCESS_TOKEN_PREFIX ) ) {
			return true;
		}

		$stored = get_transient( $this->token_key( $token ) );
		return ! empty( $stored );
	}

	/**
	 * Authenticate bearer token
	 *
	 * Validates access token and returns authenticated user.
	 *
	 * @param string $token Access token.
	 * @return true|WP_Error True when the user is set, or an error.
	 */
	public function authenticate_bearer( string $token ) {
		$token_data = get_transient( $this->token_key( $token ) );

		if ( ! $token_data ) {
			return new WP_Error(
				'invalid_token',
				'Invalid or expired access token',
				array( 'status' => 401 )
			);
		}

		$user = get_user_by( 'id', (int) $token_data['user_id'] );
		if ( ! $user ) {
			return new WP_Error(
				'invalid_token_user',
				'User not found',
				array( 'status' => 401 )
			);
		}

		// Store token scopes for later scope validation.
		$this->current_token_scopes = $token_data['scopes'] ?? array();

		$this->debug_log(
			'Bearer authentication successful',
			array(
				'user_id'      => $user->ID,
				'token_scopes' => $this->current_token_scopes,
			)
		);

		// Add scope validation hook for REST API requests.
		add_filter( 'rest_pre_dispatch', array( $this, 'validate_request_scopes' ), 10, 3 );

		wp_set_current_user( $user->ID );
		return true;
	}

	/**
	 * Get OAuth2 client
	 *
	 * Retrieves client configuration by client ID.
	 *
	 * @param string $client_id Client identifier.
	 * @return array|null Client data or null.
	 */
	private function get_client( string $client_id ): ?array {
		if ( empty( $client_id ) ) {
			return null;
		}

		// First try to get clients from admin settings.
		$oauth2_settings = WP_REST_Auth_OAuth2_Admin_Settings::get_oauth2_settings();
		$clients         = $oauth2_settings['clients'] ?? array();

		if ( isset( $clients[ $client_id ] ) ) {
			return $clients[ $client_id ];
		}

		// Fallback to old option for backward compatibility.
		$old_clients = get_option( self::OPTION_CLIENTS, array() );
		return $old_clients[ $client_id ] ?? null;
	}

	/**
	 * Get code transient key
	 *
	 * @param string $code Authorization code.
	 * @return string Transient key.
	 */
	private function code_key( string $code ): string {
		return wp_auth_oauth2_transient_key( 'oauth2_code_', $code );
	}

	/**
	 * Get token transient key
	 *
	 * @param string $token Access token.
	 * @return string Transient key.
	 */
	private function token_key( string $token ): string {
		return wp_auth_oauth2_transient_key( 'oauth2_token_', $token );
	}

	/**
	 * Debug log
	 *
	 * Logs debug messages if debug logging is enabled.
	 *
	 * @param string $message Log message.
	 * @param mixed  $data    Optional data to log.
	 * @return void
	 */
	private function debug_log( string $message, $data = null ) {
		$general_settings = WP_REST_Auth_OAuth2_Admin_Settings::get_general_settings();

		if ( $general_settings['enable_debug_logging'] ) {
			$log_message = 'OAuth2 Debug: ' . $message;
			if ( null !== $data ) {
				$log_message .= ' - ' . wp_json_encode( $data );
			}
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			error_log( $log_message );
		}
	}

	/**
	 * OAuth error redirect
	 *
	 * Redirects to client with OAuth2 error.
	 *
	 * @param string|null $redirect_uri Redirect URI.
	 * @param string      $error        Error code.
	 * @param string|null $state        State parameter.
	 * @return WP_Error|void Error or redirects.
	 */
	private function oauth_error_redirect( ?string $redirect_uri = null, string $error = 'invalid_request', ?string $state = null ) {
		if ( ! $redirect_uri ) {
			return new WP_Error( $error, 'OAuth2 error: ' . $error, array( 'status' => 400 ) );
		}

		$params = array_filter(
			array(
				'error' => $error,
				'state' => $state,
			)
		);

		$location = add_query_arg( $params, $redirect_uri );

		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
		wp_redirect( $location );
		exit;
	}

	/**
	 * Upsert OAuth2 client
	 *
	 * Creates or updates OAuth2 client configuration.
	 *
	 * @param string $client_id      Client identifier.
	 * @param string $client_secret  Client secret.
	 * @param array  $redirect_uris  Allowed redirect URIs.
	 * @return void
	 */
	public static function upsert_client( string $client_id, string $client_secret, array $redirect_uris ): void {
		$clients = get_option( self::OPTION_CLIENTS, array() );

		$clients[ $client_id ] = array(
			'client_secret' => wp_hash_password( $client_secret ),
			'redirect_uris' => array_values( $redirect_uris ),
		);

		update_option( self::OPTION_CLIENTS, $clients );
	}

	/**
	 * Get all OAuth2 clients
	 *
	 * @return array Clients array.
	 */
	public function get_clients(): array {
		return get_option( self::OPTION_CLIENTS, array() );
	}

	/**
	 * Revoke access token
	 *
	 * @param string $access_token Access token to revoke.
	 * @return bool True if revoked.
	 */
	public function revoke_token( string $access_token ): bool {
		return delete_transient( $this->token_key( $access_token ) );
	}

	/**
	 * Clean expired authorization codes
	 *
	 * Placeholder for custom cleanup. Transients auto-cleaned by WordPress.
	 *
	 * @return void
	 */
	public function clean_expired_codes(): void {
		// Transients are automatically cleaned by WordPress.
		// This is a placeholder for custom cleanup if needed.
	}

	/**
	 * Validate redirect URI
	 *
	 * Checks if redirect URI is registered for client.
	 *
	 * @param string $client_id    Client identifier.
	 * @param string $redirect_uri Redirect URI to validate.
	 * @return bool True if valid.
	 */
	public function validate_redirect_uri( string $client_id, string $redirect_uri ): bool {
		$client = $this->get_client( $client_id );

		if ( ! $client ) {
			return false;
		}

		return in_array( $redirect_uri, $client['redirect_uris'], true );
	}

	/**
	 * Validate OAuth2 token scopes
	 *
	 * Validates that current OAuth2 token has required scopes for API request.
	 *
	 * @param mixed           $result  Dispatch result.
	 * @param WP_REST_Server  $server  REST server instance.
	 * @param WP_REST_Request $request REST request.
	 * @return mixed Result or error.
	 */
	public function validate_request_scopes( $result, $server, $request ) {
		// Skip validation if there's already an error.
		if ( is_wp_error( $result ) ) {
			return $result;
		}

		$route  = $request->get_route();
		$method = $request->get_method();

		if ( $this->is_scope_exempt_route( $route ) ) {
			return $result;
		}

		// Debug logging.
		$this->debug_log(
			'Validating request',
			array(
				'route'        => $route,
				'method'       => $method,
				'token_scopes' => $this->current_token_scopes,
			)
		);

		// Get required scopes for this endpoint.
		$required_scopes = $this->get_endpoint_required_scopes( $route, $method );

		/**
		 * Filters the OAuth2 scopes required for a REST route.
		 *
		 * Return a non-empty array of scope names to allow a custom namespace.
		 * An empty array keeps the fail-closed default for unmapped routes.
		 *
		 * @param array           $required_scopes Required scopes.
		 * @param string          $route           REST route.
		 * @param string          $method          HTTP method.
		 * @param WP_REST_Request $request         REST request.
		 */
		$required_scopes = apply_filters( 'wp_auth_oauth2_required_scopes', $required_scopes, $route, $method, $request );
		if ( ! is_array( $required_scopes ) ) {
			$required_scopes = array();
		}

		$this->debug_log(
			'Required scopes determined',
			array(
				'method'          => $method,
				'route'           => $route,
				'required_scopes' => $required_scopes,
			)
		);

		if ( empty( $required_scopes ) ) {
			$this->debug_log( 'Access DENIED - unmapped route is fail-closed' );

			return new WP_Error(
				'rest_forbidden_scope',
				sprintf(
					'Insufficient OAuth2 scope. This %s request to %s is not mapped to an allowed scope.',
					$method,
					$route
				),
				array(
					'status'          => 403,
					'oauth2_error'    => 'insufficient_scope',
					'required_scopes' => array(),
					'token_scopes'    => $this->current_token_scopes,
					'request_method'  => $method,
					'request_route'   => $route,
					'help'            => 'Map this REST namespace with the wp_auth_oauth2_required_scopes filter or request a token with a matching scope.',
				)
			);
		}

		// Check if token has at least one required scope.
		$has_required_scope = false;
		foreach ( $required_scopes as $required_scope ) {
			if ( in_array( $required_scope, $this->current_token_scopes, true ) ) {
				$has_required_scope = true;
				break;
			}
		}

		if ( ! $has_required_scope ) {
			$this->debug_log( 'Access DENIED - insufficient scope' );

			$error_message = sprintf(
				'Insufficient OAuth2 scope. This %s request to %s requires one of the following scopes: [%s]. Your access token only has: [%s]. Please request additional permissions.',
				$method,
				$route,
				implode( ', ', $required_scopes ),
				implode( ', ', $this->current_token_scopes ? $this->current_token_scopes : array( 'none' ) )
			);

			return new WP_Error(
				'rest_forbidden_scope',
				$error_message,
				array(
					'status'          => 403,
					'oauth2_error'    => 'insufficient_scope',
					'required_scopes' => $required_scopes,
					'token_scopes'    => $this->current_token_scopes,
					'request_method'  => $method,
					'request_route'   => $route,
					'help'            => 'Re-authenticate with broader scopes or contact the application developer.',
				)
			);
		}

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log( 'OAuth2 Debug: Access GRANTED - scope validation passed' );
		return $result;
	}

	/**
	 * Get endpoint required scopes
	 *
	 * Maps API endpoints to required OAuth2 scopes.
	 *
	 * @param string $route  Request route.
	 * @param string $method Request method.
	 * @return array Required scopes.
	 */
	private function get_endpoint_required_scopes( string $route, string $method ): array {
		// WordPress REST API endpoint scope mappings.
		$endpoint_scopes = array(
			// Posts endpoints.
			'GET:/wp/v2/posts'           => array( 'read' ),
			'POST:/wp/v2/posts'          => array( 'write' ),
			'PUT:/wp/v2/posts/*'         => array( 'write' ),
			'PATCH:/wp/v2/posts/*'       => array( 'write' ),
			'DELETE:/wp/v2/posts/*'      => array( 'delete' ),

			// User endpoints.
			'GET:/wp/v2/users'           => array( 'read' ),
			'GET:/wp/v2/users/*'         => array( 'read' ),
			'GET:/wp/v2/users/me'        => array( 'read' ),
			'POST:/wp/v2/users'          => array( 'manage_users' ),
			'PUT:/wp/v2/users/*'         => array( 'manage_users' ),
			'DELETE:/wp/v2/users/*'      => array( 'manage_users' ),

			// Media endpoints - reading media info should only require 'read'.
			'GET:/wp/v2/media'           => array( 'read' ),
			'GET:/wp/v2/media/*'         => array( 'read' ),
			'POST:/wp/v2/media'          => array( 'upload_files' ),
			'PUT:/wp/v2/media/*'         => array( 'upload_files' ),
			'DELETE:/wp/v2/media/*'      => array( 'upload_files' ),

			// Comments endpoints.
			'GET:/wp/v2/comments'        => array( 'read' ),
			'POST:/wp/v2/comments'       => array( 'moderate_comments' ),
			'PUT:/wp/v2/comments/*'      => array( 'moderate_comments' ),
			'DELETE:/wp/v2/comments/*'   => array( 'moderate_comments' ),

			// Categories/Tags endpoints.
			'GET:/wp/v2/categories'      => array( 'read' ),
			'POST:/wp/v2/categories'     => array( 'manage_categories' ),
			'PUT:/wp/v2/categories/*'    => array( 'manage_categories' ),
			'DELETE:/wp/v2/categories/*' => array( 'manage_categories' ),

			'GET:/wp/v2/tags'            => array( 'read' ),
			'POST:/wp/v2/tags'           => array( 'manage_categories' ),
			'PUT:/wp/v2/tags/*'          => array( 'manage_categories' ),
			'DELETE:/wp/v2/tags/*'       => array( 'manage_categories' ),

			// MCP adapter routes.
			'GET:/mcp'                   => array( 'mcp' ),
			'POST:/mcp'                  => array( 'mcp' ),
			'DELETE:/mcp'                => array( 'mcp' ),
			'GET:/mcp/*'                 => array( 'mcp' ),
			'POST:/mcp/*'                => array( 'mcp' ),
			'DELETE:/mcp/*'              => array( 'mcp' ),
		);

		$route_pattern = $method . ':' . $route;

		// Try exact match first.
		if ( isset( $endpoint_scopes[ $route_pattern ] ) ) {
			return $endpoint_scopes[ $route_pattern ];
		}

		// Try wildcard matches for routes with IDs.
		foreach ( $endpoint_scopes as $pattern => $scopes ) {
			if ( false !== strpos( $pattern, '*' ) ) {
				$regex_pattern = str_replace( array( '*', '/' ), array( '[^/]+', '\/' ), $pattern );
				if ( preg_match( '/^' . $regex_pattern . '$/', $route_pattern ) ) {
					return $scopes;
				}
			}
		}

		$normalized_route = wp_auth_oauth2_normalize_rest_route( $route );

		if ( '/mcp' === $normalized_route || 0 === strpos( $normalized_route, '/mcp/' ) ) {
			return array( 'mcp' );
		}

		if ( '/wp-abilities/v1' === $normalized_route || 0 === strpos( $normalized_route, '/wp-abilities/v1/' ) ) {
			if ( $this->is_abilities_execute_route( $normalized_route, $method ) ) {
				return array( 'abilities:execute' );
			}

			return array( 'abilities:read' );
		}

		// Keep existing SPA flows working for unlisted core content routes.
		if ( 0 === strpos( $normalized_route, '/wp/v2/' ) || '/wp/v2' === $normalized_route ) {
			$method = strtoupper( $method );
			if ( in_array( $method, array( 'GET', 'HEAD', 'OPTIONS' ), true ) ) {
				return array( 'read' );
			}
			if ( 'DELETE' === $method ) {
				return array( 'delete' );
			}

			return array( 'write' );
		}

		return array(); // Unmapped routes fail closed.
	}

	/**
	 * Whether a route skips OAuth2 scope checks.
	 *
	 * Protocol endpoints stay reachable with any valid access token. Site owners
	 * can exempt additional routes with wp_auth_oauth2_scope_exempt_route.
	 *
	 * @param string $route REST route.
	 * @return bool True when scope checks should be skipped.
	 */
	private function is_scope_exempt_route( string $route ): bool {
		$normalized_route = wp_auth_oauth2_normalize_rest_route( $route );
		$exempt           = ( '/' === $normalized_route || '/oauth2/v1' === $normalized_route || 0 === strpos( $normalized_route, '/oauth2/v1/' ) );

		/**
		 * Filters whether a REST route is exempt from OAuth2 scope checks.
		 *
		 * @param bool   $exempt Whether the route is exempt.
		 * @param string $route  Normalized REST route.
		 */
		return (bool) apply_filters( 'wp_auth_oauth2_scope_exempt_route', $exempt, $normalized_route );
	}

	/**
	 * Whether an Abilities route executes an ability rather than reading metadata.
	 *
	 * GET /wp-abilities/v1/abilities/{name}/run is an execution endpoint.
	 *
	 * @param string $route  Normalized REST route.
	 * @param string $method HTTP method.
	 * @return bool True when the abilities:execute scope is required.
	 */
	private function is_abilities_execute_route( string $route, string $method ): bool {
		$method = strtoupper( $method );
		if ( ! in_array( $method, array( 'GET', 'HEAD', 'OPTIONS' ), true ) ) {
			return true;
		}

		return (bool) preg_match( '#/run$#', $route );
	}

	/**
	 * Store OAuth2 refresh token
	 *
	 * Stores refresh token in database with expiration and metadata.
	 *
	 * @param int    $user_id       WordPress user ID.
	 * @param string $refresh_token Refresh token.
	 * @param int    $expires_at    Expiration timestamp.
	 * @param string $client_id     Client identifier.
	 * @param array  $scopes        OAuth2 scopes.
	 * @return bool True if stored successfully.
	 */
	private function store_oauth2_refresh_token( int $user_id, string $refresh_token, int $expires_at, string $client_id, array $scopes ): bool {
		return $this->refresh_token_manager->store(
			$user_id,
			$refresh_token,
			$expires_at,
			array(
				'client_id' => $client_id,
				'scopes'    => wp_json_encode( $scopes ),
			)
		);
	}

	/**
	 * Validate OAuth2 refresh token
	 *
	 * Validates refresh token and returns token data.
	 *
	 * @param string $refresh_token Refresh token.
	 * @return array|WP_Error Token data or error.
	 */
	private function validate_oauth2_refresh_token( string $refresh_token ) {
		$token_data = $this->refresh_token_manager->validate( $refresh_token );

		if ( ! $token_data ) {
			return new WP_Error(
				'invalid_refresh_token',
				'Invalid or expired refresh token',
				array( 'status' => 401 )
			);
		}

		return $token_data;
	}

	/**
	 * Rotate OAuth2 refresh token
	 *
	 * Revokes old refresh token and creates new one for enhanced security.
	 *
	 * @param string $old_token   Old refresh token to revoke.
	 * @param string $new_token   New refresh token.
	 * @param int    $user_id     WordPress user ID.
	 * @param int    $expires_at  Expiration timestamp.
	 * @param string $client_id   Client identifier.
	 * @param array  $scopes      OAuth2 scopes.
	 * @return bool True if rotated successfully.
	 */
	private function rotate_oauth2_refresh_token( string $old_token, string $new_token, int $user_id, int $expires_at, string $client_id, array $scopes ): bool {
		return $this->refresh_token_manager->rotate(
			$old_token,
			$new_token,
			$user_id,
			$expires_at,
			array(
				'client_id' => $client_id,
				'scopes'    => wp_json_encode( $scopes ),
			)
		);
	}

	/**
	 * Revoke OAuth2 refresh token
	 *
	 * Revokes refresh token to prevent further use.
	 *
	 * @param string $refresh_token Refresh token to revoke.
	 * @return bool True if revoked successfully.
	 */
	private function revoke_oauth2_refresh_token( string $refresh_token ): bool {
		return $this->refresh_token_manager->revoke( $refresh_token );
	}
}
