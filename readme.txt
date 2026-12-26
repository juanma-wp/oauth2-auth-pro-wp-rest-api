=== OAuth2 Auth Pro WP REST API ===
Contributors: juanmaguitar
Tags: oauth2, authentication, rest-api, pkce, security
Requires at least: 6.2
Tested up to: 7.2
Stable tag: 1.0.1
Requires PHP: 7.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

OAuth2 authentication for headless WordPress, SPAs, and mobile apps.

== Description ==

Authorization Code flow with PKCE, refresh-token rotation, and a small admin screen for OAuth clients.

== Changelog ==

= 1.0.1 =
* Security: require an exact registered redirect URI and a known client before any authorization redirect. Untrusted requests fail on this site.
* Security: REST `/oauth2/v1/authorize` no longer auto-approves. It sends the user through login and the consent screen.
* Security: PKCE is required for every authorization request. Only `S256` is accepted. `plain` and missing challenges are rejected.
* Security: the consent form now checks a nonce and requires a signed-in user with the `read` capability.
* Security: OAuth access tokens are denied on REST routes that are not mapped to a scope.
* Security: authorize, token, refresh, revoke, and logout are rate limited.
* Security: debug logging is opt-in and redacts tokens, cookies, secrets, and authorization codes.
* Security: authorization codes are single-use, refresh tokens always rotate, and reuse of a rotated refresh token revokes that client session.
* Security: `state` is required on authorization requests.

== Upgrade Notice ==

= 1.0.1 =
Clients must send `state`, `code_challenge`, `code_challenge_method=S256`, and `code_verifier`. REST authorize no longer returns a code without consent. Unmapped REST routes now return 403 for OAuth tokens.

= 1.0.0 =
* Initial release.
