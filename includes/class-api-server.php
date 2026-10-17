<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit; // Direct access not allowed
}

/**
 * WordPress REST endpoints (read-only).
 * Namespace: /wp-json/wsc/v1/
 *
 *   GET /info   — WP version, active plugins, theme, capabilities
 *   GET /files  — recursive file list with SHA-256 hashes
 *   GET /file   — single file content (param: path, or p = base64url(path) — "file_b64")
 *   GET /db     — read-only DB scan (suspicious options/users/cron/posts, pre-filtered)
 *
 * Every endpoint requires a valid HMAC-SHA256 signature. Files are read byte by byte,
 * never executed or interpreted.
 */
class GENISECO_Api_Server
{
    private const NAMESPACE = 'wsc/v1';

    // Announced by /info so the scanner can pick a transport without probing.
    private const CAPABILITIES = ['file_b64'];

    // Host firewalls (ModSecurity/Imunify/LiteSpeed) answer 403 as soon as the URL
    // contains "wp-config.php" or ".htaccess" — exactly the files malware targets.
    // `p` carries the same relative path base64url-encoded so it never appears in
    // clear; it is still part of the signed canonical query, so it cannot be swapped.
    private const MAX_ENCODED_PATH_LENGTH = 4096;

    // Promotion de constructeur = PHP 8.0 (OK, cf. Requires PHP). NE PAS ajouter le mot-clé
    // d'immutabilité PHP 8.1 ici : il provoquait une erreur FATALE de parsing sur les sites
    // en PHP 8.0 exact (le garde-fou 8.0 laissait charger ce fichier, puis 8.0 ne le connaît pas).
    public function __construct(
        private GENISECO_Hmac_Auth $auth,
        private GENISECO_File_Manager $files,
        private ?GENISECO_Db_Scanner $db = null,
    ) {}

    public function register_routes(): void
    {
        add_action('rest_api_init', function () {
            register_rest_route(self::NAMESPACE, '/info', [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [$this, 'handle_info'],
                'permission_callback' => [$this, 'check_hmac'],
            ]);

            register_rest_route(self::NAMESPACE, '/files', [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [$this, 'handle_files'],
                'permission_callback' => [$this, 'check_hmac'],
                'args'                => [
                    'root' => [
                        'type'              => 'string',
                        'default'           => '',
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                ],
            ]);

            register_rest_route(self::NAMESPACE, '/file', [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [$this, 'handle_file'],
                'permission_callback' => [$this, 'check_hmac'],
                // Exactly one of `path` (legacy) or `p` is required — checked in
                // handle_file, i.e. AFTER the HMAC check, so unauthenticated callers
                // learn nothing about the parameter format.
                'args'                => [
                    'path' => [
                        'type'              => 'string',
                        'required'          => false,
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                    'p'    => [
                        'type'     => 'string',
                        'required' => false,
                    ],
                ],
            ]);

            // Read-only DB scan. Pre-filtered and redacted on the plugin side.
            if ($this->db !== null) {
                register_rest_route(self::NAMESPACE, '/db', [
                    'methods'             => WP_REST_Server::READABLE,
                    'callback'            => [$this, 'handle_db_scan'],
                    'permission_callback' => [$this, 'check_hmac'],
                ]);
            }
        });
    }

    public function check_hmac(WP_REST_Request $request): bool|WP_Error
    {
        if (!$this->auth->verify($request)) {
            return new WP_Error('geniseco_unauthorized', 'Invalid or missing HMAC signature.', ['status' => 401]);
        }
        return true;
    }

    public function handle_info(WP_REST_Request $request): WP_REST_Response
    {
        $raw_plugins = get_option('active_plugins', []);
        $theme       = wp_get_theme();

        $plugins_with_versions = [];
        foreach ((array) $raw_plugins as $plugin_file) {
            $slug = explode('/', (string) $plugin_file)[0];
            $data = function_exists('get_plugin_data')
                ? get_plugin_data(WP_PLUGIN_DIR . '/' . $plugin_file, false, false)
                : [];
            $plugins_with_versions[] = [
                'slug'    => $slug,
                'file'    => $plugin_file,
                'version' => $data['Version'] ?? null,
                'name'    => $data['Name'] ?? $slug,
            ];
        }

        return new WP_REST_Response([
            'wp_version'              => get_bloginfo('version'),
            'php_version'             => PHP_VERSION,
            'active_plugins'          => array_values((array) $raw_plugins),
            'active_plugins_extended' => $plugins_with_versions,
            'active_theme'            => [
                'name'    => $theme->get('Name'),
                'version' => $theme->get('Version'),
                'slug'    => get_stylesheet(),
            ],
            'site_url'                => get_site_url(),
            'abspath'                 => '', // Intentionally empty — relative paths only.
            'plugin_version'          => GENISECO_VERSION,
            'capabilities'            => self::CAPABILITIES,
        ], 200);
    }

    public function handle_files(WP_REST_Request $request): WP_REST_Response
    {
        $root  = $request->get_param('root') ?? '';
        $files = $this->files->list_files((string) $root);
        return new WP_REST_Response(['files' => $files, 'count' => count($files)], 200);
    }

    public function handle_file(WP_REST_Request $request): WP_REST_Response|WP_Error
    {
        $legacy  = $request->get_param('path');
        $encoded = $request->get_param('p');

        if (($legacy === null) === ($encoded === null)) {
            return new WP_Error('geniseco_bad_request', 'Exactly one of "path" or "p" is required.', ['status' => 400]);
        }

        if ($encoded !== null) {
            $path = $this->decode_path_param((string) $encoded);
            if ($path === null) {
                return new WP_Error('geniseco_bad_request', 'Invalid "p" parameter.', ['status' => 400]);
            }
        } else {
            $path = (string) $legacy;
        }

        // Same read path for both transports: ABSPATH confinement, secret files
        // refused (is_secret_file), size cap, wp-config.php redaction.
        $content = $this->files->read_file($path);

        if ($content === null) {
            return new WP_Error('geniseco_not_found', 'File not found or not readable.', ['status' => 404]);
        }

        $body = [
            'content' => base64_encode($content),
            'size'    => strlen($content),
        ];
        // Never echo the clear-text path in "p" mode: some firewalls also inspect
        // response bodies, and the caller already knows which file it asked for.
        if ($encoded === null) {
            $body = ['path' => $path] + $body;
        }

        return new WP_REST_Response($body, 200);
    }

    /**
     * Decodes `p` = base64url(relative path), unpadded (RFC 4648 §5).
     * Returns null on anything but the canonical alphabet, a non-UTF-8 path or a NUL byte.
     */
    private function decode_path_param(string $encoded): ?string
    {
        if (
            $encoded === ''
            || strlen($encoded) > self::MAX_ENCODED_PATH_LENGTH
            || preg_match('/^[A-Za-z0-9_-]+$/', $encoded) !== 1
        ) {
            return null;
        }

        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);
        if (
            $decoded === false
            || $decoded === ''
            || str_contains($decoded, "\0")
            || preg_match('//u', $decoded) !== 1
        ) {
            return null;
        }

        return $decoded;
    }

    public function handle_db_scan(WP_REST_Request $request): WP_REST_Response|WP_Error
    {
        if ($this->db === null) {
            return new WP_Error('geniseco_not_found', 'DB scan not available.', ['status' => 404]);
        }
        return new WP_REST_Response($this->db->scan(), 200);
    }
}
