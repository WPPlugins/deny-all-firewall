<?php

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Cache-Control: post-check=0, pre-check=0', false);
header('Pragma: no-cache');
header('Content-Type: text/html; charset=UTF-8');
header('X-Content-Type-Options: nosniff');
http_response_code(403);

if (!defined('ABSPATH')) {

    if (!isset($_SERVER['REQUEST_URI'])) {
        exit;
    }

    // This standalone endpoint intentionally does not load WordPress. The helper
    // only uses ABSPATH as a direct-access guard, not as the WordPress root.
    define('ABSPATH', __DIR__ . '/');

}

require_once __DIR__ . '/includes/class-deny-all-firewall-helpers.php';

$deny_all_firewall_content_dir = dirname(dirname(__DIR__)) . '/deny-all-firewall';
$deny_all_firewall_data = array();
$deny_all_firewall_data_path = $deny_all_firewall_content_dir . '/403.json';

if (file_exists($deny_all_firewall_data_path)) {

    $deny_all_firewall_data_contents = file_get_contents($deny_all_firewall_data_path);
    $deny_all_firewall_decoded_data = json_decode($deny_all_firewall_data_contents, true);

    if (is_array($deny_all_firewall_decoded_data)) {

        $deny_all_firewall_data = $deny_all_firewall_decoded_data;

    }

}

// Server variables are not slashed, and WordPress is intentionally not loaded here.
// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
$deny_all_firewall_request_uri = preg_replace('/[[:cntrl:]]/', '', (string) $_SERVER['REQUEST_URI']);
$deny_all_firewall_request_uri = substr($deny_all_firewall_request_uri, 0, 4096);
$deny_all_firewall_escaped_request_uri = htmlspecialchars(
    $deny_all_firewall_request_uri,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

/*
 * Record a deliberately narrow set of high-confidence hostile requests. This
 * stays in the standalone 403 path: it neither loads WordPress nor changes the
 * response if detection or logging fails.
 */
$deny_all_firewall_raw_path = explode('?', $deny_all_firewall_request_uri, 2)[0];
$deny_all_firewall_raw_path = '' === $deny_all_firewall_raw_path ? '/' : $deny_all_firewall_raw_path;
$deny_all_firewall_matched_path = false;

if (
    strlen($deny_all_firewall_raw_path) <= 2048 &&
    false === strpos($deny_all_firewall_raw_path, '#') &&
    !preg_match('/%(?![0-9A-Fa-f]{2})/', $deny_all_firewall_raw_path)
) {

    $deny_all_firewall_decoded_path = rawurldecode($deny_all_firewall_raw_path);
    $deny_all_firewall_paths = array($deny_all_firewall_raw_path);

    if (
        $deny_all_firewall_decoded_path !== $deny_all_firewall_raw_path &&
        false === strpos($deny_all_firewall_decoded_path, '?') &&
        false === strpos($deny_all_firewall_decoded_path, '#')
    ) {

        // Prefer the decoded representation so matched_path is consistent even
        // when only part of an otherwise recognisable path was encoded.
        $deny_all_firewall_paths = array($deny_all_firewall_decoded_path, $deny_all_firewall_raw_path);

    }

    $deny_all_firewall_git_paths = array(
        '/.git/config',
        '/.git/HEAD',
        '/.git/index',
        '/.git/logs/HEAD',
        '/.git/logs/refs/heads/main',
        '/.git/logs/refs/remotes/origin/main',
        '/.git/logs/refs/remotes/origin/master',
        '/.git/refs/heads/main',
    );
    $deny_all_firewall_secret_paths = array(
        '/.env', '/.env.local', '/.env.production', '/.env.prod',
        '/.env.development', '/.env.dev', '/.env.staging', '/.env.test',
        '/admin/.env', '/api/.env', '/app/.env', '/application/.env',
        '/backend/.env', '/config/.env', '/core/.env', '/docker/.env',
        '/laravel/.env', '/public/.env', '/web/.env', '/.aws/credentials',
        '/.aws/config', '/aws/.env', '/.s3cfg', '/terraform.tfstate',
        '/terraform.tfstate.backup', '/ALFA_DATA/alfacgiapi/perl.alfa',
        '/alfacgiapi/perl.alfa', '/wso.php', '/zwso.php', '/c99.php',
        '/dragonshell.php', '/oxshell.php', '/shellalfa.php', '/images/wso.php',
        '/wp-content/wso.php', '/wp-admin/includes/xleet-shell.php',
    );
    $deny_all_firewall_phpunit_suffixes = array(
        '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
        '/vendor/phpunit/phpunit/Util/PHP/eval-stdin.php',
    );
    $deny_all_firewall_core_php_exclusions = array(
        '#^/wp-admin/maint/repair\.php(?:/.*)?$#i',
        '#^/wp-includes/js/tinymce/wp-tinymce\.php(?:/.*)?$#i',
        '#^/wp-includes/ms-files\.php(?:/.*)?$#i',
    );

    foreach (array_unique($deny_all_firewall_paths) as $deny_all_firewall_path) {

        foreach ($deny_all_firewall_git_paths as $deny_all_firewall_git_path) {

            if (
                strlen($deny_all_firewall_path) === strlen($deny_all_firewall_git_path) &&
                0 === strncasecmp($deny_all_firewall_path, '/.git/', 6) &&
                substr($deny_all_firewall_path, 6) === substr($deny_all_firewall_git_path, 6)
            ) {

                $deny_all_firewall_matched_path = $deny_all_firewall_git_path;
                break 2;

            }

        }

        if (in_array($deny_all_firewall_path, $deny_all_firewall_secret_paths, true)) {

            $deny_all_firewall_matched_path = $deny_all_firewall_path;
            break;

        }

        foreach ($deny_all_firewall_phpunit_suffixes as $deny_all_firewall_phpunit_suffix) {

            if (substr($deny_all_firewall_path, -strlen($deny_all_firewall_phpunit_suffix)) === $deny_all_firewall_phpunit_suffix) {

                $deny_all_firewall_matched_path = $deny_all_firewall_path;
                break 2;

            }

        }

        $deny_all_firewall_excluded_core_php = false;

        foreach ($deny_all_firewall_core_php_exclusions as $deny_all_firewall_core_php_exclusion) {

            if (preg_match($deny_all_firewall_core_php_exclusion, $deny_all_firewall_path)) {

                $deny_all_firewall_excluded_core_php = true;
                break;

            }

        }

        if ($deny_all_firewall_excluded_core_php) {

            break;

        }

        if (
            preg_match('#^/wp-admin/(?:includes|css|js|images|maint)/.+\.php(?:/.*)?$#i', $deny_all_firewall_path) ||
            preg_match('#^/wp-includes/.+\.php(?:/.*)?$#i', $deny_all_firewall_path)
        ) {

            $deny_all_firewall_matched_path = $deny_all_firewall_path;
            break;

        }

    }

    // Traversal detection gets one additional, explicitly bounded decode so
    // observed double-encoded slashes can be recognised without recursive decoding.
    if (
        false === $deny_all_firewall_matched_path &&
        preg_match('/(?:\.\.|%2e|%252e)/i', $deny_all_firewall_raw_path)
    ) {

        $deny_all_firewall_traversal_paths = $deny_all_firewall_paths;
        $deny_all_firewall_twice_decoded_path = rawurldecode($deny_all_firewall_decoded_path);

        if (
            $deny_all_firewall_twice_decoded_path !== $deny_all_firewall_decoded_path &&
            false === strpos($deny_all_firewall_twice_decoded_path, '?') &&
            false === strpos($deny_all_firewall_twice_decoded_path, '#')
        ) {

            $deny_all_firewall_traversal_paths[] = $deny_all_firewall_twice_decoded_path;

        }

        foreach (array_unique($deny_all_firewall_traversal_paths) as $deny_all_firewall_traversal_path) {

            $deny_all_firewall_segments = explode('/', str_replace('\\', '/', $deny_all_firewall_traversal_path));
            $deny_all_firewall_resolved_segments = array();

            foreach ($deny_all_firewall_segments as $deny_all_firewall_segment) {

                if ('' === $deny_all_firewall_segment || '.' === $deny_all_firewall_segment) {

                    continue;

                }

                if ('..' === $deny_all_firewall_segment) {

                    array_pop($deny_all_firewall_resolved_segments);

                } else {

                    $deny_all_firewall_resolved_segments[] = $deny_all_firewall_segment;

                }

            }

            $deny_all_firewall_resolved_path = '/' . implode('/', $deny_all_firewall_resolved_segments);

            if (in_array($deny_all_firewall_resolved_path, array('/.aws/credentials', '/.env', '/sendgrid/.env'), true)) {

                $deny_all_firewall_matched_path = $deny_all_firewall_resolved_path;
                break;

            }

        }

    }

}

if (false !== $deny_all_firewall_matched_path) {

    $deny_all_firewall_client_ip = Deny_All_Firewall_Helpers::client_ip();
    $deny_all_firewall_packed_ip = $deny_all_firewall_client_ip ? @inet_pton($deny_all_firewall_client_ip) : false;
    $deny_all_firewall_client_ip = false !== $deny_all_firewall_packed_ip
        ? inet_ntop($deny_all_firewall_packed_ip)
        : false;

    if (false !== $deny_all_firewall_client_ip && is_dir($deny_all_firewall_content_dir)) {

        // WordPress is intentionally unavailable, so read the server-provided
        // value through PHP's input filter before constraining it to an HTTP token.
        $deny_all_firewall_method = filter_input(INPUT_SERVER, 'REQUEST_METHOD', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
        $deny_all_firewall_method = $deny_all_firewall_method
            ? strtoupper($deny_all_firewall_method)
            : 'UNKNOWN';
        $deny_all_firewall_method = preg_match('/^[A-Z]{1,16}$/', $deny_all_firewall_method)
            ? $deny_all_firewall_method
            : 'UNKNOWN';
        $deny_all_firewall_event = json_encode(
            array(
                'observed_at' => gmdate('Y-m-d\TH:i:s\Z'),
                'client_ip' => $deny_all_firewall_client_ip,
                'matched_path' => $deny_all_firewall_matched_path,
                'method' => $deny_all_firewall_method,
            ),
            JSON_UNESCAPED_SLASHES
        );
        $deny_all_firewall_lock_path = $deny_all_firewall_content_dir . '/immediate-threat.lock';
        // WordPress is intentionally unavailable here. Native file handles are
        // required for a non-blocking cross-process lock in the wp-content runtime directory.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $deny_all_firewall_lock = @fopen($deny_all_firewall_lock_path, 'c');

        if (false !== $deny_all_firewall_event && false !== $deny_all_firewall_lock && @flock($deny_all_firewall_lock, LOCK_EX | LOCK_NB)) {

            $deny_all_firewall_current_hour = gmdate('Y-m-d-H');
            $deny_all_firewall_previous_hour = gmdate('Y-m-d-H', time() - 3600);
            $deny_all_firewall_log_path = $deny_all_firewall_content_dir . '/immediate-threat-' . $deny_all_firewall_current_hour . '.log';

            foreach (glob($deny_all_firewall_content_dir . '/immediate-threat-*.log') ?: array() as $deny_all_firewall_old_log) {

                if (
                    $deny_all_firewall_old_log !== $deny_all_firewall_log_path &&
                    $deny_all_firewall_old_log !== $deny_all_firewall_content_dir . '/immediate-threat-' . $deny_all_firewall_previous_hour . '.log'
                ) {

                    // WordPress is intentionally unavailable in this standalone endpoint.
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($deny_all_firewall_old_log);

                }

            }

            $deny_all_firewall_record = $deny_all_firewall_event . PHP_EOL;
            // Native append access is required so the size check, write and
            // rollback all occur while the shared lock remains held.
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $deny_all_firewall_log = @fopen($deny_all_firewall_log_path, 'c+b');

            if (false !== $deny_all_firewall_log && 0 === fseek($deny_all_firewall_log, 0, SEEK_END)) {

                $deny_all_firewall_log_size = ftell($deny_all_firewall_log);

                if (
                    false !== $deny_all_firewall_log_size &&
                    $deny_all_firewall_log_size + strlen($deny_all_firewall_record) <= 10 * 1024 * 1024
                ) {

                    // The destination is wp-content/deny-all-firewall, not the
                    // plugin directory inferred by Plugin Check from __DIR__.
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite
                    $deny_all_firewall_written = fwrite($deny_all_firewall_log, $deny_all_firewall_record);

                    if (strlen($deny_all_firewall_record) !== $deny_all_firewall_written) {

                        @ftruncate($deny_all_firewall_log, $deny_all_firewall_log_size);

                    } else {

                        fflush($deny_all_firewall_log);

                    }

                }

                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                fclose($deny_all_firewall_log);

            }

            flock($deny_all_firewall_lock, LOCK_UN);

        }

        if (false !== $deny_all_firewall_lock) {

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($deny_all_firewall_lock);

        }

    }

}

$deny_all_firewall_log_enabled_path = $deny_all_firewall_content_dir . '/ENABLE_403_LOG';

if (file_exists($deny_all_firewall_log_enabled_path)) {

    $deny_all_firewall_redirect_url = preg_replace('/\?.*/', '', $deny_all_firewall_request_uri);
    $deny_all_firewall_remote_addr = Deny_All_Firewall_Helpers::client_ip();
    $deny_all_firewall_log_entry = json_encode(
        array(
            'time' => time(),
            'remote_addr' => $deny_all_firewall_remote_addr ? $deny_all_firewall_remote_addr : '',
            'redirect_url' => $deny_all_firewall_redirect_url,
        ),
        JSON_UNESCAPED_SLASHES
    );
    $deny_all_firewall_log_path = $deny_all_firewall_content_dir . '/403.log';
    $deny_all_firewall_rotated_log_path = $deny_all_firewall_content_dir . '/403.log.1';
    $deny_all_firewall_log_max_bytes = 5 * 1024 * 1024;

    clearstatcache(true, $deny_all_firewall_log_path);

    if (
        file_exists($deny_all_firewall_log_path) &&
        filesize($deny_all_firewall_log_path) >= $deny_all_firewall_log_max_bytes
    ) {

        // WordPress is intentionally unavailable in this low-overhead endpoint.
        // Suppress harmless races when concurrent blocked requests rotate the same log.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.PHP.NoSilencedErrors.Discouraged
        @unlink($deny_all_firewall_rotated_log_path);
        // A same-filesystem rename is a metadata operation; no log contents are copied.
        // The destination resolves to the content directory, not the plugin directory.
        // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.PHP.NoSilencedErrors.Discouraged
        @rename($deny_all_firewall_log_path, $deny_all_firewall_rotated_log_path);

    }

    if (false !== $deny_all_firewall_log_entry) {

        // This is the production blocked-request log, not a debug statement.
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
        error_log($deny_all_firewall_log_entry . PHP_EOL, 3, $deny_all_firewall_log_path);

    }

}

$deny_all_firewall_admin_hints_login = isset($deny_all_firewall_data['admin_hints_login'])
    ? (string) $deny_all_firewall_data['admin_hints_login']
    : '<h2>If you own this site ...</h2>
<p>If this is your website and you are trying to login to your dashboard:</p>
<ul>
<li>You need to login using your secret login address</li>
<li>If that doesn\'t work <a href="https://wordpress.org/support/plugin/deny-all-firewall/" title="Support Forum">contact us via the plugin support forum</a></li>
</ul>
';
$deny_all_firewall_admin_hints_dashboard = isset($deny_all_firewall_data['admin_hints_dashboard'])
    ? (string) $deny_all_firewall_data['admin_hints_dashboard']
    : '<h2>If you own this site ...</h2>
<p>If this is your website and you are trying to use your dashboard:</p>
<ul>
<li>You need to <a href="/wp-admin/">login first</a></li>
<li>If that doesn\'t work <a href="https://wordpress.org/support/plugin/deny-all-firewall/" title="Support Forum">contact us via the plugin support forum</a></li>
</ul>
';
$deny_all_firewall_admin_hints_default = isset($deny_all_firewall_data['admin_hints_default'])
    ? (string) $deny_all_firewall_data['admin_hints_default']
    : '<h2>If you own this site ...</h2>
<p>If this is your website and this page should not be blocked you can try the following to unblock this page:</p>
<ul>
<li>Sign into your WordPress dashboard</li>
<li>Go to "Settings - Deny All Firewall"</li>
<li>Tick the box "Enable Log" and click "Save Changes"</li>
<li>Visit this blocked page again and return to "Dashboard - Settings - Deny All Firewall"</li>
<li>Find the blocked page in the log file, click "Unblock", untick "Enable logging of blocked requests" and then "Save Changes"</li>
<li>If that doesn\'t work, select "Firewall Disabled", click "Save Changes" and <a href="https://webd.uk/support/" title="Web:D support">contact us for support</a></li>
</ul>
';

if (0 === strpos($deny_all_firewall_request_uri, '/wp-login.php')) {

    $deny_all_firewall_admin_hints = $deny_all_firewall_admin_hints_login;

} elseif (0 === strpos($deny_all_firewall_request_uri, '/wp-admin/')) {

    $deny_all_firewall_admin_hints = $deny_all_firewall_admin_hints_dashboard;

} else {

    $deny_all_firewall_admin_hints = $deny_all_firewall_admin_hints_default;

}

$deny_all_firewall_search_value = trim(
    strtolower(
        preg_replace(
            '/\s+/',
            ' ',
            preg_replace('/[^a-zA-Z ]/', ' ', $deny_all_firewall_request_uri)
        )
    )
);

$deny_all_firewall_search = '<form role="search" method="get" class="search-form" action="/">
	<label for="search-form">' .
    htmlspecialchars(
        isset($deny_all_firewall_data['search_label'])
            ? (string) $deny_all_firewall_data['search_label']
            : 'Search…',
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    ) .
    '</label>
	<input type="search" id="search-form" class="search-field" value="' .
    htmlspecialchars($deny_all_firewall_search_value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') .
    '" name="s">
	<input type="submit" class="search-submit" value="' .
    htmlspecialchars(
        isset($deny_all_firewall_data['search_submit'])
            ? (string) $deny_all_firewall_data['search_submit']
            : 'Search',
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    ) .
    '">
</form>
';

$deny_all_firewall_forbidden_content_path = $deny_all_firewall_content_dir . '/403.html';

if (isset($deny_all_firewall_data['contents']) && is_string($deny_all_firewall_data['contents'])) {

    $deny_all_firewall_contents = $deny_all_firewall_data['contents'];

} elseif (file_exists($deny_all_firewall_forbidden_content_path)) {

    $deny_all_firewall_contents = file_get_contents($deny_all_firewall_forbidden_content_path);

} else {

    $deny_all_firewall_contents = '<h1>Forbidden</h1>
<p>You don\'t have permission to access [requested-page] on this server.</p>
[search]
<h2>Why am I seeing this page?</h2>
<p>This address has been blocked by Deny All Firewall plugin for WordPress by <a href="https://webd.uk" title="Web:D"><strong>Web:D</strong></a>.</p>
[admin-hints]
';

}

if (false === $deny_all_firewall_contents) {

    $deny_all_firewall_contents = '';

}

$deny_all_firewall_contents = str_replace(
    array(
        '[requested-page]',
        '[admin-hints]',
        '[search]',
    ),
    array(
        $deny_all_firewall_escaped_request_uri,
        $deny_all_firewall_admin_hints,
        $deny_all_firewall_search,
    ),
    $deny_all_firewall_contents
);

$deny_all_firewall_language = isset($deny_all_firewall_data['locale'])
    ? str_replace('_', '-', (string) $deny_all_firewall_data['locale'])
    : 'en';

if (!preg_match('/^[a-zA-Z0-9-]+$/', $deny_all_firewall_language)) {

    $deny_all_firewall_language = 'en';

}

$deny_all_firewall_direction = (
    isset($deny_all_firewall_data['direction']) &&
    'rtl' === $deny_all_firewall_data['direction']
)
    ? 'rtl'
    : 'ltr';
$deny_all_firewall_escaped_language = htmlspecialchars(
    $deny_all_firewall_language,
    ENT_QUOTES,
    'UTF-8'
);

?><!doctype html>
<html lang="<?php
// WordPress is intentionally unavailable; this value was escaped above.
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
echo $deny_all_firewall_escaped_language;
?>" dir="<?php
// This value is constrained to the literals "ltr" and "rtl".
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
echo $deny_all_firewall_direction;
?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title><?php
// WordPress is intentionally unavailable; htmlspecialchars() is the native equivalent.
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
echo htmlspecialchars(
    isset($deny_all_firewall_data['title'])
        ? (string) $deny_all_firewall_data['title']
        : '403 Forbidden',
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);
?></title>
<style>
*,
*::before,
*::after {
    box-sizing: border-box;
}
html {
    min-height: 100%;
}
body {
    min-height: 100vh;
    min-height: 100svh;
    margin: 0;
    padding: clamp(0.75rem, 4vw, 3rem);
    display: grid;
    place-items: center;
    font-family: Arial, Helvetica, sans-serif;
    line-height: 1.5;
    color: #515151;
}
.forbidden-page {
    width: min(100%, 48rem);
    border: 1px solid #d9d9d9;
    padding: clamp(1rem, 4vw, 2rem);
    overflow-wrap: anywhere;
}
h1, h2, h3, h4, h5, h6 {
    color: #d9d9d9;
    line-height: 1.2;
    text-transform: lowercase;
}
.forbidden-page > h1:first-child {
    margin-top: 0;
}
a {
    color: #55c1e4;
    text-decoration: none;
    transition: color 0.2s ease;
}
a:hover,
a:focus-visible {
    color: #515151;
}
hr {
    border: none;
    border-top: 1px solid #d9d9d9;
}
.alignleft {
	display: inline;
	float: left;
	margin-inline-end: 1.5em;
}
.alignright {
	display: inline;
	float: right;
	margin-inline-start: 1.5em;
}
.aligncenter {
	clear: both;
	display: block;
	margin-inline: auto;
}
ul:last-child {
    margin-bottom: 0;
}
img,
svg,
video {
    max-width: 100%;
    height: auto;
}
input,
button {
    max-width: 100%;
    font: inherit;
}
.search-form {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 0.5rem;
    align-items: stretch;
}
.search-form label {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
}
.search-field,
.search-submit {
    min-height: 2.75rem;
}
.search-field {
    width: 100%;
    padding: 0.625rem;
    border: 1px solid #d9d9d9;
    border-radius: 0;
}
.search-submit {
    padding: 0.625rem 1rem;
    color: #fff;
    font-weight: 700;
    text-transform: lowercase;
    background-color: #55c1e4;
    border: 1px solid #55c1e4;
    cursor: pointer;
    transition:
        color 0.2s ease,
        background-color 0.2s ease,
        border-color 0.2s ease;
}
.search-submit:hover,
.search-submit:focus-visible {
    color: #fff;
    background-color: #515151;
    border-color: #515151;
}
</style>
</head>
<body>
<main class="forbidden-page">
<?php

// The static template is sanitized by WordPress before it is written.
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
echo $deny_all_firewall_contents;

?>
</main>
</body>
</html>
