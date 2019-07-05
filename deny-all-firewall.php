<?php
/*
 * Plugin Name: Deny All Firewall
 * Version: 1.2.4
 * Plugin URI: https://webd.uk/deny-all-firewall/
 * Description: Blocks access to everything except genuine site content using .htaccess
 * Author: webd.uk
 * Author URI: https://webd.uk
 * Text Domain: deny-all-firewall
 */



if (!defined('ABSPATH')) {
    exit('This isn\'t the page you\'re looking for. Move along, move along.');
}



if (!class_exists('daf_class')) {

	class daf_class {

        private $black_list;

		function __construct() {

            add_filter('plugin_action_links_' . plugin_basename(__FILE__), array($this, 'daf_add_plugin_settings_link'));
	        add_action('admin_menu', array($this, 'daf_settings_menu'));
            $this->black_list = array(
                '/comments/feed/',
                '/feed/',
                '/wp-includes/wlwmanifest.xml',
                '/wp-json/',
                '/wp-json/oembed/1.0/embed',
                '/xmlrpc.php',
                '/'
            );
            add_action('wp_login', array($this, 'daf_refresh_htaccess_on_login'), 10, 2);
            add_action('update_option_daf_options', array($this, 'daf_refresh_htaccess_on_update_options'), 10, 2);
            add_action('add_option_daf_options', array($this, 'daf_refresh_htaccess_on_add_options'), 10, 2);

            add_action('save_post', array($this, 'daf_content_changed'), 10, 3);
            add_action('deleted_post', array($this, 'daf_content_changed'));
            add_action('edited_term', array($this, 'daf_content_changed'), 10, 3);
            add_action('delete_term', array($this, 'daf_content_changed'), 10, 5);
            add_action('created_term', array($this, 'daf_content_changed'), 10, 3);
            add_action('attachment_updated', array($this, 'daf_content_changed'), 10, 3);
            add_action('add_attachment', array($this, 'daf_content_changed'));

            $options = get_option('daf_options');

            if (isset($options['enable_firewall']) && $options['enable_firewall'] && get_option('daf_content_changed')) {

                add_action('admin_notices', array($this, 'daf_content_changed_admin_notice'));

            }

            add_action('daf_refresh', array($this, 'daf_refresh_htaccess_hourly_if_changed_and_firewall_enabled'));

		}

        function daf_content_changed($item_id, $second = false, $third = false, $fourth = false, $fifth = false) {

            if (!get_option('daf_content_changed')) {

                if ($second instanceof WP_Post && isset($second->post_status) && in_array($second->post_status, array('inherit', 'publish', 'private'))) {

                    $permalink = parse_url(get_permalink($second->ID));

                    if ($permalink['path'] != '/') {

                        update_option('daf_content_changed', true);

                    }

                    return;

                } elseif ($second instanceof WP_Post) {

                    return;

                }

                update_option('daf_content_changed', true);

            }

        }

        function daf_content_changed_admin_notice() {

            global $pagenow;

            $options = get_option('daf_options');

            if (isset($options['content_changed_notices']) || (isset($_GET['page']) && $pagenow == 'options-general.php' && $_GET['page'] == 'daf_settings')) {

?>

<div class="notice notice-warning">

<p><strong>Content Changed</strong><br />
<a href="<?= $this->daf_home_root(); ?>wp-admin/options-general.php?page=daf_settings" title="Deny All Firewall">Deny All Firewall</a> plugin has noticed that your site's content has changed. Please save your settings again to allow the new content through the firewall.</p>

</div>

<?php

            }

        }

		function daf_add_plugin_settings_link($links) {

			$settings_link = '<a href="' . $this->daf_home_root() . 'wp-admin/options-general.php?page=daf_settings" title="' . __('Settings', 'deny-all-firewall') . '">' . __('Settings', 'deny-all-firewall') . '</a>';
			array_unshift( $links, $settings_link );
			return $links;

		}

		function daf_settings_menu() {

            if (is_admin()) {

    		    add_options_page('Deny All Firewall Settings','Deny All Firewall', 'manage_options', 'daf_settings', array($this, 'daf_settings_page'));

	            add_action('admin_init', array($this, 'daf_register_settings'));

            }

		}

		function daf_settings_page() {

?>
<div class="wrap">
<div>
<h2><?= __('Deny All Firewall', 'deny-all-firewall'); ?></h2>

<?php

                $options = get_option('daf_options');
                $external_ip = get_option('daf_external_ip');
    			$current_htaccess = file_get_contents(get_home_path() . '.htaccess');

                if (strpos($current_htaccess, '# BEGIN Deny All Firewall') !== false && !isset($options['enable_firewall'])) {

                    $options['enable_firewall'] = true;
                    update_option('daf_options', $options);

                } elseif (strpos($current_htaccess, '# BEGIN Deny All Firewall') === false && isset($options['enable_firewall'])) {

                    unset($options['enable_firewall']);
                    update_option('daf_options', $options);

                }

                if (isset($options['enable_firewall']) && $options['enable_firewall'] && !$external_ip) {
?>

<p><strong style="color: red;">Your server's external IP address could not be detected so the plugin was unable to create rules to block access to /wp-admin/.</strong></p>

<?php

                }

?>

<form action="options.php" method="post">
<?php

            settings_fields('daf_options');
            do_settings_sections('daf_settings_sections');

?>

<p class="submit"><input type="submit" name="submit" id="submit" class="button button-primary" value="<?php _e('Save Changes','deny-all-firewall'); ?>"></p>

</form></div>

<?php

            if (!isset($options['enable_log'])) {

                if (file_exists(dirname(dirname(__DIR__)).'/ENABLE_403_LOG')) { unlink(dirname(dirname(__DIR__)).'/ENABLE_403_LOG'); }
                if (file_exists(dirname(dirname(__DIR__)).'/403.log')) { unlink(dirname(dirname(__DIR__)).'/403.log'); }

            } else {

                if (!file_exists(dirname(dirname(__DIR__)).'/ENABLE_403_LOG')) { file_put_contents(dirname(dirname(__DIR__)).'/ENABLE_403_LOG', '', FILE_APPEND); }

                if (file_exists(dirname(dirname(__DIR__)).'/403.log')) {

                    $log403 = explode("\n", implode('', file(dirname(dirname(__DIR__)).'/403.log')));
                    $log_stats = array();
                    $count_log_entries = 0;
                    $log_started = false;

                    foreach ($log403 as $log_entry) {

                        if (isset($log_entry[0]) && $log_entry[0] == '{' && substr($log_entry, -1) == '}') {

                            $log_entry_object = json_decode($log_entry);

                            if (isset($log_entry_object->time) && isset($log_entry_object->remote_addr) && isset($log_entry_object->redirect_url)) {

                                $count_log_entries++;

                                if (!$log_started) { $log_started = $log_entry_object->time; }

                                if ((time() - $log_entry_object->time) < 86401) {


                                    $log_stats[] = array(
                                        'time' => $log_entry_object->time,
                                        'remote_addr' => $log_entry_object->remote_addr,
                                        'redirect_url' => $log_entry_object->redirect_url
                                    );

                                }

                            }

                        }

                    }

                    $last_hour_stats = array_count_values(array_column($log_stats, 'redirect_url'));
                    arsort($last_hour_stats);
                    $top_ten_stats = array_slice($last_hour_stats, 0, 50)

?>

<h3>Top 50 Blocked Requests in the last 24 Hours</h3>

<p>Your logfile contains details of <strong><?= $count_log_entries; ?></strong> blocked requests since <?= date_i18n(get_option('date_format') . ' ' . get_option('time_format'), $log_started); ?>.</p>

<p>That's <strong><?= absint($count_log_entries / ((time() - $log_started) / 3600)) ?> requests</strong> blocked per hour!

<p>Here are the top fifty in the last 24 hours ...</p>

<table class="wp-list-table widefat striped">
<thead>
<tr>
<td class="manage-column column-cb check-column"></td>
<th class="manage-column column-name column-primary">Blocked Request</th>
<th class="manage-column column-total-requests">Total Requests</th>
<th class="manage-column column-description">Possible Source</th>
</tr>
</thead>
<tbody>
<?php

                    $i = 0;

                    foreach ($top_ten_stats as $key => $value) {

                        $i++;
                        $request_type = $this->daf_check_blocked_request($key);
?>

<tr>
<td class="check-column"><?= $i; ?>)</td>
<td class="plugin-title column-primary"><?= $key; ?> <?php

                        if (!preg_match('/\/(.*)\.(.*)\//', $key) && file_exists($_SERVER['DOCUMENT_ROOT'] . $key)) {

                            if (preg_match('/\/$/', $key)) {

                                echo '<span style="color: orange;">(directory exists)</span> ';

                            } else {

                                echo '<span style="color: orange;">(file exists)</span> ';

                            }

                        }

?><span class="daf-unblock button button-small" data-request="<?= esc_html($key); ?>"><?= __('Unblock', 'deny-all-firewall'); ?></span></td>
<td class="column-total-requests"><?= $value; ?></td>
<td class="column-description"><?php

                        if (is_array($request_type)) {

                            if ($request_type['suspicious']) { echo '<span style="color: red;">'; }

                            echo $request_type['description'];

                            if ($request_type['suspicious']) { echo '</span>'; }

                        }

?></td>
</tr>

<?php

                    }

?>
</tbody>
</table>

<script type="text/javascript">
jQuery('.daf-unblock').click(function() {
    if (jQuery('#whitelist').val() != '') {
        jQuery('#whitelist').val(jQuery('#whitelist').val() + '\n');
    }
    jQuery('#whitelist').val(jQuery('#whitelist').val() + jQuery(this).data('request'));
    alert(jQuery(this).data('request') + ' added to whitelist. Don\'t forget to "Save Changes" before "Inject Rules".');
});
</script>

<?php

                } else {

?>

<h3>Log file is currently empty</h3>

<?php

                }

            }
?>
</div>
<?php
		}

        function daf_check_blocked_request($request) {

            $types_of_request = array(
                array(
                    'pattern' => '/\/robots.txt$/',
                    'description' => 'Web crawler looking to see if it is allowed to index your website in its search engine. Wordpress creates a generic robots.txt file but doing so loads the entire Wordpress engine and uses up resources on your server so unless you have your own robots.txt file, this should remain blocked.',
                    'suspicious' => false
                ),
                array(
                    'pattern' => '/\/xmlrpc.php$/',
                    'description' => 'xmlrpc.php allows users to publish posts remotely but it has been abused in the past so if you don\'t use it we recommend that it remains blocked.',
                    'suspicious' => false
                ),
                array(
                    'pattern' => '/\/wp-includes\/wlwmanifest.xml$/',
                    'description' => 'This file tells Windows Live Writer how to talk to wordpress. If you don\'t use Windows Live Writer then we don\'t see why this file shouldn\'t be blocked.',
                    'suspicious' => false
                ),
                array(
                    'pattern' => '/ads.txt$/',
                    'description' => 'Web crawler trying to find your authorised digital sellers. Unless you have your own ads.txt file, this should remain blocked.',
                    'suspicious' => false
                ),
                array(
                    'pattern' => '/favicon.ico$/',
                    'description' => 'Visitor\'s browser asking for the website\'s icon. If you haven\'t set your own custom icon, the Wordpress default one will be loaded, so this can remain blocked.',
                    'suspicious' => false
                ),
                array(
                    'pattern' => '/(admin|login)/',
                    'description' => 'Hacker looking for your login page. Once found they will then try to brute force your login details to gain access to your site.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/.(php|php[0-9]{1}|asp|aspx)$/',
                    'description' => 'Hacker scanning your site for malicious or vulnerable code that they can use to compromise your website.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/.php.suspected$/',
                    'description' => 'Hacker scanning your site for malicious code that has already been marked as suspicious.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/\/wp-content\/plugins\/(.*)\/(readme.txt|license.txt|(.*).css)$/i',
                    'description' => 'Hacker scanning your site for a particular plugin to see if you have a version that can be exploited.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/\/wp-content\/themes\/(.*)\/style.css$/',
                    'description' => 'Hacker scanning your site for a particular theme to see if you have a version that can be exploited.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/config/',
                    'description' => 'Hacker trying to find your site\'s configuration settings which will allow them to gain access to your database.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/apple-touch-icon(.*).png$/',
                    'description' => 'Visitor\'s Apple device looking for an icon. If you haven\'t set your own custom Apple icons then this can remain blocked.',
                    'suspicious' => false
                ),
                array(
                    'pattern' => '/\/feed\/$/',
                    'description' => 'RSS feed.',
                    'suspicious' => false
                ),
                array(
                    'pattern' => '/.sql/',
                    'description' => 'Hacker trying to download a backup of your database. With this they can extract your user details and hashed passwords.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/.(zip|gz)$/',
                    'description' => 'Hacker trying to download an archive of your website or database which will allow them to gain access to your site.',
                    'suspicious' => true
                ),
                array(
                    'pattern' => '/\/.user.ini$/',
                    'description' => 'Hacker trying to view your .user.ini file.',
                    'suspicious' => true
                )
            );

            foreach ($types_of_request as $type_of_request) {

                if (preg_match($type_of_request['pattern'], $request)) {

                    return array(
                        'description' => $type_of_request['description'],
                        'suspicious' => $type_of_request['suspicious']
                    );
                    break;

                }

            }

            return false;

        }

        function daf_register_settings() {

        	register_setting(
        	    'daf_options',
        	    'daf_options',
        	    array($this, 'daf_options_validate')
            );
            add_settings_section(
                'daf_firewall_options',
                __('Firewall Options','deny-all-firewall'),
                array($this, 'daf_firewall_options_text'),
                'daf_settings_sections'
            );
            add_settings_field(
                'enable_firewall',
                __('Enable Firewall','deny-all-firewall'),
                array($this, 'daf_enable_firewall_string'),
                'daf_settings_sections',
                'daf_firewall_options'
            );
            add_settings_field(
                'enable_log',
                __('Enable Log','deny-all-firewall'),
                array($this, 'daf_enable_log_string'),
                'daf_settings_sections',
                'daf_firewall_options'
            );
            add_settings_field(
                'whitelist',
                __('Whitelist','deny-all-firewall'),
                array($this, 'daf_whitelist_string'),
                'daf_settings_sections',
                'daf_firewall_options'
            );
            add_settings_field(
                'content_changed_notices',
                __('Content Changed Notices','deny-all-firewall'),
                array($this, 'daf_content_changed_notices_string'),
                'daf_settings_sections',
                'daf_firewall_options'
            );
            add_settings_field(
                'enable_auto_update',
                __('Enable Auto Update','deny-all-firewall'),
                array($this, 'daf_enable_auto_update_string'),
                'daf_settings_sections',
                'daf_firewall_options'
            );

        }

        function daf_firewall_options_text() {

?>
<p><?php _e('Use these settings to configure the firewall. Please note that until we automate the process, you will need to save these settings <i>whenever you create new content</i> in order to allow it through the firewall.','deny-all-firewall'); ?></p>
<?php

        }

        function daf_enable_firewall_string() {

            $options = get_option('daf_options');

?>
<input id="enable_firewall" name="daf_options[enable_firewall]" type="radio" value=""<?php checked('1', (!isset($options['enable_firewall']))); ?> /> Firewall Disabled<br />
<input id="enable_firewall" name="daf_options[enable_firewall]" type="radio" value="1"<?php checked('1', (isset($options['enable_firewall']) && $this->daf_sanitize_boolean($options['enable_firewall']))); ?> /> Firewall Enabled
<?php

        }

        function daf_enable_log_string() {

            $options = get_option('daf_options');

?>
<input id="enable_log" name="daf_options[enable_log]" type="checkbox" value="1"<?php checked('1', (isset($options['enable_log']) && $this->daf_sanitize_boolean($options['enable_log']))); ?> />
Enable logging of blocked requests<br />(only turn this on when required, a large log file will eventually slow down this settings page considerably)
<?php

        }

        function daf_whitelist_string() {

            $options = get_option('daf_options');

?>
<textarea id="whitelist" name="daf_options[whitelist]" type="checkbox" style="width: 100%; height: 200px;"><?= isset($options['whitelist']) ? esc_html($options['whitelist']) : ''; ?></textarea><br />
Each unblocked request on a new line.
<?php

        }

        function daf_content_changed_notices_string() {

            $options = get_option('daf_options');

?>
<input id="content_changed_notices" name="daf_options[content_changed_notices]" type="checkbox" value="1"<?php checked('1', (isset($options['content_changed_notices']) && $this->daf_sanitize_boolean($options['content_changed_notices']))); ?> />
Show "Content Changed" notices on all pages<br />(Otherwise they will only be displayed on this page)
<?php

        }

        function daf_enable_auto_update_string() {

            $options = get_option('daf_options');

?>
<input id="enable_auto_update" name="daf_options[enable_auto_update]" type="checkbox" value="1"<?php checked('1', (isset($options['enable_auto_update']) && $this->daf_sanitize_boolean($options['enable_auto_update']))); ?> />
If the plugin has detected content changes and the firewall is active it will automatically refresh the rules every hour
<?php

        }

        function daf_options_validate($input) {

            $options = get_option('daf_options');

            if (isset($input['enable_firewall']) && $input['enable_firewall']) {

        	    $options['enable_firewall'] = true;

            } else {

                $this->daf_remove_rules();

                if (isset($options['enable_firewall'])) {

                    unset($options['enable_firewall']);

                }

            }

            if (isset($input['enable_log'])) {

        	    $options['enable_log'] = $this->daf_sanitize_boolean($input['enable_log']);

            } elseif (isset($options['enable_log'])) {

                unset($options['enable_log']);

            }

            if (isset($input['whitelist']) && $input['whitelist']) {

        	    $options['whitelist'] = sanitize_textarea_field($input['whitelist']);

            } elseif (isset($options['whitelist'])) {

                unset($options['whitelist']);

            }

            if (isset($input['content_changed_notices'])) {

        	    $options['content_changed_notices'] = $this->daf_sanitize_boolean($input['content_changed_notices']);

            } elseif (isset($options['content_changed_notices'])) {

                unset($options['content_changed_notices']);

            }

            if (isset($input['enable_auto_update'])) {

        	    $options['enable_auto_update'] = $this->daf_sanitize_boolean($input['enable_auto_update']);

                if (!wp_next_scheduled('daf_refresh')) {

                    wp_schedule_event(time()+3600, 'hourly', 'daf_refresh');

                }

            } elseif (isset($options['enable_auto_update'])) {

                unset($options['enable_auto_update']);
                wp_clear_scheduled_hook('daf_refresh');

            } else {

                wp_clear_scheduled_hook('daf_refresh');

            }

            if ($options == get_option('daf_options') && isset($options['enable_firewall']) && $options['enable_firewall']) {

                $this->daf_refresh_htaccess_on_update_options(false, $options);

            }

            return $options;

        }

		function daf_remove_rules() {

			if (is_writable(get_home_path() . '.htaccess')) {

                copy(get_home_path() . '.htaccess', get_home_path() . '.htaccess_bak');

				$htaccess_rules = explode("\n", implode('', file(get_home_path() . '.htaccess')));
				$found = false;
				$blank_line = false;
				$newdata = '';

				foreach ($htaccess_rules as $htaccess_rule) {

						if ($htaccess_rule == '# BEGIN Deny All Firewall') {

							$found = true;

						}

						if (!$found) {

							$newdata .= "$htaccess_rule\n";

						}

						if ($htaccess_rule == '# END Deny All Firewall') {

							$found = false;

						}

				}

                $newdata = trim($newdata,"\n");

				$f = @fopen(get_home_path() . '.htaccess', 'w');
				fwrite($f, $newdata);

                return true;

			}

            return false;

		}

		function daf_create_htaccess($current_user_id = false) {

            if (!$current_user_id) { $current_user_id = get_current_user_id(); }

            $external_ip = get_option('daf_external_ip');

            if (!$external_ip) {

                $external_ip_response = wp_remote_get(plugins_url('remote-addr.php', __FILE__), array('timeout' => 10));

                if (!is_wp_error($external_ip_response) && isset($external_ip_response['response']['code']) && $external_ip_response['response']['code'] == 200) {

                    $external_ip = wp_remote_retrieve_body($external_ip_response);

                    if (!empty($external_ip)) {

                        $external_ip_parts = explode('.', $external_ip);

                        if (count($external_ip_parts) > 3) {

                            $external_ip = $external_ip_parts[0].'.'.$external_ip_parts[1].'.'.$external_ip_parts[2].'.';

                            update_option('daf_external_ip', $external_ip);

                        } else {

                            $external_ip = false;

                        }

                    } else {

                        $external_ip = false;

                    }

                }

            }

            $http_url = ((isset($_SERVER['HTTPS']) ? "https" : "http") . '://' . $_SERVER['HTTP_HOST']);

            $all_posts = new WP_Query(array(
                'post_type'      => 'any',
                'post_status'    => array('inherit', 'publish', 'private'),
                'posts_per_page' => -1
            ));

            foreach ($all_posts->posts as $post) {

                $detected_urls[] = get_permalink($post);

            }

            $all_terms = get_terms(array(
                'hide_empty' => false
            ));

            foreach ($all_terms as $term) {

                if (taxonomy_exists($term->taxonomy)) {

                    $detected_urls[] = get_term_link($term);
                    $detected_urls[] = get_term_link($term) . 'page/([0-9]%2B)/';

                }

            }

    		if (class_exists('woocommerce') ) {

                global $woocommerce;

                $checkout_page_url = function_exists('wc_get_cart_url') ? wc_get_checkout_url() : $woocommerce->cart->get_checkout_url();
                $detected_urls[] = $checkout_page_url . 'order-received/';
                $detected_urls[] = $checkout_page_url . 'order-received/' . urlencode('([0-9]+)') . '/';
                $detected_urls[] = $checkout_page_url . 'add-payment-method/';
                $detected_urls[] = $checkout_page_url . 'delete-payment-method/';
                $detected_urls[] = $checkout_page_url . 'set-default-payment-method/';

                $my_account_page_id = wc_get_page_id('myaccount');

                if ($my_account_page_id) {

                    $my_account_page_url =  get_permalink($my_account_page_id);
                    $detected_urls[] = $my_account_page_url . 'orders/';
                    $detected_urls[] = $my_account_page_url . 'downloads/';
                    $detected_urls[] = $my_account_page_url . 'edit-account/';
                    $detected_urls[] = $my_account_page_url . 'addresses/';
                    $detected_urls[] = $my_account_page_url . 'payment-methods/';
                    $detected_urls[] = $my_account_page_url . 'lost-password/';
                    $detected_urls[] = $my_account_page_url . 'customer-logout/';

                }

    		}

            if ($detected_urls) {

                foreach($detected_urls as $key => $url) {

                    $parsed_url = parse_url($url);

                    if (isset($parsed_url['port'])) {

                        $reconstructed_host = $parsed_url['host'] . ':' . $parsed_url['port'];

                    } else {

                        $reconstructed_host = $parsed_url['host'];

                    }

                    if ($reconstructed_host != $_SERVER['HTTP_HOST']) {

                        unset($detected_urls[$key]);

                    } else {

                        $detected_urls[$key] = $parsed_url['path'];

                    }

                }

            }

            if (get_option('bwpl_slug')) {

                $detected_urls[] = '/' . get_option('bwpl_slug');
                $detected_urls[] = '/' . get_option('bwpl_slug') . '/';
                $detected_urls[] = '/' . get_option('bwpl_slug') . '-wp-login.php';

        	}

            if ($detected_urls) {

                $detected_urls = array_unique($detected_urls);
                $detected_urls = array_diff($detected_urls, $this->black_list);
                sort($detected_urls);

                $themes[] = get_stylesheet();
                $themes[] = get_template();
                $themes = array_unique($themes);

                $options = get_option('daf_options');

                $htaccess = "# BEGIN Deny All Firewall
<IfModule mod_rewrite.c>
RewriteEngine on
RewriteBase /

";

                if (isset($options['whitelist']) && $options['whitelist']) {

                    $whitelisted_requests = explode(PHP_EOL, $options['whitelist']);

                    foreach ($whitelisted_requests as $key => $whitelisted_request) {

                        if (substr($whitelisted_request, 0, 1) == '/') {

                            $whitelisted_requests[$key] = trim($whitelisted_request);

                        } else {

                            unset($whitelisted_requests[$key]);

                        }

                    }

                }

                $htaccess .= "# Only allow existing files from the theme directory
RewriteCond %{REQUEST_URI} \"^/wp-content/themes/\" [NC]
RewriteCond %{REQUEST_FILENAME} !-f
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\/themes\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow files from theme and / or child theme directory
RewriteCond %{REQUEST_URI} \"^/wp-content/themes/\" [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-content/themes/(.*)/screenshot\.png$\" [NC]
";

                foreach ($themes as $theme) {

                    $htaccess .= "RewriteCond %{REQUEST_URI} \"!^/wp-content/themes/$theme/\" [NC]
";

                }

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\/themes\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Allow css, fonts, images and js from the theme and / or child theme directory
";
                foreach ($themes as $theme) {

                    $htaccess .= "RewriteCond %{REQUEST_URI} \"^/wp-content/themes/$theme/\" [NC]
";

                }

                $htaccess .= "RewriteCond %{REQUEST_FILENAME} !\.(css|eot|gif|jpeg|jpg|js|png|svg|ttf|woff|woff2)$ [NC]
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\/themes\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow existing files from the uploads directory
RewriteCond %{REQUEST_URI} \"^/wp-content/uploads/\" [NC]
RewriteCond %{REQUEST_FILENAME} !-f
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\/uploads\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow documents, images, videos, pdf, svg and webmanifest from the uploads directory
RewriteCond %{REQUEST_URI} \"^/wp-content/uploads/\" [NC]
RewriteCond %{REQUEST_URI} \"!\.(bmp|doc|docx|ico|jpeg|jpg|gif|mp4|png|pdf|svg|webmanifest)$\" [NC]
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\/uploads\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow existing files from the plugins directory
RewriteCond %{REQUEST_URI} \"^/wp-content/plugins/\" [NC]
RewriteCond %{REQUEST_FILENAME} !-f
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\/plugins\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow css, fonts, html, images and js from the plugins directory
RewriteCond %{REQUEST_URI} \"^/wp-content/plugins/\" [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-content/plugins/deny-all-firewall/403\.php$\" [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-content/plugins/deny-all-firewall/remote-addr\.php$\" [NC]
";

                $htaccess .= "RewriteCond %{REQUEST_FILENAME} !\.(css|eot|gif|htm|html|jpeg|jpg|js|png|svg|ttf|woff||woff2)$ [NC]
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\/plugins\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow existing files from the wp-includes directory
RewriteCond %{REQUEST_URI} \"^/wp-includes/\" [NC]
RewriteCond %{REQUEST_FILENAME} !-f
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-includes\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow css, fonts, gif, js, svg, ttf and woff from the wp-includes directory
RewriteCond %{REQUEST_URI} \"^/wp-includes/\" [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-includes/js/tinymce/wp-tinymce\.php$\" [NC]
RewriteCond %{REQUEST_FILENAME} !\.(css|eot|gif|js|svg|ttf|woff|woff2)$ [NC]
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-includes\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow existing files or directories from the wp-admin directory
RewriteCond %{REQUEST_URI} \"^/wp-admin/\" [NC]
RewriteCond %{REQUEST_FILENAME} !-d
RewriteCond %{REQUEST_FILENAME} !-f
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-admin\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow css, images, php, png and js from the wp-admin directory
RewriteCond %{REQUEST_URI} \"^/wp-admin/\" [NC]
RewriteCond %{REQUEST_FILENAME} !\.(css|gif|svg|php|png|js)$ [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-admin/$\" [NC]
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-admin\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

";

                if ($external_ip) {

                    $htaccess .= "# Only allow css, svg and index.php from the wp-admin directory unless logged in or local
RewriteCond %{REQUEST_URI} \"^/wp-admin/\" [NC]
";

                    if (isset($_SERVER['HTTP_CF_CONNECTING_IP'])) {

                        update_user_meta($current_user_id, 'daf_REMOTE_ADDR', $_SERVER['HTTP_CF_CONNECTING_IP']);

                    } elseif (isset($_SERVER['REMOTE_ADDR'])) {

                        update_user_meta($current_user_id, 'daf_REMOTE_ADDR', $_SERVER['REMOTE_ADDR']);

                    }

                    $session_ips = array();

                    $logged_in_users = get_users(
                        array(
                            'meta_key' => 'session_tokens'
                        )
                    );

                    foreach ($logged_in_users as $logged_in_user) {

                        $session_tokens = get_user_meta($logged_in_user->ID, 'session_tokens', true);

                        foreach ($session_tokens as $session_token) {

                            $session_ips[] = $session_token['ip'];

                        }

                        if (get_user_meta($logged_in_user->ID, 'daf_REMOTE_ADDR', true)) {

                            $session_ips[] = get_user_meta($logged_in_user->ID, 'daf_REMOTE_ADDR', true);

                        }

                    }

                    $session_ips = array_unique($session_ips);
                    sort($session_ips);

                    foreach ($session_ips as $session_ip) {

                        if (isset($_SERVER['HTTP_CF_CONNECTING_IP'])) {

                            $htaccess .= "RewriteCond %{HTTP:CF-CONNECTING-IP} \"!^" . str_replace('.', '\.', $session_ip) . "$\"
";

                        } else {

                            $htaccess .= "RewriteCond %{REMOTE_ADDR} \"!^" . str_replace('.', '\.', $session_ip) . "$\"
";

                        }

                    }

                    if (isset($_SERVER['HTTP_CF_CONNECTING_IP'])) {

                        $htaccess .= "RewriteCond %{HTTP:CF-CONNECTING-IP} \"!^" . str_replace('.', '\.', $external_ip) . "\"
";

                    } else {

                        $htaccess .= "RewriteCond %{REMOTE_ADDR} \"!^" . str_replace('.', '\.', $external_ip) . "\"
";

                    }

                    $htaccess .= "RewriteCond %{REQUEST_FILENAME} !\.(css|svg)$ [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-admin/$\" [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-admin/index\.php$\" [NC]
RewriteCond %{REQUEST_URI} \"!^/wp-admin/admin-ajax\.php$\" [NC]
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-admin\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

";

                }

                if (!get_option('bwpl_slug')) {

                    $htaccess .= "# Allow users to login
RewriteRule ^wp-login\.php$ - [L]

";

                } else {

                    $htaccess .= "# Allow users to unlock password protected posts and pages
RewriteCond %{QUERY_STRING} \"^action=postpass$\"
RewriteRule ^wp-login\.php$ /" . get_option('bwpl_slug') . "-wp-login\.php [QSA,L]

";

                }

                $htaccess .= "# Allow WP-Cron
";

                if ($external_ip && isset($_SERVER['HTTP_CF_CONNECTING_IP'])) {

                    $htaccess .= "RewriteCond %{HTTP:CF-CONNECTING-IP} \"^" . str_replace('.', '\.', $external_ip) . "\"
";

                } elseif ($external_ip) {

                    $htaccess .= "RewriteCond %{REMOTE_ADDR} \"^" . str_replace('.', '\.', $external_ip) . "\"
";

                }

                $htaccess .= "RewriteRule ^wp-cron\.php$ - [L]

# Allow the main index.php
RewriteRule ^index\.php$ - [L]

# Allow directories already dealt with above
RewriteRule ^wp-content/themes/ - [L]
RewriteRule ^wp-content/uploads/ - [L]
RewriteRule ^wp-content/plugins/ - [L]
RewriteRule ^wp-admin/ - [L]
RewriteRule ^wp-includes/ - [L]

# Only allow existing files from the wp-content directory
RewriteCond %{REQUEST_URI} \"^/wp-content/\" [NC]
RewriteCond %{REQUEST_FILENAME} !-f
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Only allow images, css and js from the wp-content directory
RewriteCond %{REQUEST_URI} \"^/wp-content/\" [NC]
RewriteCond %{REQUEST_FILENAME} !\.(css|gif|jpeg|jpg|js|png)$ [NC]
";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        if (preg_match('/^\/wp-content\//', $whitelisted_request)) {

                            $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                        }

                    }

                }

                $htaccess .= "RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Allow wp-content already dealt with above
RewriteRule ^wp-content/ - [L]

# Allow Google Verification
RewriteRule ^google[a-f0-9]{16}\.html$ - [L]

# Allow wp-json
RewriteCond %{REQUEST_URI} \"!^/wp-json/\"

# Allow pages of posts on the homepage
RewriteCond %{REQUEST_URI} \"!^/page/([0-9]+)/$\"

";

                if (isset($whitelisted_requests) && is_array($whitelisted_requests)) {

                    $htaccess .= "# Allow whitelisted requests
";

                    foreach ($whitelisted_requests as $whitelisted_request) {

                        $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . str_replace('.', '\.', $whitelisted_request) . "$\" [NC]
";

                    }

                $htaccess .= "
";

                }

                $htaccess .= "# Allow existing posts and terms
";

                foreach($detected_urls as $url) {

                    $url = urldecode($url);

                    $htaccess .= "RewriteCond %{REQUEST_URI} \"!^$url$\"
";

                }

        		if (class_exists('woocommerce') ) {

                    $htaccess .= "RewriteCond %{REQUEST_URI} \"!^/wc-api/\"
";

        		}

                if (isset($checkout_page_url) && $checkout_page_url) {

                    $parsed_url = parse_url($checkout_page_url);
                    $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . $parsed_url['path'] . "order-pay/\"
";

                }

                if (isset($my_account_page_url) && $my_account_page_url) {

                    $parsed_url = parse_url($my_account_page_url);
                    $htaccess .= "RewriteCond %{REQUEST_URI} \"!^" . $parsed_url['path'] . "view-order/\"
";

                }

                $htaccess .= "
RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

# Block user sniffing
RewriteCond %{QUERY_STRING} \"^author=\" [OR,NC]
RewriteCond %{QUERY_STRING} \"&author=\" [NC]
RewriteRule .* /wp-content/plugins/deny-all-firewall/403\.php [L]
RewriteCond %{REQUEST_URI} \"^/wp-json/wp/v2/users\" [NC]
RewriteRule . /wp-content/plugins/deny-all-firewall/403\.php [L]

</IfModule>
# END Deny All Firewall
";

                return $htaccess;

            } else {

                return false;

            }

		}

		function daf_inject_rules($htaccess = false) {

			if ($htaccess && is_writable(get_home_path() . '.htaccess')) {

				$htaccess = $htaccess . "\n" . implode('', file(get_home_path() . '.htaccess'));

				$f = @fopen(get_home_path() . '.htaccess', 'w');
				fwrite($f, $htaccess);

                delete_option('daf_content_changed');

                return true;

			}

            return false;

		}

        function daf_refresh_htaccess_on_login($user_login, $user) {

            $options = get_option('daf_options');

            if (isset($options['enable_firewall']) && $options['enable_firewall']) {

                if (!function_exists('get_home_path')) {

                    require_once(ABSPATH . 'wp-admin/includes/file.php');

                }

    			$current_htaccess = file_get_contents(get_home_path() . '.htaccess');

                $current_ip_in_htaccess = true;

                if (isset($_SERVER['HTTP_CF_CONNECTING_IP']) && strpos($current_htaccess, '^' . str_replace('.', '\.', $_SERVER['HTTP_CF_CONNECTING_IP']) . '$') === false) {

                    $current_ip_in_htaccess = false;

                } elseif (isset($_SERVER['REMOTE_ADDR']) && strpos($current_htaccess, '^' . str_replace('.', '\.', $_SERVER['REMOTE_ADDR']) . '$') === false) {

                    $current_ip_in_htaccess = false;

                }

                if (strpos($current_htaccess, '# BEGIN Deny All Firewall') !== false && $current_ip_in_htaccess === false) {

                    $htaccess = $this->daf_create_htaccess($user->ID);

                    if ($htaccess) {

                        if ($this->daf_remove_rules()) {

                            $this->daf_inject_rules($htaccess);

                        }

                    }

                }

            }

        }

        function daf_refresh_htaccess_on_update_options($old_options, $options) {

            if (isset($options['enable_firewall']) && $options['enable_firewall']) {

                delete_option('daf_external_ip');
                $htaccess = $this->daf_create_htaccess();

                if ($htaccess) {

                    if ($this->daf_remove_rules()) {

                        $this->daf_inject_rules($htaccess);

                    }

    			}

            }

        }

        function daf_refresh_htaccess_on_add_options($option) {

            $options = get_option($option);

            if (isset($options['enable_firewall']) && $options['enable_firewall']) {

                delete_option('daf_external_ip');
                $htaccess = $this->daf_create_htaccess();

                if ($htaccess) {

                    if ($this->daf_remove_rules()) {

                        $this->daf_inject_rules($htaccess);

                    }

    			}

            }

        }

        function daf_refresh_htaccess_hourly_if_changed_and_firewall_enabled() {

            $options = get_option('daf_options');

            if (isset($options['enable_firewall']) && $options['enable_firewall'] && get_option('daf_content_changed')) {

                $htaccess = $this->daf_create_htaccess();

                if ($htaccess) {

                    if ($this->daf_remove_rules()) {

                        $this->daf_inject_rules($htaccess);

                    }

    			}

            }

        }

		function daf_home_root() {

			$home_root = parse_url(home_url());

			if (isset($home_root['path'])) {

				$home_root = trailingslashit($home_root['path']);

			} else {

				$home_root = '/';

			}

			return $home_root;

		}

        function daf_sanitize_boolean($input) {

            if (isset($input)) {

                if ($input == true) {

                    return true;

                } else {

                    return false;

                }

            } else {

                    return false;

            }

        }

	}

	$daf = new daf_class();

}

?>
