<?php

if (!defined('ABSPATH')) {
    exit;
}

if (!class_exists('Deny_All_Firewall_Helpers')) {

    class Deny_All_Firewall_Helpers {

        public static function cloudflare_ip_ranges() {

            $ranges = array(
                '173.245.48.0/20',
                '103.21.244.0/22',
                '103.22.200.0/22',
                '103.31.4.0/22',
                '141.101.64.0/18',
                '108.162.192.0/18',
                '190.93.240.0/20',
                '188.114.96.0/20',
                '197.234.240.0/22',
                '198.41.128.0/17',
                '162.158.0.0/15',
                '104.16.0.0/13',
                '104.24.0.0/14',
                '172.64.0.0/13',
                '131.0.72.0/22',
                '2400:cb00::/32',
                '2606:4700::/32',
                '2803:f800::/32',
                '2405:b500::/32',
                '2405:8100::/32',
                '2a06:98c0::/29',
                '2c0f:f248::/32',
            );

            if (function_exists('apply_filters')) {

                return apply_filters('daf_cloudflare_ip_ranges', $ranges);

            }

            return $ranges;

        }

        public static function ip_in_cidr($ip, $cidr) {

            $cidr_parts = explode('/', $cidr, 2);

            if (2 !== count($cidr_parts) || !ctype_digit($cidr_parts[1])) {

                return false;

            }

            $ip_binary = inet_pton($ip);
            $network_binary = inet_pton($cidr_parts[0]);
            $prefix_length = (int) $cidr_parts[1];

            if (
                false === $ip_binary ||
                false === $network_binary ||
                strlen($ip_binary) !== strlen($network_binary) ||
                $prefix_length < 0 ||
                $prefix_length > (8 * strlen($ip_binary))
            ) {

                return false;

            }

            $whole_bytes = intdiv($prefix_length, 8);
            $remaining_bits = $prefix_length % 8;

            if (
                $whole_bytes &&
                substr($ip_binary, 0, $whole_bytes) !== substr($network_binary, 0, $whole_bytes)
            ) {

                return false;

            }

            if (!$remaining_bits) {

                return true;

            }

            $mask = (0xFF << (8 - $remaining_bits)) & 0xFF;

            return (ord($ip_binary[$whole_bytes]) & $mask) === (ord($network_binary[$whole_bytes]) & $mask);

        }

        public static function is_cloudflare_request() {

            if (!isset($_SERVER['REMOTE_ADDR'])) {

                return false;

            }

            // Server variables are not slashed; this helper also runs without WordPress.
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash
            $remote_addr = filter_var((string) $_SERVER['REMOTE_ADDR'], FILTER_VALIDATE_IP);

            if (!$remote_addr) {

                return false;

            }

            foreach (self::cloudflare_ip_ranges() as $range) {

                if (self::ip_in_cidr($remote_addr, $range)) {

                    return true;

                }

            }

            return false;

        }

        public static function client_ip() {

            if (self::is_cloudflare_request() && isset($_SERVER['HTTP_CF_CONNECTING_IP'])) {

                // Server variables are not slashed; this helper also runs without WordPress.
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash
                $cloudflare_ip = filter_var((string) $_SERVER['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP);

                if ($cloudflare_ip) {

                    return $cloudflare_ip;

                }

            }

            if (isset($_SERVER['REMOTE_ADDR'])) {

                // Server variables are not slashed; this helper also runs without WordPress.
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash
                return filter_var((string) $_SERVER['REMOTE_ADDR'], FILTER_VALIDATE_IP);

            }

            return false;

        }

    }

}
