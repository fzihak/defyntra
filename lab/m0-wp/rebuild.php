<?php
// WooCommerce adapter: its lookup table is a derived copy of product data, so recompute it with WooCommerce's own code.
$_SERVER['HTTP_HOST'] = '127.0.0.1:8080'; $_SERVER['REQUEST_URI'] = '/'; define('DISABLE_WP_CRON', true);
require $argv[1] . '/wp-load.php';
foreach (['min_max_price', 'stock_quantity', 'stock_status', 'onsale'] as $c) wc_update_product_lookup_tables_column($c);
