<?php
// One-time offline install: WordPress + WooCommerce + 5 products, cash on delivery. Usage: install.php core|activate|shop
$_SERVER['HTTP_HOST'] = '127.0.0.1:8080'; $_SERVER['REQUEST_URI'] = '/';
if ($argv[1] === 'core') {
    define('WP_INSTALLING', true); require '/srv/wp-template/site/wp-load.php'; require ABSPATH . 'wp-admin/includes/upgrade.php';
    wp_install('Demo Shop', 'owner', 'owner@example.test', false, '', 'lab-only-owner'); echo "core ok\n"; exit;
}
define('WP_ADMIN', true); require '/srv/wp-template/site/wp-load.php'; require ABSPATH . 'wp-admin/includes/admin.php';
wp_set_current_user(1);
if ($argv[1] === 'activate') { $r = activate_plugin('woocommerce/woocommerce.php'); var_dump($r); exit; }
WC_Install::install();
update_option('woocommerce_cod_settings', ['enabled' => 'yes', 'title' => 'COD']); update_option('woocommerce_coming_soon', 'no');
update_option('woocommerce_default_country', 'BD:BD-13'); update_option('woocommerce_currency', 'BDT'); update_option('woocommerce_ship_to_countries', 'disabled');
for ($i = 1; $i <= 5; $i++) { $p = new WC_Product_Simple(); $p->set_name("Product $i"); $p->set_regular_price($i * 100); $p->set_manage_stock(true); $p->set_stock_quantity(1000); $p->set_virtual(true); echo 'product ', $p->save(), "\n"; }
echo 'HPOS: ', get_option('woocommerce_custom_orders_table_enabled'), ' WP ', get_bloginfo('version'), ' WC ', WC()->version, "\n";
