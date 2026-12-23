<?php
// WordPress' own installer, without its web form: a site, an administrator and a second author.
$_SERVER += ['HTTP_HOST' => $argv[1], 'HTTP_X_FORWARDED_PROTO' => 'https', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'];
define('WP_INSTALLING', true);
define('WP_SITEURL', 'https://' . $argv[1]);
function wp_mail() { return true; } // the lab has no mail
require '/var/www/html/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
if (!is_blog_installed()) {
    wp_install('Notes', 'lab-admin', 'lab@example.test', true, '', bin2hex(random_bytes(16)));
}
$id = username_exists('lab-author') ?: wp_create_user('lab-author', bin2hex(random_bytes(16)), 'author@example.test');
(new WP_User($id))->set_role('author');
if (!count_user_posts($id)) {
    wp_insert_post(['post_title' => 'A note', 'post_content' => 'Text.', 'post_status' => 'publish', 'post_author' => $id]);
}
// the lab plugins wordpress.sh wrote (CW_PLUGINS), switched on as Dashboard → Plugins would
$active = [];
foreach (preg_split('/\s+/', trim(getenv('CW_PLUGINS') ?: ''), -1, PREG_SPLIT_NO_EMPTY) as $spec) {
    $slug = explode(':', $spec)[0];
    $active[] = "$slug/$slug.php";
}
update_option('active_plugins', $active);
if (is_blog_installed() && count_user_posts($id)) {
    echo "\ncw: installed\n";
}
