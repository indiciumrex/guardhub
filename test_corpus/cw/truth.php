<?php
// Lab only (cms oracle): what WordPress itself knows about the site's code, read the way WordPress reads it:
// the plugins' and the theme's headers and the core version. The scanner never asks for this.
if (isset($_GET['cw_truth'])) {
    add_action('init', function () {
        global $wp_version;
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        $plugins = [];
        foreach ((array) get_option('active_plugins', []) as $file) {
            $plugins[dirname($file)] = get_plugin_data(WP_PLUGIN_DIR . '/' . $file, false, false)['Version'];
        }
        $themes = [];
        for ($t = wp_get_theme(); $t && $t->exists(); $t = $t->parent()) {
            $themes[$t->get_stylesheet()] = $t->get('Version');
        }
        wp_send_json(['core' => $wp_version, 'plugins' => (object) $plugins, 'themes' => (object) $themes]);
    });
}
