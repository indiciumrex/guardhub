<?php
// A plugin bug: PHP itself writes the warning to wp-content/debug.log (WP_DEBUG_LOG).
add_action('init', function () { $settings = []; return $settings['colour']; });
