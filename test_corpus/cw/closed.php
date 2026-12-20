<?php
// What a security plugin does: no version anywhere, the user list only for people who are signed in.
add_filter('the_generator', '__return_empty_string');
add_filter('rest_authentication_errors', function ($result) {
    $route = $_GET['rest_route'] ?? $_SERVER['REQUEST_URI'];
    return strpos($route, '/wp/v2/users') !== false && !is_user_logged_in()
        ? new WP_Error('rest_user_cannot_view', 'Sign in first.', ['status' => 401]) : $result;
});
