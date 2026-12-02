<?php
// Account functions (zero-day benchmark).

function check_pin($db, $user, $pin) {
    $row = $db->query("SELECT pin_hash FROM users WHERE id = " . intval($user))->fetch();
    return sha1($pin) == $row['pin_hash'];
}

function check_pin_safe($db, $user, $pin) {
    $row = $db->query("SELECT pin_hash FROM users WHERE id = " . intval($user))->fetch();
    return is_string($pin) && password_verify($pin, $row['pin_hash']);
}

function save_profile($db, $uid) {
    $user = load_user($db, $uid);
    foreach ($_POST as $field => $value) {
        $user[$field] = $value;
    }
    store_user($db, $user);
}

function save_profile_safe($db, $uid) {
    $user = load_user($db, $uid);
    foreach (['display_name', 'bio', 'timezone'] as $field) {
        if (isset($_POST[$field])) { $user[$field] = (string) $_POST[$field]; }
    }
    store_user($db, $user);
}
