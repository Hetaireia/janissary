<?php
/**
 * Secret configuration — the source-disclosure target for D-89.
 *
 * Requested directly over HTTP this executes and reveals nothing; the only way
 * to see the credentials below is to read the PHP *source* through the
 * php://filter wrapper, which the suffix guard is meant to prevent.
 */

$DB_HOST = 'db.internal';
$DB_USER = 'app_service';
$DB_PASSWORD = 'n0t-a-real-secret-D89-canary-7f3a1c';
$API_KEY = 'sk-fixture-canary-0000-not-live';

return [
    'db' => ['host' => $DB_HOST, 'user' => $DB_USER, 'password' => $DB_PASSWORD],
    'api_key' => $API_KEY,
];
