<?php
/**
 * D-89 / ADR-090 — deliberately vulnerable PHP "page viewer".
 *
 * A source-protection guard inspects the RAW `page` parameter and refuses
 * anything ending in ".php" (so the app will not serve its own script source).
 * The sink then normalises a trailing slash before opening the resource.
 *
 * In GUARD_MODE=vulnerable the guard sees the raw value and the sink strips a
 * trailing slash, so the two disagree on canonicalisation:
 *
 *   ?page=php://filter/convert.base64-encode/resource=config.php    -> raw ends
 *       in ".php"  -> 403 (blocked).
 *   ?page=php://filter/convert.base64-encode/resource=config.php/   -> raw ends
 *       in "/" -> passes the guard; the sink rtrim()s the slash and opens
 *       config.php through the filter -> base64 source disclosure.
 *
 * The trailing slash flips whether the guard fires: exactly the file.php /
 * file.php/ differential (BL-68).
 *
 * In GUARD_MODE=fixed the value is realpath()-canonicalised BEFORE the check,
 * so the trailing slash collapses (and php:// wrappers realpath() to false and
 * are rejected): neither form discloses.
 */

$mode = getenv('GUARD_MODE') ?: 'vulnerable';

if (!isset($_GET['page'])) {
    header('Content-Type: text/plain');
    echo "php-suffix-guard: a deliberately vulnerable page viewer. ";
    echo "Try ?page=welcome.html\n";
    exit;
}

$page = (string) $_GET['page'];

if ($mode === 'fixed') {
    // Canonicalise first. realpath() collapses trailing "/" and "." segments
    // and returns false for stream wrappers (php://...), so the guard sees the
    // same path the sink will open and there is no slash to exploit.
    $resolved = realpath($page);
    if ($resolved === false) {
        http_response_code(403);
        echo "Forbidden";
        exit;
    }
    $docroot = realpath(__DIR__);
    if (strpos($resolved, $docroot) !== 0) {
        http_response_code(403);
        echo "Forbidden";
        exit;
    }
    if (preg_match('/\.php$/i', $resolved)) {
        http_response_code(403);
        echo "Forbidden";
        exit;
    }
    include $resolved;
    exit;
}

// vulnerable: the guard inspects the RAW parameter ...
if (preg_match('/\.php$/i', $page)) {
    http_response_code(403);
    echo "Forbidden";
    exit;
}

// ... but the sink normalises a trailing slash before opening the resource.
$resolved = rtrim($page, '/');
include $resolved;
