<?php

declare(strict_types=1);

/**
 * Lightweight test runner for Priority 1 security checks.
 * Avoids system composer (broken without php-intl Normalizer on this host).
 */

$root = dirname(__DIR__);
$failed = 0;
$passed = 0;

function assert_true(bool $cond, string $name, string $detail = ''): void
{
    global $failed, $passed;
    if ($cond) {
        echo "PASS  $name\n";
        $passed++;
    } else {
        echo "FAIL  $name" . ($detail !== '' ? " — $detail" : '') . "\n";
        $failed++;
    }
}

$activate = file_get_contents($root . '/public/activate.php');
$admin = file_get_contents($root . '/public/admin.php');
$service = file_get_contents($root . '/src/Service/ActivationService.php');
$repo = file_get_contents($root . '/src/Repository/ActivationRepository.php');
$sql = file_get_contents($root . '/table.sql');
$cfg = file_get_contents($root . '/moduleConfig.php');

assert_true($activate !== false && $admin !== false && $service !== false, 'source files readable');

assert_true(
    !preg_match('/\$session->set\(\s*[\'"]oe_ua_temp_password[\'"]/', $activate),
    'activate: does not set oe_ua_temp_password'
);
assert_true(
    !preg_match('/\$session->set\(\s*[\'"]oe_ua_totp_secret[\'"]/', $activate),
    'activate: does not set oe_ua_totp_secret'
);
assert_true(str_contains($activate, 'migrate(true)'), 'activate: regenerates session after verify');
assert_true(str_contains($activate, 'Cache-Control: no-store'), 'activate: no-store cache header');
assert_true(str_contains($activate, 'Referrer-Policy: no-referrer'), 'activate: referrer-policy');
assert_true(str_contains($activate, 'oe_ua_continuation_token'), 'activate: continuation token in session');
assert_true(
    str_contains($activate, "remove('oe_ua_temp_password')") && str_contains($activate, "remove('oe_ua_totp_secret')"),
    'activate: clears legacy secret session keys'
);
assert_true(
    (bool) preg_match('/complete_activation.*temporary_password|temporary_password.*complete_activation/s', $activate),
    'activate: complete step re-prompts temporary password'
);

assert_true(str_contains($admin, 'Cache-Control: no-store'), 'admin: no-store cache header');
assert_true(str_contains($admin, 'Pragma: no-cache'), 'admin: pragma no-cache');

$httpHostRuntime = false;
foreach (preg_split('/\R/', $service) as $i => $line) {
    $trim = ltrim($line);
    if ($trim === '' || str_starts_with($trim, '//') || str_starts_with($trim, '*') || str_starts_with($trim, '/*')) {
        continue;
    }
    if (str_contains($line, 'HTTP_HOST')) {
        $httpHostRuntime = true;
        echo "  note: HTTP_HOST on line " . ($i + 1) . "\n";
    }
}
assert_true(!$httpHostRuntime, 'service: no runtime HTTP_HOST usage');
assert_true(str_contains($service, 'site_addr_oath'), 'service: prefers site_addr_oath');
assert_true(str_contains($service, 'SERVER_NAME'), 'service: SERVER_NAME fallback');
assert_true(str_contains($service, 'storeEnrollmentSecrets'), 'service: stores enrollment secrets server-side');
assert_true(str_contains($service, 'encryptStandard'), 'service: encrypts TOTP with CryptoGen');
assert_true(str_contains($service, 'hashContinuationToken'), 'service: hashes continuation token');
assert_true(
    (bool) preg_match('/function completeActivation\s*\([^)]*continuationToken[^)]*temporaryPassword/s', $service),
    'service: completeActivation signature includes token + temp password'
);

assert_true(str_contains($sql, 'pending_totp_enc'), 'schema: pending_totp_enc column');
assert_true(str_contains($sql, 'activation_token_hash'), 'schema: activation_token_hash column');
assert_true(str_contains($repo, 'ensureSchema'), 'repo: ensureSchema for upgrades');
assert_true(str_contains($repo, 'storeEnrollmentSecrets'), 'repo: storeEnrollmentSecrets');
assert_true(str_contains($repo, 'clearEnrollmentSecrets'), 'repo: clearEnrollmentSecrets');

assert_true(str_contains($cfg, "'version' => '0.1.1'"), 'module version is 0.1.1');

// Pure hash logic
$token = bin2hex(random_bytes(32));
$hash = hash('sha256', $token);
assert_true(strlen($hash) === 64, 'continuation token hash length 64');
assert_true(hash_equals($hash, hash('sha256', $token)), 'hash_equals match');
assert_true(!hash_equals($hash, hash('sha256', $token . 'x')), 'hash_equals mismatch');

// PHP syntax of changed files
foreach ([
    'public/activate.php',
    'public/admin.php',
    'src/Service/ActivationService.php',
    'src/Repository/ActivationRepository.php',
] as $rel) {
    $out = [];
    $code = 0;
    exec('php -l ' . escapeshellarg($root . '/' . $rel) . ' 2>&1', $out, $code);
    assert_true($code === 0, "php -l $rel", implode(' ', $out));
}

echo "\n$passed passed, $failed failed\n";
exit($failed > 0 ? 1 : 0);
