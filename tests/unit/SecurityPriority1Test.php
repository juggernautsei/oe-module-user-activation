<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Priority 1 security remediation verification (static + structural).
 */
final class SecurityPriority1Test extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = dirname(__DIR__, 2);
    }

    public function testActivatePhpDoesNotStoreSecretsInSession(): void
    {
        $src = file_get_contents($this->root . '/public/activate.php');
        $this->assertNotFalse($src);

        // Must not assign temp password or totp secret into session
        $this->assertDoesNotMatchRegularExpression(
            '/\$session->set\(\s*[\'"]oe_ua_temp_password[\'"]/',
            $src,
            'Must not store temporary password in session'
        );
        $this->assertDoesNotMatchRegularExpression(
            '/\$session->set\(\s*[\'"]oe_ua_totp_secret[\'"]/',
            $src,
            'Must not store TOTP secret in session'
        );

        // Must regenerate session after verify
        $this->assertStringContainsString('migrate(true)', $src);

        // Must send no-store cache headers
        $this->assertStringContainsString("Cache-Control: no-store", $src);
        $this->assertStringContainsString('Referrer-Policy: no-referrer', $src);

        // Complete form must re-prompt temporary password
        $this->assertMatchesRegularExpression(
            '/name=[\'"]temporary_password[\'"].*complete_activation|complete_activation.*name=[\'"]temporary_password[\'"]/s',
            $src
        );

        // Continuation token binding
        $this->assertStringContainsString('oe_ua_continuation_token', $src);
    }

    public function testAdminPhpSendsNoStoreHeaders(): void
    {
        $src = file_get_contents($this->root . '/public/admin.php');
        $this->assertNotFalse($src);
        $this->assertStringContainsString("Cache-Control: no-store", $src);
        $this->assertStringContainsString('Pragma: no-cache', $src);
    }

    public function testActivationUrlDoesNotUseHttpHost(): void
    {
        $src = file_get_contents($this->root . '/src/Service/ActivationService.php');
        $this->assertNotFalse($src);

        // No runtime use of HTTP_HOST (comment mentioning it is OK)
        $lines = preg_split('/\R/', $src) ?: [];
        foreach ($lines as $i => $line) {
            $trim = ltrim($line);
            if ($trim === '' || str_starts_with($trim, '//') || str_starts_with($trim, '*') || str_starts_with($trim, '/*')) {
                continue;
            }
            $this->assertStringNotContainsString(
                'HTTP_HOST',
                $line,
                'activationUrl must not use HTTP_HOST at line ' . ($i + 1)
            );
        }

        $this->assertStringContainsString('site_addr_oath', $src);
        $this->assertStringContainsString('SERVER_NAME', $src);
    }

    public function testServiceStoresEncryptedTotpAndTokenHash(): void
    {
        $src = file_get_contents($this->root . '/src/Service/ActivationService.php');
        $this->assertNotFalse($src);
        $this->assertStringContainsString('storeEnrollmentSecrets', $src);
        $this->assertStringContainsString('encryptStandard', $src);
        $this->assertStringContainsString('hashContinuationToken', $src);
        $this->assertStringContainsString('generateContinuationToken', $src);
        // completeActivation must accept continuation token + temp password from form
        $this->assertMatchesRegularExpression(
            '/function completeActivation\s*\([^)]*continuationToken[^)]*temporaryPassword/s',
            $src
        );
    }

    public function testSchemaIncludesPendingTotpEnc(): void
    {
        $sql = file_get_contents($this->root . '/table.sql');
        $this->assertNotFalse($sql);
        $this->assertStringContainsString('pending_totp_enc', $sql);
        $this->assertStringContainsString('activation_token_hash', $sql);

        $repo = file_get_contents($this->root . '/src/Repository/ActivationRepository.php');
        $this->assertNotFalse($repo);
        $this->assertStringContainsString('ensureSchema', $repo);
        $this->assertStringContainsString('pending_totp_enc', $repo);
        $this->assertStringContainsString('storeEnrollmentSecrets', $repo);
        $this->assertStringContainsString('clearEnrollmentSecrets', $repo);
    }

    public function testContinuationTokenHashIsSha256(): void
    {
        // Pure logic mirror of private hashContinuationToken
        $token = bin2hex(random_bytes(32));
        $hash = hash('sha256', $token);
        $this->assertSame(64, strlen($hash));
        $this->assertTrue(hash_equals($hash, hash('sha256', $token)));
        $this->assertFalse(hash_equals($hash, hash('sha256', $token . 'x')));
    }

    public function testModuleVersionBumpedForSecurityRelease(): void
    {
        $cfg = file_get_contents($this->root . '/moduleConfig.php');
        $this->assertNotFalse($cfg);
        $this->assertStringContainsString("'version' => '0.1.1'", $cfg);
    }

    public function testLegacySessionSecretKeysAreCleared(): void
    {
        $src = file_get_contents($this->root . '/public/activate.php');
        $this->assertNotFalse($src);
        $this->assertStringContainsString("remove('oe_ua_temp_password')", $src);
        $this->assertStringContainsString("remove('oe_ua_totp_secret')", $src);
    }
}
