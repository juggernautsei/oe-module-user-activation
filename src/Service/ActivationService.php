<?php

/**
 * User activation workflow service.
 *
 * @package OpenEMR\Modules\UserActivation
 * @license https://github.com/openemr/openemr/blob/master/LICENSE GNU General Public License 3
 */

declare(strict_types=1);

namespace OpenEMR\Modules\UserActivation\Service;

use OpenEMR\Common\Acl\AclExtended;
use OpenEMR\Common\Acl\AclMain;
use OpenEMR\Common\Auth\AuthHash;
use OpenEMR\Common\Auth\AuthUtils;
use OpenEMR\Common\Crypto\CryptoGen;
use OpenEMR\Common\Uuid\UuidRegistry;
use OpenEMR\Core\OEGlobalsBag;
use OpenEMR\Modules\UserActivation\Repository\ActivationRepository;
use RuntimeException;

class ActivationService
{
    private const DEFAULT_LOGIN_GROUP = 'Default';
    private const EXPIRATION_HOURS = 48;
    private const MAX_FAILED_ATTEMPTS = 10;
    private const MODULE_PUBLIC_PATH = '/interface/modules/custom_modules/oe-module-user-activation/public/activate.php';

    public function __construct(private readonly ActivationRepository $repository)
    {
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listRecentRequests(): array
    {
        return $this->repository->listRecentRequests();
    }

    /**
     * @param array<string, mixed> $input
     * @return array{user_id:int, request_id:int, username:string, temporary_password:string, expires_at:string}
     */
    public function createPendingUser(array $input, string $adminPassword, int $adminUserId): array
    {
        $username = $this->normalizeUsername((string) ($input['username'] ?? ''));
        $firstName = trim((string) ($input['first_name'] ?? ''));
        $middleName = trim((string) ($input['middle_name'] ?? ''));
        $lastName = trim((string) ($input['last_name'] ?? ''));
        $email = trim((string) ($input['email'] ?? ''));
        $aclGroup = trim((string) ($input['acl_group'] ?? ''));
        $loginGroup = trim((string) ($input['login_group'] ?? self::DEFAULT_LOGIN_GROUP));
        $authorized = empty($input['authorized']) ? 0 : 1;
        $calendar = empty($input['calendar']) ? 0 : 1;

        if ($username === '') {
            throw new RuntimeException(xl('Username is required.'));
        }
        if (!preg_match('/^[A-Za-z0-9_.@-]{3,64}$/', $username)) {
            throw new RuntimeException(xl('Username must be 3-64 characters and only use letters, numbers, dot, underscore, at sign, or dash.'));
        }
        if ($firstName === '' || $lastName === '') {
            throw new RuntimeException(xl('First name and last name are required.'));
        }
        if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new RuntimeException(xl('Email address is invalid.'));
        }
        if ($aclGroup === '') {
            throw new RuntimeException(xl('ACL group is required.'));
        }
        if ($loginGroup === '') {
            $loginGroup = self::DEFAULT_LOGIN_GROUP;
        }
        if ($adminPassword === '') {
            throw new RuntimeException(xl('Admin password is required.'));
        }
        if ($this->usernameExists($username)) {
            throw new RuntimeException(xl('Username already exists.'));
        }
        if (AclExtended::isGroupIncludeSuperuser($aclGroup) && !AclMain::aclCheckCore('admin', 'super')) {
            throw new RuntimeException(xl('Only a super administrator can create a user in that ACL group.'));
        }

        $temporaryPassword = $this->generateTemporaryPassword();
        $userData = [
            'password' => 'NoLongerUsed',
            'username' => $username,
            'fname' => $firstName,
            'mname' => $middleName,
            'lname' => $lastName,
            'email' => $email,
            'authorized' => $authorized,
            'calendar' => $calendar,
            'portal_user' => 0,
            'facility_id' => 0,
            'billing_facility_id' => 0,
            'see_auth' => 1,
            'active' => 0,
            'google_signin_email' => null,
        ];

        $authUtils = new AuthUtils();
        $created = $authUtils->updatePassword(
            $adminUserId,
            0,
            $adminPassword,
            $temporaryPassword,
            true,
            $userData,
            $username
        );

        if (!$created) {
            throw new RuntimeException($authUtils->getErrorMessage() ?: xl('Unable to create OpenEMR user.'));
        }

        $userId = $this->getUserIdByUsername($username);
        if ($userId <= 0) {
            throw new RuntimeException(xl('OpenEMR user was created, but the user id could not be found.'));
        }

        $this->finishOpenEmrUserSetup($userId, $username, $firstName, $middleName, $lastName, $loginGroup, [$aclGroup]);

        $expiresAt = $this->newExpirationDate();
        $requestId = $this->repository->createRequest([
            'user_id' => $userId,
            'username' => $username,
            'email' => $email,
            'expires_at' => $expiresAt,
            'created_by' => $adminUserId,
        ]);

        return [
            'user_id' => $userId,
            'request_id' => $requestId,
            'username' => $username,
            'temporary_password' => $temporaryPassword,
            'expires_at' => $expiresAt,
        ];
    }

    public function revokeActivation(int $activationId): void
    {
        $request = $this->requireRequest($activationId);
        $this->requirePendingRequest($request);

        $userId = (int) $request['user_id'];
        $this->repository->markRevoked($activationId);
        sqlStatement('UPDATE `users` SET `active` = 0 WHERE `id` = ?', [$userId]);
        $this->deleteMfaRegistrations($userId);
    }

    public function expireActivation(int $activationId): void
    {
        $request = $this->requireRequest($activationId);
        $this->requirePendingRequest($request);

        $userId = (int) $request['user_id'];
        $this->repository->markExpired($activationId);
        sqlStatement('UPDATE `users` SET `active` = 0 WHERE `id` = ?', [$userId]);
        $this->deleteMfaRegistrations($userId);
    }

    /**
     * @return array{user_id:int, request_id:int, username:string, temporary_password:string, expires_at:string}
     */
    public function regenerateTemporaryPassword(int $activationId): array
    {
        $request = $this->requireRequest($activationId);
        $this->requirePendingRequest($request);

        $userId = (int) $request['user_id'];
        $username = (string) $request['username'];
        $temporaryPassword = $this->generateTemporaryPassword();
        $expiresAt = $this->newExpirationDate();

        $this->setTemporaryPassword($userId, $temporaryPassword);
        $this->deleteMfaRegistrations($userId);
        sqlStatement('UPDATE `users` SET `active` = 0 WHERE `id` = ?', [$userId]);
        $this->repository->resetPendingActivation($activationId, $expiresAt);

        return [
            'user_id' => $userId,
            'request_id' => $activationId,
            'username' => $username,
            'temporary_password' => $temporaryPassword,
            'expires_at' => $expiresAt,
        ];
    }

    /**
     * @return array{user_id:int, request_id:int, username:string, temporary_password:string, expires_at:string}
     */
    public function resetMfa(int $activationId, int $adminUserId): array
    {
        $request = $this->requireRequest($activationId);
        $userId = (int) $request['user_id'];
        $username = (string) $request['username'];
        if ($userId <= 0 || $username === '') {
            throw new RuntimeException(xl('Activation user could not be found.'));
        }

        $temporaryPassword = $this->generateTemporaryPassword();
        $expiresAt = $this->newExpirationDate();
        $email = (string) ($request['email'] ?? '');
        if ($email === '') {
            $userRow = sqlQuery('SELECT `email` FROM `users` WHERE `id` = ?', [$userId]);
            $email = (string) ($userRow['email'] ?? '');
        }

        $this->setTemporaryPassword($userId, $temporaryPassword);
        $this->deleteMfaRegistrations($userId);
        sqlStatement('UPDATE `users` SET `active` = 0 WHERE `id` = ?', [$userId]);
        $this->repository->closePendingForUser($userId, 'revoked');

        $requestId = $this->repository->createRequest([
            'user_id' => $userId,
            'username' => $username,
            'email' => $email,
            'expires_at' => $expiresAt,
            'created_by' => $adminUserId,
        ]);

        return [
            'user_id' => $userId,
            'request_id' => $requestId,
            'username' => $username,
            'temporary_password' => $temporaryPassword,
            'expires_at' => $expiresAt,
        ];
    }

    /**
     * Verify temp password and begin enrollment: TOTP secret stored encrypted server-side only.
     *
     * @return array{
     *   request: array<string, mixed>,
     *   continuation_token: string,
     *   enrollment: array{secret:string, qr:string}
     * }
     */
    public function verifyTemporaryPassword(string $username, string $temporaryPassword): array
    {
        $username = $this->normalizeUsername($username);
        if ($username === '' || $temporaryPassword === '') {
            throw new RuntimeException(xl('Username and temporary password are required.'));
        }

        $request = $this->repository->findPendingByUsername($username);
        if ($request === null) {
            throw new RuntimeException(xl('No pending activation was found for that username, or the activation has expired.'));
        }
        if ((int) ($request['failed_attempts'] ?? 0) >= self::MAX_FAILED_ATTEMPTS) {
            throw new RuntimeException(xl('Too many failed activation attempts. Contact an administrator.'));
        }

        $passwordRow = privQuery('SELECT `password` FROM `users_secure` WHERE `id` = ?', [(int) $request['user_id']]);
        if (empty($passwordRow['password']) || !AuthHash::passwordVerify($temporaryPassword, $passwordRow['password'])) {
            $this->repository->incrementFailedAttempts((int) $request['id']);
            throw new RuntimeException(xl('Temporary password is not valid.'));
        }

        $enrollment = $this->createTotpEnrollment($username);
        $continuationToken = $this->generateContinuationToken();
        $crypto = new CryptoGen();
        $this->repository->storeEnrollmentSecrets(
            (int) $request['id'],
            $this->hashContinuationToken($continuationToken),
            $crypto->encryptStandard($enrollment['secret'])
        );

        return [
            'request' => $request,
            'continuation_token' => $continuationToken,
            'enrollment' => $enrollment,
        ];
    }

    /**
     * Load enrollment QR/secret from server-side encrypted storage (not session).
     *
     * @return array{secret:string, qr:string}
     */
    public function getEnrollmentDisplay(int $activationId, string $username, string $continuationToken): array
    {
        $request = $this->requirePendingEnrollment($activationId, $username, $continuationToken);
        $enc = (string) ($request['pending_totp_enc'] ?? '');
        if ($enc === '') {
            throw new RuntimeException(xl('Activation session expired. Start again.'));
        }

        $crypto = new CryptoGen();
        $secret = $crypto->decryptStandard($enc);
        if ($secret === '' || $secret === false || $secret === null) {
            throw new RuntimeException(xl('Activation session expired. Start again.'));
        }

        $secret = (string) $secret;

        return $this->createTotpEnrollment($username, $secret);
    }

    /**
     * @return array{secret:string, qr:string}
     */
    public function createTotpEnrollment(string $username, ?string $secret = null): array
    {
        $totp = new \Totp($secret ?: false, $username);

        return [
            'secret' => $totp->getSecret(),
            'qr' => $totp->generateQrCode(),
        ];
    }

    public function completeActivation(
        int $activationId,
        int $userId,
        string $username,
        string $continuationToken,
        string $temporaryPassword,
        string $newPassword,
        string $totpCode
    ): void {
        $request = $this->requirePendingEnrollment($activationId, $username, $continuationToken);
        if ((int) $request['user_id'] !== $userId) {
            throw new RuntimeException(xl('Activation session does not match this user.'));
        }
        if (strtotime((string) $request['expires_at']) < time()) {
            throw new RuntimeException(xl('Activation has expired. Contact an administrator.'));
        }
        if ($temporaryPassword === '' || $newPassword === '') {
            throw new RuntimeException(xl('Temporary password and new password are required.'));
        }
        if ($totpCode === '') {
            throw new RuntimeException(xl('Authenticator code is required.'));
        }

        $enc = (string) ($request['pending_totp_enc'] ?? '');
        if ($enc === '') {
            throw new RuntimeException(xl('Activation session expired. Start again.'));
        }

        $crypto = new CryptoGen();
        $totpSecret = $crypto->decryptStandard($enc);
        if ($totpSecret === '' || $totpSecret === false || $totpSecret === null) {
            throw new RuntimeException(xl('Activation session expired. Start again.'));
        }
        $totpSecret = (string) $totpSecret;

        $totp = new \Totp($totpSecret, $username);
        if (!$totp->validateCode($totpCode)) {
            $this->repository->incrementFailedAttempts($activationId);
            throw new RuntimeException(xl('Authenticator code is not valid.'));
        }

        $authUtils = new AuthUtils();
        $updated = $authUtils->updatePassword($userId, $userId, $temporaryPassword, $newPassword);
        if (!$updated) {
            throw new RuntimeException($authUtils->getErrorMessage() ?: xl('Unable to set password.'));
        }

        privStatement('DELETE FROM `login_mfa_registrations` WHERE `user_id` = ? AND `method` = ?', [$userId, 'TOTP']);
        privStatement(
            "INSERT INTO `login_mfa_registrations` (`user_id`, `method`, `name`, `var1`, `var2`) VALUES (?, 'TOTP', 'App Based 2FA', ?, '')",
            [$userId, $crypto->encryptStandard($totpSecret)]
        );

        sqlStatement('UPDATE `users` SET `active` = 1 WHERE `id` = ?', [$userId]);
        $this->repository->markCompleted($activationId);
    }

    /**
     * Canonical activation URL from OpenEMR site config (not raw HTTP_HOST).
     */
    public function activationUrl(): string
    {
        $globals = OEGlobalsBag::getInstance();
        $webroot = rtrim((string) $globals->get('webroot', ''), '/');
        $path = $webroot . self::MODULE_PUBLIC_PATH;

        $siteAddr = trim((string) $globals->get('site_addr_oath', ''));
        if ($siteAddr !== '') {
            return rtrim($siteAddr, '/') . self::MODULE_PUBLIC_PATH;
        }

        $scheme = 'https';
        $https = $globals->get('https', null);
        if ($https === null || $https === '') {
            $force = $globals->get('force_ssl', null);
            if (empty($force) && empty($globals->get('secure_cookie', null))) {
                // Prefer https when request is already TLS; otherwise https still default for copied admin links.
                $httpsOn = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
                $scheme = $httpsOn ? 'https' : 'https';
            }
        }

        // Fall back to server name only if site_addr_oath is unset (misconfiguration).
        // Do not use HTTP_HOST (host-header injection). Use SERVER_NAME from vhost config.
        $host = (string) ($globals->get('ServerName', '') ?: ($_SERVER['SERVER_NAME'] ?? 'localhost'));
        $host = preg_replace('/[^A-Za-z0-9.:_-]/', '', $host) ?: 'localhost';
        $port = (string) ($_SERVER['SERVER_PORT'] ?? '');
        if ($port !== '' && !in_array($port, ['80', '443'], true) && !str_contains($host, ':')) {
            $host .= ':' . preg_replace('/[^0-9]/', '', $port);
        }

        return $scheme . '://' . $host . $path;
    }

    private function normalizeUsername(string $username): string
    {
        return trim($username);
    }

    private function usernameExists(string $username): bool
    {
        $row = sqlQuery('SELECT `id` FROM `users` WHERE BINARY `username` = ?', [$username]);
        return !empty($row['id']);
    }

    private function getUserIdByUsername(string $username): int
    {
        $row = sqlQuery('SELECT `id` FROM `users` WHERE BINARY `username` = ?', [$username]);
        return empty($row['id']) ? 0 : (int) $row['id'];
    }

    /**
     * @param array<int, string> $aclGroups
     */
    private function finishOpenEmrUserSetup(
        int $userId,
        string $username,
        string $firstName,
        string $middleName,
        string $lastName,
        string $loginGroup,
        array $aclGroups
    ): void {
        try {
            $uuid = UuidRegistry::getRegistryForTable('users')->createUuid();
            sqlStatement('UPDATE `users` SET `uuid` = ? WHERE `id` = ?', [$uuid, $userId]);
        } catch (\Throwable $e) {
            error_log('User Activation module could not set user UUID: ' . $e->getMessage());
        }

        sqlStatement('INSERT INTO `groups` SET `name` = ?, `user` = ?', [$loginGroup, $username]);
        AclExtended::setUserAro($aclGroups, $username, $firstName, $middleName, $lastName);
        $this->deleteMfaRegistrations($userId);
    }

    /**
     * @return array<string, mixed>
     */
    private function requireRequest(int $activationId): array
    {
        if ($activationId <= 0) {
            throw new RuntimeException(xl('Activation id is required.'));
        }

        $request = $this->repository->findById($activationId);
        if ($request === null) {
            throw new RuntimeException(xl('Activation request was not found.'));
        }

        return $request;
    }

    /**
     * @param array<string, mixed> $request
     */
    private function requirePendingRequest(array $request): void
    {
        if (($request['status'] ?? '') !== 'pending') {
            throw new RuntimeException(xl('Activation is not pending.'));
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function requirePendingEnrollment(int $activationId, string $username, string $continuationToken): array
    {
        $request = $this->requireRequest($activationId);
        $this->requirePendingRequest($request);

        if (!hash_equals((string) $request['username'], $username)) {
            throw new RuntimeException(xl('Activation session does not match this user.'));
        }

        $storedHash = (string) ($request['activation_token_hash'] ?? '');
        if ($continuationToken === '' || $storedHash === '' || !hash_equals($storedHash, $this->hashContinuationToken($continuationToken))) {
            throw new RuntimeException(xl('Activation session expired. Start again.'));
        }

        return $request;
    }

    private function setTemporaryPassword(int $userId, string $temporaryPassword): void
    {
        if ($userId <= 0 || $temporaryPassword === '') {
            throw new RuntimeException(xl('User and temporary password are required.'));
        }

        $authHash = new AuthHash();
        $hashedPassword = $authHash->passwordHash($temporaryPassword);

        privStatement(
            'UPDATE `users_secure` SET `password` = ?, `last_update_password` = NOW(), ' .
            '`login_fail_counter` = 0, `total_login_fail_counter` = 0, `last_login_fail` = NULL WHERE `id` = ?',
            [$hashedPassword, $userId]
        );
    }

    private function deleteMfaRegistrations(int $userId): void
    {
        if ($userId > 0) {
            privStatement('DELETE FROM `login_mfa_registrations` WHERE `user_id` = ?', [$userId]);
        }
    }

    private function newExpirationDate(): string
    {
        return date('Y-m-d H:i:s', time() + (self::EXPIRATION_HOURS * 3600));
    }

    private function generateContinuationToken(): string
    {
        return bin2hex(random_bytes(32));
    }

    private function hashContinuationToken(string $token): string
    {
        return hash('sha256', $token);
    }

    private function generateTemporaryPassword(): string
    {
        $lower = 'abcdefghijkmnopqrstuvwxyz';
        $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
        $digits = '23456789';
        $symbols = '!@#$%*?';
        $all = $lower . $upper . $digits . $symbols;

        $chars = [
            $lower[random_int(0, strlen($lower) - 1)],
            $upper[random_int(0, strlen($upper) - 1)],
            $digits[random_int(0, strlen($digits) - 1)],
            $symbols[random_int(0, strlen($symbols) - 1)],
        ];

        for ($i = count($chars); $i < 18; $i++) {
            $chars[] = $all[random_int(0, strlen($all) - 1)];
        }

        // Fisher–Yates with random_int
        for ($i = count($chars) - 1; $i > 0; $i--) {
            $j = random_int(0, $i);
            [$chars[$i], $chars[$j]] = [$chars[$j], $chars[$i]];
        }

        return implode('', $chars);
    }
}
