<?php

/**
 * Activation request database access.
 *
 * @package OpenEMR\Modules\UserActivation
 * @license https://github.com/openemr/openemr/blob/master/LICENSE GNU General Public License 3
 */

declare(strict_types=1);

namespace OpenEMR\Modules\UserActivation\Repository;

use OpenEMR\Common\Database\QueryUtils;

class ActivationRepository
{
    private const TABLE = 'oe_user_activation_requests';

    private bool $schemaEnsured = false;

    public function ensureSchema(): void
    {
        if ($this->schemaEnsured) {
            return;
        }

        $this->schemaEnsured = true;

        if (!$this->columnExists('activation_token_hash')) {
            sqlStatement(
                'ALTER TABLE `' . self::TABLE . '` ADD COLUMN `activation_token_hash` VARCHAR(255) DEFAULT NULL'
            );
        }

        if (!$this->columnExists('pending_totp_enc')) {
            sqlStatement(
                'ALTER TABLE `' . self::TABLE . '` ADD COLUMN `pending_totp_enc` TEXT DEFAULT NULL'
            );
        }
    }

    public function expireOldRequests(): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` SET `status` = 'expired', `pending_totp_enc` = NULL, " .
            "`activation_token_hash` = NULL, `updated_at` = NOW() " .
            "WHERE `status` = 'pending' AND `expires_at` < NOW()"
        );
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listRecentRequests(): array
    {
        $this->expireOldRequests();

        $rows = [];
        $statement = sqlStatement(
            "SELECT ar.*, u.fname, u.mname, u.lname, u.active " .
            "FROM `" . self::TABLE . "` ar " .
            "LEFT JOIN `users` u ON u.id = ar.user_id " .
            "ORDER BY ar.created_at DESC LIMIT 50"
        );

        while ($row = sqlFetchArray($statement)) {
            $rows[] = $row;
        }

        return $rows;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function createRequest(array $data): int
    {
        $this->ensureSchema();

        return (int) QueryUtils::sqlInsert(
            "INSERT INTO `" . self::TABLE . "` " .
            "(`user_id`, `username`, `email`, `status`, `expires_at`, `created_by`) " .
            "VALUES (?, ?, ?, 'pending', ?, ?)",
            [
                $data['user_id'],
                $data['username'],
                $data['email'] ?: null,
                $data['expires_at'],
                $data['created_by'] ?: null,
            ]
        );
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findPendingByUsername(string $username): ?array
    {
        $this->expireOldRequests();

        $row = sqlQuery(
            "SELECT ar.*, u.active " .
            "FROM `" . self::TABLE . "` ar " .
            "INNER JOIN `users` u ON u.id = ar.user_id " .
            "WHERE BINARY ar.username = ? AND ar.status = 'pending' AND ar.expires_at >= NOW() " .
            "ORDER BY ar.created_at DESC LIMIT 1",
            [$username]
        );

        return empty($row) ? null : $row;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(int $id): ?array
    {
        $this->ensureSchema();

        $row = sqlQuery(
            "SELECT ar.*, u.active " .
            "FROM `" . self::TABLE . "` ar " .
            "INNER JOIN `users` u ON u.id = ar.user_id " .
            "WHERE ar.id = ?",
            [$id]
        );

        return empty($row) ? null : $row;
    }

    public function incrementFailedAttempts(int $id): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` " .
            "SET `failed_attempts` = `failed_attempts` + 1, `last_failed_at` = NOW(), `updated_at` = NOW() " .
            "WHERE `id` = ?",
            [$id]
        );
    }

    public function markTempPasswordVerified(int $id): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` SET `last_temp_verified_at` = NOW(), `updated_at` = NOW() WHERE `id` = ?",
            [$id]
        );
    }

    public function storeEnrollmentSecrets(int $id, string $activationTokenHash, string $pendingTotpEnc): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` " .
            "SET `activation_token_hash` = ?, `pending_totp_enc` = ?, `last_temp_verified_at` = NOW(), `updated_at` = NOW() " .
            "WHERE `id` = ? AND `status` = 'pending'",
            [$activationTokenHash, $pendingTotpEnc, $id]
        );
    }

    public function clearEnrollmentSecrets(int $id): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` " .
            "SET `activation_token_hash` = NULL, `pending_totp_enc` = NULL, `updated_at` = NOW() " .
            "WHERE `id` = ?",
            [$id]
        );
    }

    public function markCompleted(int $id): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` " .
            "SET `status` = 'completed', `completed_at` = NOW(), `updated_at` = NOW(), " .
            "`activation_token_hash` = NULL, `pending_totp_enc` = NULL " .
            "WHERE `id` = ?",
            [$id]
        );
    }

    public function markRevoked(int $id): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` " .
            "SET `status` = 'revoked', `activation_token_hash` = NULL, `pending_totp_enc` = NULL, `updated_at` = NOW() " .
            "WHERE `id` = ? AND `status` = 'pending'",
            [$id]
        );
    }

    public function markExpired(int $id): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` " .
            "SET `status` = 'expired', `expires_at` = NOW(), `activation_token_hash` = NULL, " .
            "`pending_totp_enc` = NULL, `updated_at` = NOW() " .
            "WHERE `id` = ? AND `status` = 'pending'",
            [$id]
        );
    }

    public function resetPendingActivation(int $id, string $expiresAt): void
    {
        $this->ensureSchema();

        sqlStatement(
            "UPDATE `" . self::TABLE . "` " .
            "SET `failed_attempts` = 0, `last_failed_at` = NULL, `last_temp_verified_at` = NULL, " .
            "`activation_token_hash` = NULL, `pending_totp_enc` = NULL, " .
            "`expires_at` = ?, `updated_at` = NOW() " .
            "WHERE `id` = ? AND `status` = 'pending'",
            [$expiresAt, $id]
        );
    }

    public function closePendingForUser(int $userId, string $status): void
    {
        $this->ensureSchema();

        if (!in_array($status, ['expired', 'revoked'], true)) {
            return;
        }

        sqlStatement(
            "UPDATE `" . self::TABLE . "` SET `status` = ?, `activation_token_hash` = NULL, " .
            "`pending_totp_enc` = NULL, `updated_at` = NOW() " .
            "WHERE `user_id` = ? AND `status` = 'pending'",
            [$status, $userId]
        );
    }

    private function columnExists(string $column): bool
    {
        $row = sqlQuery(
            'SHOW COLUMNS FROM `' . self::TABLE . '` LIKE ?',
            [$column]
        );

        return !empty($row);
    }
}
