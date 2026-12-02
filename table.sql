CREATE TABLE IF NOT EXISTS `oe_user_activation_requests` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` BIGINT UNSIGNED DEFAULT NULL,
  `username` VARCHAR(255) NOT NULL,
  `email` VARCHAR(255) DEFAULT NULL,
  `temp_password_hash` VARCHAR(255) DEFAULT NULL,
  `activation_token_hash` VARCHAR(255) DEFAULT NULL,
  `pending_totp_enc` TEXT DEFAULT NULL,
  `status` ENUM('pending', 'completed', 'expired', 'revoked') NOT NULL DEFAULT 'pending',
  `failed_attempts` INT UNSIGNED NOT NULL DEFAULT 0,
  `last_failed_at` DATETIME DEFAULT NULL,
  `last_temp_verified_at` DATETIME DEFAULT NULL,
  `expires_at` DATETIME NOT NULL,
  `completed_at` DATETIME DEFAULT NULL,
  `created_by` BIGINT UNSIGNED DEFAULT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_oe_user_activation_requests_user_id` (`user_id`),
  KEY `idx_oe_user_activation_requests_username` (`username`),
  KEY `idx_oe_user_activation_requests_status` (`status`),
  KEY `idx_oe_user_activation_requests_expires_at` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
UPDATE `modules`
SET `mod_name` = 'User Activation',
    `mod_ui_name` = 'User Activation',
    `mod_relative_link` = 'oe-module-user-activation/index.php',
    `mod_ui_active` = 1
WHERE `mod_directory` = 'oe-module-user-activation';
