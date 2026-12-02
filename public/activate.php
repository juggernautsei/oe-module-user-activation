<?php

/**
 * Public User Activation Page
 *
 * This page is intentionally available before normal OpenEMR login.
 * It must never show patient or protected chart data.
 *
 * @package   OpenEMR\Modules\UserActivation
 * @license   https://github.com/openemr/openemr/blob/master/LICENSE GNU General Public License 3
 */

use OpenEMR\Common\Csrf\CsrfUtils;
use OpenEMR\Common\Session\SessionWrapperFactory;
use OpenEMR\Core\Header;
use OpenEMR\Core\OEGlobalsBag;
use OpenEMR\Modules\UserActivation\Repository\ActivationRepository;
use OpenEMR\Modules\UserActivation\Service\ActivationService;

$ignoreAuth = true;
$sessionAllowWrite = true;

require_once dirname(__DIR__, 4) . '/globals.php';
require_once OEGlobalsBag::getInstance()->getSrcDir() . '/classes/Totp.class.php';
require_once dirname(__DIR__) . '/src/Repository/ActivationRepository.php';
require_once dirname(__DIR__) . '/src/Service/ActivationService.php';

// H3: never cache credential / MFA enrollment pages
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('Pragma: no-cache');
header('Referrer-Policy: no-referrer');

$session = SessionWrapperFactory::getInstance()->getActiveSession();
if (empty($session->get('csrf_private_key', null))) {
    CsrfUtils::setupCsrfKey($session);
}
$service = new ActivationService(new ActivationRepository());
$error = '';
$success = false;
$step = 'verify';
$enrollment = null;
$username = '';

/**
 * Session keys after verify contain no password and no TOTP secret (P1 / H1).
 */
function clearActivationSession($session): void
{
    foreach ([
        'oe_ua_activation_id',
        'oe_ua_user_id',
        'oe_ua_username',
        'oe_ua_continuation_token',
        'oe_ua_verified_at',
        // legacy keys from pre-P1 releases
        'oe_ua_temp_password',
        'oe_ua_totp_secret',
    ] as $key) {
        $session->remove($key);
    }
}

function loadEnrollmentFromServer($service, $session): ?array
{
    $activationId = (int) $session->get('oe_ua_activation_id');
    $username = (string) $session->get('oe_ua_username');
    $token = (string) $session->get('oe_ua_continuation_token');
    $verifiedAt = (int) $session->get('oe_ua_verified_at');

    if ($activationId <= 0 || $username === '' || $token === '') {
        return null;
    }
    if ($verifiedAt <= 0 || (time() - $verifiedAt) > 1800) {
        return null;
    }

    try {
        return $service->getEnrollmentDisplay($activationId, $username, $token);
    } catch (Throwable $e) {
        return null;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    CsrfUtils::checkCsrfInput(INPUT_POST, dieOnFail: true);
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'verify_temp_password') {
        $username = trim((string) ($_POST['username'] ?? ''));
        $temporaryPassword = (string) ($_POST['temporary_password'] ?? '');

        try {
            $result = $service->verifyTemporaryPassword($username, $temporaryPassword);
            $request = $result['request'];
            $enrollment = $result['enrollment'];

            // H2: regenerate session id after privilege step
            $session->migrate(true);

            $session->set('oe_ua_activation_id', (int) $request['id']);
            $session->set('oe_ua_user_id', (int) $request['user_id']);
            $session->set('oe_ua_username', $username);
            $session->set('oe_ua_continuation_token', $result['continuation_token']);
            $session->set('oe_ua_verified_at', time());
            // Explicitly drop any legacy secret keys
            $session->remove('oe_ua_temp_password');
            $session->remove('oe_ua_totp_secret');

            $step = 'complete';
        } catch (Throwable $e) {
            $error = $e->getMessage();
            clearActivationSession($session);
        }
    } elseif ($action === 'complete_activation') {
        $activationId = (int) $session->get('oe_ua_activation_id');
        $userId = (int) $session->get('oe_ua_user_id');
        $username = (string) $session->get('oe_ua_username');
        $continuationToken = (string) $session->get('oe_ua_continuation_token');
        $verifiedAt = (int) $session->get('oe_ua_verified_at');
        $temporaryPassword = (string) ($_POST['temporary_password'] ?? '');
        $newPassword = (string) ($_POST['new_password'] ?? '');
        $confirmPassword = (string) ($_POST['confirm_password'] ?? '');
        $totpCode = trim((string) ($_POST['totp_code'] ?? ''));

        try {
            if ($activationId <= 0 || $userId <= 0 || $username === '' || $continuationToken === '') {
                throw new RuntimeException(xl('Activation session expired. Start again.'));
            }
            if ($verifiedAt <= 0 || (time() - $verifiedAt) > 1800) {
                throw new RuntimeException(xl('Activation session expired. Start again.'));
            }
            if (!hash_equals($newPassword, $confirmPassword)) {
                throw new RuntimeException(xl('Passwords do not match.'));
            }

            $service->completeActivation(
                $activationId,
                $userId,
                $username,
                $continuationToken,
                $temporaryPassword,
                $newPassword,
                $totpCode
            );
            clearActivationSession($session);
            $success = true;
            $step = 'success';
        } catch (Throwable $e) {
            $error = $e->getMessage();
            $enrollment = loadEnrollmentFromServer($service, $session);
            if ($enrollment !== null) {
                $step = 'complete';
            } else {
                clearActivationSession($session);
                $step = 'verify';
            }
        }
    }
} elseif (!empty($session->get('oe_ua_activation_id'))) {
    // GET with active enrollment session: redisplay complete step from DB
    $enrollment = loadEnrollmentFromServer($service, $session);
    if ($enrollment !== null) {
        $username = (string) $session->get('oe_ua_username');
        $step = 'complete';
    } else {
        clearActivationSession($session);
    }
}
?>
<!doctype html>
<html>
<head>
    <?php Header::setupHeader(); ?>
    <meta name="robots" content="noindex, nofollow">
    <title><?php echo xlt('Activate Account'); ?></title>
</head>
<body class="body_top">
<main class="container mt-3" style="max-width: 760px;">
    <h1 class="h3 mb-3"><?php echo xlt('Activate Account'); ?></h1>

    <?php if ($error !== '') { ?>
        <div class="alert alert-danger"><?php echo text($error); ?></div>
    <?php } ?>

    <?php if ($success) { ?>
        <div class="alert alert-success">
            <h2 class="h5"><?php echo xlt('Account activated'); ?></h2>
            <p class="mb-0">
                <?php echo xlt('Your password and authenticator app are set up. You can now log into OpenEMR normally.'); ?>
            </p>
        </div>
        <a class="btn btn-primary" href="<?php echo attr(OEGlobalsBag::getInstance()->get('webroot') . '/interface/login/login.php'); ?>">
            <?php echo xlt('Go To Login'); ?>
        </a>
    <?php } elseif ($step === 'complete' && $enrollment !== null) { ?>
        <p class="lead"><?php echo xlt('Set your permanent password and connect your authenticator app.'); ?></p>
        <p class="text-muted"><?php echo xlt('Re-enter the temporary password from your administrator, then choose a new password and enter a code from your authenticator app.'); ?></p>

        <form method="post" action="activate.php" autocomplete="off">
            <input type="hidden" name="csrf_token_form" value="<?php echo attr(CsrfUtils::collectCsrfToken(session: $session)); ?>">
            <input type="hidden" name="action" value="complete_activation">

            <div class="form-group">
                <label><?php echo xlt('Username'); ?></label>
                <input class="form-control" type="text" readonly value="<?php echo attr($username); ?>">
            </div>

            <div class="form-group">
                <label for="temporary_password"><?php echo xlt('Temporary Password'); ?></label>
                <input class="form-control" id="temporary_password" name="temporary_password" type="password" required autocomplete="current-password">
            </div>

            <div class="form-row">
                <div class="form-group col-md-6">
                    <label for="new_password"><?php echo xlt('New Password'); ?></label>
                    <input class="form-control" id="new_password" name="new_password" type="password" required autocomplete="new-password">
                </div>
                <div class="form-group col-md-6">
                    <label for="confirm_password"><?php echo xlt('Confirm Password'); ?></label>
                    <input class="form-control" id="confirm_password" name="confirm_password" type="password" required autocomplete="new-password">
                </div>
            </div>

            <hr>

            <div class="text-center mb-3">
                <p><?php echo xlt('Scan this QR code with Google Authenticator, Microsoft Authenticator, Authy, or another TOTP app.'); ?></p>
                <img src="<?php echo attr($enrollment['qr']); ?>" alt="<?php echo xla('Authenticator QR code'); ?>" style="height: 220px; width: 220px;">
                <p class="mt-2 mb-0"><?php echo xlt('Manual setup key'); ?></p>
                <code><?php echo text($enrollment['secret']); ?></code>
            </div>

            <div class="form-group">
                <label for="totp_code"><?php echo xlt('6-Digit Authenticator Code'); ?></label>
                <input class="form-control" id="totp_code" name="totp_code" type="text" required inputmode="numeric" maxlength="12" autocomplete="one-time-code">
            </div>

            <button class="btn btn-primary" type="submit"><?php echo xlt('Activate Account'); ?></button>
        </form>
    <?php } else { ?>
        <p class="lead"><?php echo xlt('Enter the username and temporary password provided by your administrator.'); ?></p>

        <form method="post" action="activate.php" autocomplete="off">
            <input type="hidden" name="csrf_token_form" value="<?php echo attr(CsrfUtils::collectCsrfToken(session: $session)); ?>">
            <input type="hidden" name="action" value="verify_temp_password">

            <div class="form-group">
                <label for="username"><?php echo xlt('Username'); ?></label>
                <input class="form-control" id="username" name="username" type="text" required autocomplete="username" value="<?php echo attr($username); ?>">
            </div>
            <div class="form-group">
                <label for="temporary_password"><?php echo xlt('Temporary Password'); ?></label>
                <input class="form-control" id="temporary_password" name="temporary_password" type="password" required autocomplete="current-password">
            </div>
            <button class="btn btn-primary" type="submit"><?php echo xlt('Continue'); ?></button>
        </form>
    <?php } ?>
</main>
</body>
</html>
