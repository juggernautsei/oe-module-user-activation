<?php

/**
 * User Activation Admin Page
 *
 * @package   OpenEMR\Modules\UserActivation
 * @license   https://github.com/openemr/openemr/blob/master/LICENSE GNU General Public License 3
 */

use OpenEMR\Common\Acl\AclExtended;
use OpenEMR\Common\Acl\AclMain;
use OpenEMR\Common\Csrf\CsrfUtils;
use OpenEMR\Common\Session\SessionWrapperFactory;
use OpenEMR\Core\Header;
use OpenEMR\Modules\UserActivation\Repository\ActivationRepository;
use OpenEMR\Modules\UserActivation\Service\ActivationService;

require_once dirname(__DIR__, 4) . '/globals.php';
require_once dirname(__DIR__) . '/src/Repository/ActivationRepository.php';
require_once dirname(__DIR__) . '/src/Service/ActivationService.php';

// H3: do not cache pages that may display temporary credentials
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('Pragma: no-cache');

$session = SessionWrapperFactory::getInstance()->getActiveSession();
if (empty($session->get('csrf_private_key', null))) {
    CsrfUtils::setupCsrfKey($session);
}
$csrfToken = CsrfUtils::collectCsrfToken(session: $session);

if (!AclMain::aclCheckCore('admin', 'users')) {
    echo xlt('Not authorized');
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && (string) ($_GET['action'] ?? '') === 'csrf_token') {
    header('Content-Type: application/json');
    echo json_encode(['csrf_token_form' => $csrfToken]);
    exit;
}

$service = new ActivationService(new ActivationRepository());
$flashError = '';
$flashSuccess = '';
$credentialTitle = xl('Pending user created');
$createdActivation = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $submittedCsrfToken = $_POST['csrf_token_form'] ?? '';
    if (!is_string($submittedCsrfToken) || !CsrfUtils::verifyCsrfToken($submittedCsrfToken, $session)) {
        $flashError = xl('Security token expired. Refresh this page and try again.');
    } else {
        $action = (string) ($_POST['action'] ?? '');

        try {
            if ($action === 'create_pending_user') {
                $createdActivation = $service->createPendingUser(
                    $_POST,
                    (string) ($_POST['admin_password'] ?? ''),
                    (int) $session->get('authUserID')
                );
                $credentialTitle = xl('Pending user created');
            } elseif ($action === 'regenerate_temporary_password') {
                $createdActivation = $service->regenerateTemporaryPassword((int) ($_POST['activation_id'] ?? 0));
                $credentialTitle = xl('Temporary password regenerated');
            } elseif ($action === 'reset_mfa') {
                $createdActivation = $service->resetMfa((int) ($_POST['activation_id'] ?? 0), (int) $session->get('authUserID'));
                $credentialTitle = xl('MFA reset started');
            } elseif ($action === 'revoke_activation') {
                $service->revokeActivation((int) ($_POST['activation_id'] ?? 0));
                $flashSuccess = xl('Activation revoked.');
            } elseif ($action === 'expire_activation') {
                $service->expireActivation((int) ($_POST['activation_id'] ?? 0));
                $flashSuccess = xl('Activation expired.');
            }
        } catch (Throwable $e) {
            $flashError = $e->getMessage();
        }
    }
}

$aclGroups = AclExtended::aclGetGroupTitleList();
if (!is_array($aclGroups)) {
    $aclGroups = [];
}
sort($aclGroups);

$loginGroups = collectLoginGroups();
$requests = $service->listRecentRequests();
$activationUrl = $service->activationUrl();

function collectLoginGroups(): array
{
    $groups = [];
    $statement = sqlStatement('SELECT DISTINCT `name` FROM `groups` WHERE `name` != ? ORDER BY `name`', ['']);
    while ($row = sqlFetchArray($statement)) {
        if (!empty($row['name'])) {
            $groups[] = $row['name'];
        }
    }

    if ($groups === []) {
        $groups[] = 'Default';
    }

    return $groups;
}

function activationStatusClass(string $status): string
{
    return match ($status) {
        'completed' => 'ua-status-completed',
        'expired' => 'ua-status-expired',
        'revoked' => 'ua-status-revoked',
        default => 'ua-status-pending',
    };
}

function activationStatusLabel(string $status): string
{
    return match ($status) {
        'completed' => xl('Completed'),
        'expired' => xl('Expired'),
        'revoked' => xl('Revoked'),
        default => xl('Pending'),
    };
}
?>
<!doctype html>
<html>
<head>
    <?php Header::setupHeader(); ?>
    <link rel="stylesheet" href="<?php echo attr(($GLOBALS['webroot'] ?? '') . '/public/assets/@fortawesome/fontawesome-free/css/all.min.css'); ?>">
    <title><?php echo xlt('User Activation'); ?></title>
    <style>
        .ua-shell {
            padding: 1rem 1.25rem 1.5rem;
        }

        .ua-toolbar {
            align-items: center;
            border-bottom: 1px solid var(--gray200, #d8dee4);
            display: flex;
            justify-content: space-between;
            margin-bottom: 1rem;
            padding-bottom: .875rem;
        }

        .ua-title {
            color: var(--black, #202124);
            font-size: 1.35rem;
            font-weight: 650;
            line-height: 1.2;
            margin: 0;
        }

        .ua-alert {
            border-radius: 6px;
            margin-bottom: 1rem;
        }

        .ua-success {
            background: #eef8f1;
            border: 1px solid #b8dfc4;
            border-radius: 8px;
            margin-bottom: 1rem;
            padding: 1rem;
        }

        .ua-success-title {
            align-items: center;
            color: #14532d;
            display: flex;
            font-size: 1rem;
            font-weight: 700;
            gap: .5rem;
            margin-bottom: .875rem;
        }

        .ua-copy-grid {
            display: grid;
            gap: .75rem;
            grid-template-columns: minmax(220px, 1fr) minmax(260px, 1.4fr) minmax(320px, 2fr);
        }

        .ua-field-label {
            color: #38414a;
            display: block;
            font-size: .78rem;
            font-weight: 700;
            margin-bottom: .3rem;
            text-transform: uppercase;
        }

        .ua-copy-input {
            background: #fff;
            border-color: #b9c2cc;
            font-family: Consolas, Monaco, monospace;
            font-weight: 700;
        }

        .ua-copy-button {
            align-items: center;
            display: inline-flex;
            justify-content: center;
            min-width: 2.5rem;
        }

        .ua-grid {
            align-items: start;
            display: grid;
            gap: 1rem;
            grid-template-columns: minmax(360px, 5fr) minmax(420px, 7fr);
        }

        .ua-panel {
            background: #fff;
            border: 1px solid var(--gray200, #d8dee4);
            border-radius: 8px;
            box-shadow: 0 1px 2px rgba(15, 23, 42, .05);
        }

        .ua-panel-header {
            align-items: center;
            border-bottom: 1px solid var(--gray200, #d8dee4);
            display: flex;
            justify-content: space-between;
            padding: .875rem 1rem;
        }

        .ua-panel-title {
            font-size: 1rem;
            font-weight: 700;
            margin: 0;
        }

        .ua-panel-body {
            padding: 1rem;
        }

        .ua-form-grid {
            display: grid;
            gap: .875rem;
            grid-template-columns: repeat(12, minmax(0, 1fr));
        }

        .ua-col-2 { grid-column: span 2; }
        .ua-col-5 { grid-column: span 5; }
        .ua-col-6 { grid-column: span 6; }
        .ua-col-12 { grid-column: span 12; }

        .ua-panel .form-group {
            margin-bottom: 0;
        }

        .ua-panel label {
            color: #2f3944;
            font-size: .84rem;
            font-weight: 650;
            margin-bottom: .3rem;
        }

        .ua-check-row {
            align-items: center;
            display: flex;
            gap: 1.25rem;
            min-height: 2.35rem;
        }

        .ua-table {
            margin-bottom: 0;
        }

        .ua-table thead th {
            background: #f6f8fa;
            border-bottom: 1px solid #d8dee4;
            color: #3b4652;
            font-size: .78rem;
            font-weight: 700;
            text-transform: uppercase;
            white-space: nowrap;
        }

        .ua-table td {
            vertical-align: middle;
        }

        .ua-name {
            color: #1f2933;
            font-weight: 650;
        }

        .ua-muted {
            color: #667085;
            font-size: .82rem;
        }

        .ua-status {
            border-radius: 999px;
            display: inline-flex;
            font-size: .76rem;
            font-weight: 700;
            line-height: 1;
            padding: .35rem .55rem;
        }

        .ua-status-pending {
            background: #fff4cc;
            color: #7a4e00;
        }

        .ua-status-completed {
            background: #dff7e8;
            color: #116329;
        }

        .ua-status-expired {
            background: #edf2f7;
            color: #344054;
        }

        .ua-status-revoked {
            background: #fde2e1;
            color: #9f1d1d;
        }

        .ua-active-dot {
            border-radius: 999px;
            display: inline-block;
            height: .55rem;
            margin-right: .35rem;
            width: .55rem;
        }

        .ua-active-yes {
            background: #1f9d55;
        }

        .ua-active-no {
            background: #c9d1d9;
        }

        .ua-empty {
            color: #667085;
            padding: 1rem;
            text-align: center;
        }

        .ua-actions {
            display: flex;
            flex-wrap: wrap;
            gap: .35rem;
            min-width: 210px;
        }

        .ua-action-form {
            margin: 0;
        }

        .ua-action-button {
            align-items: center;
            display: inline-flex;
            gap: .3rem;
            white-space: nowrap;
        }

        @media (max-width: 1180px) {
            .ua-copy-grid,
            .ua-grid {
                grid-template-columns: 1fr;
            }
        }

        @media (max-width: 720px) {
            .ua-shell {
                padding: .75rem;
            }

            .ua-toolbar,
            .ua-panel-header {
                align-items: stretch;
                flex-direction: column;
                gap: .75rem;
            }

            .ua-col-2,
            .ua-col-5,
            .ua-col-6,
            .ua-col-12 {
                grid-column: span 12;
            }
        }
    </style>
</head>
<body class="body_top">
<main class="ua-shell">
    <div class="ua-toolbar">
        <h1 class="ua-title"><?php echo xlt('User Activation'); ?></h1>
        <a class="btn btn-sm btn-outline-primary" href="<?php echo attr($activationUrl); ?>" target="_blank" rel="noopener">
            <i class="fa-solid fa-arrow-up-right-from-square mr-1" aria-hidden="true"></i>
            <?php echo xlt('Open Activation Page'); ?>
        </a>
    </div>

    <?php if ($flashError !== '') { ?>
        <div class="alert alert-danger ua-alert"><?php echo text($flashError); ?></div>
    <?php } ?>

    <?php if ($flashSuccess !== '') { ?>
        <div class="alert alert-success ua-alert"><?php echo text($flashSuccess); ?></div>
    <?php } ?>

    <?php if ($createdActivation !== null) { ?>
        <section class="ua-success" aria-live="polite">
            <div class="ua-success-title">
                <i class="fa-solid fa-circle-check" aria-hidden="true"></i>
                <span><?php echo text($credentialTitle); ?></span>
            </div>
            <div class="ua-copy-grid">
                <div>
                    <label class="ua-field-label" for="created_username"><?php echo xlt('Username'); ?></label>
                    <div class="input-group">
                        <input class="form-control ua-copy-input" id="created_username" type="text" readonly value="<?php echo attr($createdActivation['username']); ?>">
                        <div class="input-group-append">
                            <button class="btn btn-outline-secondary ua-copy-button" type="button" data-copy-target="created_username" title="<?php echo xla('Copy username'); ?>" aria-label="<?php echo xla('Copy username'); ?>">
                                <i class="fa-regular fa-copy" aria-hidden="true"></i>
                            </button>
                        </div>
                    </div>
                </div>
                <div>
                    <label class="ua-field-label" for="created_temp_password"><?php echo xlt('Temporary Password'); ?></label>
                    <div class="input-group">
                        <input class="form-control ua-copy-input" id="created_temp_password" type="text" readonly value="<?php echo attr($createdActivation['temporary_password']); ?>">
                        <div class="input-group-append">
                            <button class="btn btn-outline-secondary ua-copy-button" type="button" data-copy-target="created_temp_password" title="<?php echo xla('Copy temporary password'); ?>" aria-label="<?php echo xla('Copy temporary password'); ?>">
                                <i class="fa-regular fa-copy" aria-hidden="true"></i>
                            </button>
                        </div>
                    </div>
                </div>
                <div>
                    <label class="ua-field-label" for="created_activation_url"><?php echo xlt('Activation Page'); ?></label>
                    <div class="input-group">
                        <input class="form-control" id="created_activation_url" type="text" readonly value="<?php echo attr($activationUrl); ?>">
                        <div class="input-group-append">
                            <button class="btn btn-outline-secondary ua-copy-button" type="button" data-copy-target="created_activation_url" title="<?php echo xla('Copy activation page'); ?>" aria-label="<?php echo xla('Copy activation page'); ?>">
                                <i class="fa-regular fa-copy" aria-hidden="true"></i>
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </section>
    <?php } ?>

    <div class="ua-grid">
        <section class="ua-panel">
            <div class="ua-panel-header">
                <h2 class="ua-panel-title"><?php echo xlt('Create Pending User'); ?></h2>
            </div>
            <div class="ua-panel-body">
                <form method="post" action="admin.php" autocomplete="off">
                    <input type="hidden" name="csrf_token_form" value="<?php echo attr($csrfToken); ?>">
                    <input type="hidden" name="action" value="create_pending_user">

                    <div class="ua-form-grid">
                        <div class="form-group ua-col-6">
                            <label for="username"><?php echo xlt('Username'); ?></label>
                            <input class="form-control" id="username" name="username" type="text" required maxlength="64">
                        </div>
                        <div class="form-group ua-col-6">
                            <label for="email"><?php echo xlt('Email'); ?></label>
                            <input class="form-control" id="email" name="email" type="email" maxlength="255">
                        </div>

                        <div class="form-group ua-col-5">
                            <label for="first_name"><?php echo xlt('First Name'); ?></label>
                            <input class="form-control" id="first_name" name="first_name" type="text" required maxlength="255">
                        </div>
                        <div class="form-group ua-col-2">
                            <label for="middle_name"><?php echo xlt('Middle'); ?></label>
                            <input class="form-control" id="middle_name" name="middle_name" type="text" maxlength="255">
                        </div>
                        <div class="form-group ua-col-5">
                            <label for="last_name"><?php echo xlt('Last Name'); ?></label>
                            <input class="form-control" id="last_name" name="last_name" type="text" required maxlength="255">
                        </div>

                        <div class="form-group ua-col-6">
                            <label for="login_group"><?php echo xlt('Login Group'); ?></label>
                            <select class="form-control" id="login_group" name="login_group">
                                <?php foreach ($loginGroups as $group) { ?>
                                    <option value="<?php echo attr($group); ?>" <?php echo $group === 'Default' ? 'selected' : ''; ?>><?php echo text($group); ?></option>
                                <?php } ?>
                            </select>
                        </div>
                        <div class="form-group ua-col-6">
                            <label for="acl_group"><?php echo xlt('ACL Role'); ?></label>
                            <select class="form-control" id="acl_group" name="acl_group" required>
                                <option value=""><?php echo xlt('Select role'); ?></option>
                                <?php foreach ($aclGroups as $group) { ?>
                                    <option value="<?php echo attr($group); ?>"><?php echo text(xl_gacl_group($group)); ?></option>
                                <?php } ?>
                            </select>
                        </div>

                        <div class="form-group ua-col-12">
                            <div class="ua-check-row">
                                <div class="form-check">
                                    <input class="form-check-input" id="authorized" name="authorized" type="checkbox" value="1">
                                    <label class="form-check-label" for="authorized"><?php echo xlt('Authorized Provider'); ?></label>
                                </div>
                                <div class="form-check">
                                    <input class="form-check-input" id="calendar" name="calendar" type="checkbox" value="1">
                                    <label class="form-check-label" for="calendar"><?php echo xlt('Show On Calendar'); ?></label>
                                </div>
                            </div>
                        </div>

                        <div class="form-group ua-col-12">
                            <label for="admin_password"><?php echo xlt('Your Admin Password'); ?></label>
                            <input class="form-control" id="admin_password" name="admin_password" type="password" required autocomplete="current-password">
                        </div>

                        <div class="ua-col-12">
                            <button class="btn btn-primary" type="submit">
                                <i class="fa-solid fa-user-plus mr-1" aria-hidden="true"></i>
                                <?php echo xlt('Create Pending User'); ?>
                            </button>
                        </div>
                    </div>
                </form>
            </div>
        </section>

        <section class="ua-panel">
            <div class="ua-panel-header">
                <h2 class="ua-panel-title"><?php echo xlt('Recent Activations'); ?></h2>
                <span class="ua-muted"><?php echo text(count($requests)); ?> <?php echo xlt('records'); ?></span>
            </div>
            <div class="table-responsive">
                <table class="table table-hover ua-table">
                    <thead>
                    <tr>
                        <th scope="col"><?php echo xlt('Username'); ?></th>
                        <th scope="col"><?php echo xlt('Name'); ?></th>
                        <th scope="col"><?php echo xlt('Status'); ?></th>
                        <th scope="col"><?php echo xlt('Active'); ?></th>
                        <th scope="col"><?php echo xlt('Expires'); ?></th>
                        <th scope="col"><?php echo xlt('Created'); ?></th>
                        <th scope="col"><?php echo xlt('Actions'); ?></th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if ($requests === []) { ?>
                        <tr><td colspan="7"><div class="ua-empty"><?php echo xlt('No activation requests yet.'); ?></div></td></tr>
                    <?php } ?>
                    <?php foreach ($requests as $request) { ?>
                        <?php
                        $status = (string) ($request['status'] ?? 'pending');
                        $active = !empty($request['active']);
                        $name = trim(($request['fname'] ?? '') . ' ' . ($request['mname'] ?? '') . ' ' . ($request['lname'] ?? ''));
                        ?>
                        <tr>
                            <td><span class="ua-name"><?php echo text($request['username'] ?? ''); ?></span></td>
                            <td><?php echo $name === '' ? '<span class="ua-muted">' . xlt('Not set') . '</span>' : text($name); ?></td>
                            <td><span class="ua-status <?php echo attr(activationStatusClass($status)); ?>"><?php echo text(activationStatusLabel($status)); ?></span></td>
                            <td>
                                <span class="ua-active-dot <?php echo $active ? 'ua-active-yes' : 'ua-active-no'; ?>" aria-hidden="true"></span>
                                <?php echo $active ? xlt('Yes') : xlt('No'); ?>
                            </td>
                            <td><span class="ua-muted"><?php echo text($request['expires_at'] ?? ''); ?></span></td>
                            <td><span class="ua-muted"><?php echo text($request['created_at'] ?? ''); ?></span></td>
                            <td>
                                <div class="ua-actions">
                                    <?php if ($status === 'pending') { ?>
                                        <form class="ua-action-form" method="post" action="admin.php">
                                            <input type="hidden" name="csrf_token_form" value="<?php echo attr($csrfToken); ?>">
                                            <input type="hidden" name="activation_id" value="<?php echo attr($request['id']); ?>">
                                            <input type="hidden" name="action" value="regenerate_temporary_password">
                                            <button class="btn btn-sm btn-outline-primary ua-action-button" type="submit" data-confirm="<?php echo xla('Regenerate this temporary password? The old temporary password will stop working.'); ?>">
                                                <i class="fa-solid fa-rotate" aria-hidden="true"></i><?php echo xlt('Regenerate'); ?>
                                            </button>
                                        </form>
                                        <form class="ua-action-form" method="post" action="admin.php">
                                            <input type="hidden" name="csrf_token_form" value="<?php echo attr($csrfToken); ?>">
                                            <input type="hidden" name="activation_id" value="<?php echo attr($request['id']); ?>">
                                            <input type="hidden" name="action" value="expire_activation">
                                            <button class="btn btn-sm btn-outline-secondary ua-action-button" type="submit" data-confirm="<?php echo xla('Expire this activation now?'); ?>">
                                                <i class="fa-regular fa-clock" aria-hidden="true"></i><?php echo xlt('Expire'); ?>
                                            </button>
                                        </form>
                                        <form class="ua-action-form" method="post" action="admin.php">
                                            <input type="hidden" name="csrf_token_form" value="<?php echo attr($csrfToken); ?>">
                                            <input type="hidden" name="activation_id" value="<?php echo attr($request['id']); ?>">
                                            <input type="hidden" name="action" value="revoke_activation">
                                            <button class="btn btn-sm btn-outline-danger ua-action-button" type="submit" data-confirm="<?php echo xla('Revoke this activation? The user will not be able to complete it.'); ?>">
                                                <i class="fa-solid fa-ban" aria-hidden="true"></i><?php echo xlt('Revoke'); ?>
                                            </button>
                                        </form>
                                    <?php } ?>
                                    <?php if (!empty($request['user_id']) && $active && $status === 'completed') { ?>
                                        <form class="ua-action-form" method="post" action="admin.php">
                                            <input type="hidden" name="csrf_token_form" value="<?php echo attr($csrfToken); ?>">
                                            <input type="hidden" name="activation_id" value="<?php echo attr($request['id']); ?>">
                                            <input type="hidden" name="action" value="reset_mfa">
                                            <button class="btn btn-sm btn-outline-warning ua-action-button" type="submit" data-confirm="<?php echo xla('Reset MFA for this user? The user will be deactivated and must complete activation again with a new temporary password.'); ?>">
                                                <i class="fa-solid fa-mobile-screen-button" aria-hidden="true"></i><?php echo xlt('Reset MFA'); ?>
                                            </button>
                                        </form>
                                    <?php } ?>
                                    <?php if ($status !== 'pending' && !($active && $status === 'completed')) { ?>
                                        <span class="ua-muted"><?php echo xlt('No actions'); ?></span>
                                    <?php } ?>
                                </div>
                            </td>
                        </tr>
                    <?php } ?>
                    </tbody>
                </table>
            </div>
        </section>
    </div>
</main>

<script>
document.addEventListener('submit', function (event) {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || form.method.toLowerCase() !== 'post') {
        return;
    }

    if (form.dataset.csrfFresh === '1') {
        delete form.dataset.csrfFresh;
        return;
    }

    const tokenInput = form.querySelector('input[name="csrf_token_form"]');
    if (!tokenInput) {
        return;
    }

    event.preventDefault();

    fetch('admin.php?action=csrf_token', {
        credentials: 'same-origin',
        headers: { 'Accept': 'application/json' }
    }).then(function (response) {
        if (!response.ok) {
            throw new Error('Unable to refresh token.');
        }
        return response.json();
    }).then(function (data) {
        if (data && data.csrf_token_form) {
            tokenInput.value = data.csrf_token_form;
        }
        form.dataset.csrfFresh = '1';
        form.submit();
    }).catch(function () {
        form.dataset.csrfFresh = '1';
        form.submit();
    });
});

document.addEventListener('click', function (event) {
    const actionButton = event.target.closest('[data-confirm]');
    if (actionButton && !window.confirm(actionButton.getAttribute('data-confirm'))) {
        event.preventDefault();
        return;
    }

    const button = event.target.closest('[data-copy-target]');
    if (!button) {
        return;
    }

    const target = document.getElementById(button.getAttribute('data-copy-target'));
    if (!target) {
        return;
    }

    const value = target.value || target.textContent || '';
    const icon = button.querySelector('i');
    const originalTitle = button.getAttribute('title') || '';

    const markCopied = function () {
        if (icon) {
            icon.className = 'fa-solid fa-check';
        }
        button.classList.remove('btn-outline-secondary');
        button.classList.add('btn-success');
        button.setAttribute('title', <?php echo js_escape(xl('Copied')); ?>);
        button.setAttribute('aria-label', <?php echo js_escape(xl('Copied')); ?>);

        window.setTimeout(function () {
            if (icon) {
                icon.className = 'fa-regular fa-copy';
            }
            button.classList.remove('btn-success');
            button.classList.add('btn-outline-secondary');
            button.setAttribute('title', originalTitle);
            button.setAttribute('aria-label', originalTitle);
        }, 1400);
    };

    const fallbackCopy = function () {
        const textarea = document.createElement('textarea');
        textarea.value = value;
        textarea.setAttribute('readonly', 'readonly');
        textarea.style.position = 'fixed';
        textarea.style.left = '-9999px';
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
        markCopied();
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(markCopied).catch(fallbackCopy);
    } else {
        fallbackCopy();
    }
});
</script>
</body>
</html>