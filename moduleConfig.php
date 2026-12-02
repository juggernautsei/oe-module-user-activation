<?php

/**
 * User Activation Module Information
 *
 * @package   OpenEMR
 * @link      https://www.open-emr.org
 * @license   https://github.com/openemr/openemr/blob/master/LICENSE GNU General Public License 3
 */

return [
    'name' => 'User Activation',
    'description' => 'Pre-login account activation, temporary password setup, and MFA enrollment without modifying OpenEMR core.',
    'version' => '0.1.1',
    'author' => 'Custom Development',
    'license' => 'GPL-3.0',
    'acl_category' => 'admin',
    'acl_section' => 'users',

    'require' => [
        'openemr' => '>=8.0.0',
    ],

    'tables' => [
        'oe_user_activation_requests',
    ],

    'menu' => [
        [
            'label' => 'User Activation',
            'menu_id' => 'admin',
            'acl' => ['admin', 'users'],
            'url' => '/interface/modules/custom_modules/oe-module-user-activation/public/admin.php',
        ],
    ],

    'install' => [
        'sql' => 'table.sql',
    ],
];

