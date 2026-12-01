<?php

/**
 * User Activation Module Bootstrap
 *
 * @package   OpenEMR\Modules\UserActivation
 * @license   https://github.com/openemr/openemr/blob/master/LICENSE GNU General Public License 3
 */

use OpenEMR\Core\ModulesClassLoader;
use OpenEMR\Modules\UserActivation\Bootstrap;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

/**
 * @var ModulesClassLoader $classLoader
 * @var EventDispatcherInterface $eventDispatcher
 */
$classLoader->registerNamespaceIfNotExists('OpenEMR\\Modules\\UserActivation\\', __DIR__ . DIRECTORY_SEPARATOR . 'src');

$bootstrap = new Bootstrap($eventDispatcher);
$bootstrap->subscribeToEvents();
