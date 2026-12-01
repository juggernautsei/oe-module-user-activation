<?php

/**
 * User Activation Module Bootstrap Class
 *
 * @package   OpenEMR\Modules\UserActivation
 * @license   https://github.com/openemr/openemr/blob/master/LICENSE GNU General Public License 3
 */

namespace OpenEMR\Modules\UserActivation;

use OpenEMR\Menu\MenuEvent;
use stdClass;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

class Bootstrap
{
    public const MODULE_NAME = 'oe-module-user-activation';
    public const MODULE_INSTALLATION_PATH = '/interface/modules/custom_modules/oe-module-user-activation';

    public function __construct(
        private readonly EventDispatcherInterface $eventDispatcher
    ) {
    }

    public function subscribeToEvents(): void
    {
        $this->eventDispatcher->addListener(MenuEvent::MENU_UPDATE, $this->addCustomMenuItem(...));
    }

    public function addCustomMenuItem(MenuEvent $event): MenuEvent
    {
        $menu = $event->getMenu();
        $item = $this->buildMenuItem();

        foreach ($menu as $menuItem) {
            if (($menuItem->menu_id ?? '') !== 'admimg') {
                continue;
            }

            if (!isset($menuItem->children) || !is_array($menuItem->children)) {
                $menuItem->children = [];
            }

            if (!$this->hasUserActivationMenu($menuItem->children)) {
                $menuItem->children[] = $item;
            }

            break;
        }

        $event->setMenu($menu);

        return $event;
    }

    private function buildMenuItem(): stdClass
    {
        $activationMenuItem = new stdClass();
        $activationMenuItem->requirement = 0;
        $activationMenuItem->target = 'adm0';
        $activationMenuItem->menu_id = 'uaadm0';
        $activationMenuItem->label = xlt('User Activation');
        $activationMenuItem->url = self::MODULE_INSTALLATION_PATH . '/public/admin.php';
        $activationMenuItem->children = [];
        $activationMenuItem->acl_req = ['admin', 'users'];
        $activationMenuItem->global_req = [];

        return $activationMenuItem;
    }

    /**
     * @param array<int, object> $items
     */
    private function hasUserActivationMenu(array $items): bool
    {
        foreach ($items as $item) {
            if (($item->menu_id ?? '') === 'uaadm0') {
                return true;
            }

            if (isset($item->children) && is_array($item->children) && $this->hasUserActivationMenu($item->children)) {
                return true;
            }
        }

        return false;
    }
}