# OpenEMR User Activation Module

Custom OpenEMR module for pre-login user activation, temporary-password setup, and MFA (TOTP) enrollment without modifying OpenEMR core.

**Module Manager name:** User Activation  
**Packagist:** [juggernautsei/oe-module-user-activation](https://packagist.org/packages/juggernautsei/oe-module-user-activation)

## Requirements

- PHP 8.1+
- OpenEMR with custom modules enabled

## Install (Composer)

From your OpenEMR root (adjust path to your custom modules layout as needed):

```bash
composer require juggernautsei/oe-module-user-activation:^0.1.0
```

Then enable the module in **Administration → Modules**.

## Version

- **v0.1.0** — initial public release

## License

GPL-3.0-or-later
