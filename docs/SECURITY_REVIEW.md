# Security review — oe-module-user-activation v0.1.0

**Date:** 2026-12-02  
**Scope:** Static review of module PHP/SQL/UI (`public/`, `src/`, `table.sql`, bootstrap/config).  
**Method:** Manual code review (no live penetration test).  
**Status:** Complete — Priority 1 remediations implemented (2026-12-02)  

## Executive summary

The module is a **privileged account-provisioning and pre-login activation** surface. Core OpenEMR patterns are used correctly in several places (ACL on admin, CSRF on POSTs, parameterized SQL, `AuthHash`/`AuthUtils`, TOTP encrypted at rest, pending users `active = 0`, temp-password attempt cap).

**Overall residual risk: Moderate–High** for an auth lifecycle module, driven mainly by:

1. Secrets held in the anonymous activation session  
2. No session regeneration after temp-password proof  
3. Credential UIs without no-store cache headers  
4. Activation URL built from raw `HTTP_HOST`  

Classic SQLi/reflected XSS in reviewed templates were not identified. No `eval` / shell execution paths found.

## Trust boundaries

| Surface | Auth | Role |
|---------|------|------|
| `public/admin.php` | Logged-in OpenEMR session + `admin`/`users` ACL | Create pending users, regenerate temp password, revoke/expire, reset MFA |
| `public/activate.php` | `$ignoreAuth = true` (pre-login) | Prove temp password, set permanent password, enroll TOTP |
| `index.php` | Delegates to admin | Module Manager entry |

## Controls already in place

- Admin ACL: `AclMain::aclCheckCore('admin', 'users')`
- Superuser ACL group assignment gated with `AclExtended::isGroupIncludeSuperuser` + `admin`/`super`
- CSRF on admin and activate POSTs (`CsrfUtils`)
- Bound SQL (`?` placeholders); repository table name is a private constant
- Password hashing via OpenEMR `AuthHash` / user create via `AuthUtils`
- TOTP secret stored with `encryptForDatabase()`
- Username validation regex; email `FILTER_VALIDATE_EMAIL`
- Binary username match for pending lookup
- Temp password generation with `random_int` (18 chars, mixed classes)
- Max 10 failed temp-password attempts per pending request
- 48-hour activation expiry; ~30-minute post-verify session window
- Output escaping via `text()` / `attr()` / `xlt`
- Menu item ACL aligned with admin users permission

## Findings

### High

| ID | Finding | Location |
|----|---------|----------|
| H1 | **Temp password and TOTP secret stored plaintext in session** after verify (`oe_ua_temp_password`, `oe_ua_totp_secret`). Session theft finishes account takeover. | `public/activate.php` |
| H2 | **No session ID regeneration** after successful temp-password verification (fixation / elevated anonymous session). | `public/activate.php` |
| H3 | **No `Cache-Control: no-store`** on pages that display temp password, TOTP secret, or QR. | `public/activate.php`, `public/admin.php` |
| H4 | **Activation URL uses untrusted `HTTP_HOST`** → possible phishing link if admin copies poisoned URL. | `ActivationService::activationUrl()` |

### Medium

| ID | Finding | Location |
|----|---------|----------|
| M1 | **Username enumeration** via distinct error messages on activate. | `ActivationService::verifyTemporaryPassword` |
| M2 | **No attempt lockout on complete step** (TOTP / password set failures). | `activate.php` complete path |
| M3 | **Admin step-up password only on create**; regenerate / reset MFA / revoke need only session+CSRF. | `public/admin.php` |
| M4 | **Schema columns unused** (`temp_password_hash`, `activation_token_hash`) while secrets live in session/`users_secure`. | `table.sql` vs service |
| M5 | **Large public bootstrap** (`ignoreAuth` + full `globals.php`) increases anonymous attack surface. | `public/activate.php` |
| M6 | **Any `admin/users` can assign powerful non-super ACL roles** (site-dependent privilege). | `createPendingUser` |
| M7 | **Cleartext temp password in admin UI** (operational risk: shoulder surf, screenshots). | `public/admin.php` |

### Low

| ID | Finding |
|----|---------|
| L1 | Admin CSRF refresh JS fails open (still submits on fetch error). |
| L2 | Hard-coded `dirname(__DIR__, 4)/globals.php` path coupling. |
| L3 | No ModuleManagerListener / uninstall table cleanup. |
| L4 | Direct `$GLOBALS['webroot']` for assets (OE8 style drift). |
| L5 | Password character `shuffle()` after `random_int` picks (minor RNG hygiene). |

## Out of scope / not observed

- Live network or multi-tenant host hardening  
- OpenEMR core `AuthUtils` / `Totp` implementation bugs  
- Email delivery security (module does not send mail itself)  
- Dependency CVE scan (no Composer runtime deps beyond PHP/OpenEMR)

---

## Recommended remediations

### Priority 1 — implemented (2026-12-02)

| ID | Remediation shipped |
|----|---------------------|
| H1 | Temp password not stored in session; re-prompted on complete. TOTP secret encrypted in `pending_totp_enc`. Continuation token (hashed in `activation_token_hash`) binds enrollment session. |
| H2 | `$session->migrate(true)` after successful temp-password verify. |
| H3 | `Cache-Control: no-store` (+ Pragma / Referrer-Policy) on `activate.php` and `admin.php`. |
| H4 | `activationUrl()` prefers `site_addr_oath` + webroot path; never uses `HTTP_HOST`. |

See git history / v0.1.1.

### Priority 1 — do before wider production use

1. **Eliminate session secrets (H1, M4)**  
   - After temp-password verify, store only non-sensitive ids in session (e.g. `activation_id`, `user_id`, `username`, `verified_at`).  
   - Persist a **random activation continuation token** (hash in `activation_token_hash`); send token only in a hardened cookie or re-bind each POST.  
   - Keep TOTP enrollment secret **server-side only** (encrypted column or sealed server store keyed by activation id); never put raw secret in session.  
   - Optionally hash a one-time temp marker in `temp_password_hash` if you leave password verification on `users_secure`.

2. **Regenerate session after verify (H2)**  
   - Call OpenEMR’s session regenerate API (or `session_regenerate_id(true)` via the session wrapper) immediately after successful temp-password proof, before writing elevated keys.

3. **Cache / history controls (H3)**  
   - On `activate.php` and any admin response that shows credentials:  
     `Cache-Control: no-store, no-cache, must-revalidate, private`  
     `Pragma: no-cache`  
     `Referrer-Policy: no-referrer` (activation page).

4. **Canonical activation URL (H4)**  
   - Build URL from OpenEMR web root / site config (`OEGlobalsBag` / configured site URL), never raw `HTTP_HOST`.  
   - Document that admins should only distribute the URL shown after this fix.

### Priority 2 — harden auth UX

5. **Uniform public errors + rate limit (M1, M2, M5)**  
   - Single generic message for verify failures.  
   - Rate-limit by IP (+ username) on verify and complete (e.g. sliding window in DB or cache).  
   - Increment failure counters on TOTP/password-complete failures; lock pending request after N failures.

6. **Admin step-up for sensitive actions (M3)**  
   - Require current admin password (or recent re-auth) for: regenerate temporary password, reset MFA.  
   - Keep revoke/expire at CSRF+ACL minimum or also step-up if policy demands.

7. **Credential display hygiene (M7)**  
   - Show temp password once; mask by default; optional “reveal”; clear from DOM on navigation if feasible.  
   - Prefer out-of-band delivery later (email) so UI never needs long-lived cleartext.

8. **ACL assignment policy (M6)**  
   - Restrict selectable ACL groups via config allow-list, or require `admin/super` for elevated roles beyond a baseline set.

### Priority 3 — hygiene / maintainability

9. Align `table.sql` with design (use hash columns or remove them); add ModuleManagerListener uninstall.  
10. Prefer module Composer autoload over manual `require_once` of service classes where OE bootstrap allows.  
11. CSRF JS: on token refresh failure, block submit and ask user to reload (no fail-open).  
12. Document install path assumptions and that `activate.php` must remain reachable only over HTTPS.

### Verification checklist (after fixes)

- [ ] Session after verify contains no password and no raw TOTP secret  
- [ ] Session id changes after successful verify  
- [ ] Response headers include no-store on secret-bearing pages  
- [ ] Activation link host matches configured site, not attacker `Host`  
- [ ] Activate verify errors are generic; TOTP brute force locks or delays  
- [ ] Regenerate temp password / reset MFA require admin password  
- [ ] Existing CSRF, ACL, SQL parameterization, and encrypted MFA-at-rest tests still pass  
- [ ] Manual E2E: create pending → activate → login with new password + TOTP  

## Suggested implementation order

```text
H2 session regenerate  →  H3 cache headers  →  H4 canonical URL
    →  H1/M4 tokenized activation (largest change)
    →  M1/M2 rate limit + uniform errors
    →  M3 admin step-up
    →  M7/M6 UX/policy
    →  L* cleanup
```

## Sign-off

| Item | Value |
|------|--------|
| Review complete | Yes (static) |
| Production-ready without P1 fixes | P1 addressed in **v0.1.1**; still apply P2 before high-assurance production |
| Acceptable interim use | Internal/lab only, HTTPS, trusted admins, short activation window, monitor pending list |

When P1–P2 items are implemented, re-review the activation session model and public rate limits before calling the module production-hardened.
