# ELAN `04F3:0C70` (`elan70`) Test Results

> Date: 2027-01-01
> Test machine: Hackintosh (RedmiBook Pro 5600H, AMD Ryzen 5 5600H) / macOS 15.8.4
> Sensor: ELAN USB `04F3:0C70` (raw 80x80 image stream, host-side matching)
> State: `com.lzhoang2801.NativeTouchID` kext loaded, `ntidd` running, 11 fingerprint views enrolled
> Evidence: `/var/log/ntidd.log` (cumulative accepted=38, rejected=2 at test completion)

## Summary

| # | Scenario | Result | Evidence (`/var/log/ntidd.log`) |
| :- | :--- | :--- | :--- |
| 1 | System Settings enrollment | Pass (enrolled before functional tests) | `enroll armed op=2` -> 10/10 samples accepted, `enrolled op=2` blob=256024B (L163-205); 6 extend-enroll `added view` events (L235, L243-269); later matches `views=11` |
| 2 | LocalAuthentication prompt (app unlock/verification base) | Pass | op=2 armed (L460); first light press rejected 0.4978 (ridge 0.589, L461); retry accepted 0.7966 (L466-467) |
| 3 | Passwords app unlock | Pass | op=3 armed without result (L480); op=4 accepted 0.9283 (L488-490) |
| 4 | Lock screen unlock | Pass | op=5 accepted 0.8553 (L510-519) |
| 5 | Web Passkey / WebAuthn (Safari, tools.passkeys.dev) | Pass | op=6 accepted 0.6742; op=7 accepted 0.7398; op=8/9 armed without result; op=10 accepted 0.9170 (L527-568) |
| 6 | sudo Touch ID (`pam_tid`) | Pass | uid=0xffffffff: op=13 accepted 0.7596; op=15 rejected 0.5657 then accepted 0.9109 (L580-622) |
| 7 | Chrome password autofill (screen-lock verification) | Pass | op=16 accepted 0.7695 (L631-633) |
| 8 | Web Passkey / WebAuthn (Chrome, tools.passkeys.dev) | Pass | op=17 accepted 0.7657; op=18 accepted 0.7946 (L646-659) |
| 9 | Safari form password autofill | Pass (user-observed; no log entry) | Local test page saved/filled password, system Touch ID prompt appeared and accepted; no new `match armed/accepted` lines in the daemon log for that window (see Notes) |

## Details

1. **Enrollment**: 10 samples accepted by gates (`quality >= 0.60`, `ridge >= 0.50`), template blob 256024 B; extend-enroll added views (final `views=11`).
2. **LocalAuthentication**: `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` reports `biometryType=1 (TouchID)`, `canEvaluate=true`; one light press rejected (0.4978), retry accepted (0.7966). This is the shared path for third-party app unlock, `pam_tid`, and browser password verification.
3. **Passwords app**: `open -a Passwords` prompted Touch ID, accepted 0.9283.
4. **Lock screen**: display sleep/wake -> lock screen Touch ID unlock accepted 0.8553.
5. **Passkey (Safari)**: `https://tools.passkeys.dev` register + authenticate both succeeded via Touch ID (logs op=6-10).
6. **sudo Touch ID**: created `/etc/pam.d/sudo_local` (`auth sufficient pam_tid.so`); `sudo -k true` in terminal -> Touch ID prompt -> accepted twice (0.7596, 0.9109); one rejected press 0.5657 in between.
7. **Chrome autofill**: Chrome 159.0.8154.113; local test page `http://127.0.0.1:8765/`; saved a test login; enabled "Use your screen lock when filling passwords" in `chrome://password-manager/settings` (off by default); selecting the saved login triggered Touch ID -> accepted 0.7695 -> password filled.
8. **Passkey (Chrome)**: `https://tools.passkeys.dev` register + authenticate succeeded via Touch ID (op=17/18).
9. **Safari autofill**: local test page `http://127.0.0.1:8765/`, saved a test login in Safari, reopened page and selected saved password; Touch ID prompt appeared and accepted, password filled. Note: the daemon log shows no new `match armed/accepted` for this window (only routine BM commands, L660-673); likely reusing an ACM credential added by an earlier match (`credAdded=1`). Evidence for this row is user observation only. op=19 (L676-678, accepted 0.8284) belongs to enabling "Use Touch ID for Purchases" afterwards, not to this test.

## Not Tested / Not Applicable

| # | Scenario | Status | Notes |
| :- | :--- | :--- | :--- |
| A | Fingerprint management: delete / erase fingerprints | Not tested | Enrollment and extend-enroll pass; deletion is destructive (clears the 11-view template and requires re-enrollment) |
| B | Specific third-party apps (1Password, Bitwarden, Secretive, etc.) | Not individually tested | Same LocalAuthentication path is verified (row 2); apps were not installed |
| C | App Store purchase/download Touch ID confirmation | **Falls back to password (no Secure Enclave)** | App Store signed in; "Use Touch ID for Purchases" enabled (enabling triggered a Touch ID match: op=19 armed L676 -> accepted 0.8284 L677 -> match accepted L678); however App Store purchase/download still prompts for the Apple Account password and no match request reaches `ntidd`. App Store purchase biometric authorization requires Secure Enclave-bound credentials, which cannot be provided without real SEP hardware |
| C2 | Apple Pay web / paid purchases | Not testable | No real payment account; requires Secure Enclave tokenization |
| D | FileVault pre-boot unlock | Not applicable | FileVault is off; no `ntidd` daemon at pre-boot stage; expected unavailable |

## Observations & Risks

- Threshold 0.66: passing scores in this run range **0.6742 ~ 0.9283**; two rejections: 0.4978 (light press, ridge 0.589) and 0.5657 (ridge 0.867, good image quality but low match score, likely finger placement difference).
- Passkey registration scored 0.6742, only 0.013 above threshold; consider extend-enroll or threshold recalibration if false rejects occur in daily use.
- No Secure Enclave: templates and self-check data are stored under `/var/db/NativeTouchID` (root 0700/0600); cannot protect against a compromised root or offline unencrypted disk; FileVault is recommended.

## Cleanup

- Test services (`127.0.0.1:8765`) stopped; temporary scripts removed.
- Test logins created for autofill testing were removed from Chrome and the Passwords app.
- `/etc/pam.d/sudo_local` was left enabled for sudo Touch ID.
