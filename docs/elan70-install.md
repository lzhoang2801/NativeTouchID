# `elan70` Installation & Usage (ELAN `04F3:0C70`)

Prebuilt package (kext + daemon + tools) is attached to this PR's fork release; test results are in [elan70-test-results.md](elan70-test-results.md).

## Requirements

- macOS 13 (Ventura) through macOS 26 (Tahoe)
- OpenCore with [Lilu](https://github.com/acidanthera/Lilu) already loading
- ELAN USB fingerprint sensor **`04F3:0C70`** (Match-on-Host, raw 80×80 image stream)
- No dual-boot Windows Hello PSK export is needed for `elan70` (unlike `goodix533c`)

> [!WARNING]
> Without a hardware Secure Enclave, fingerprint templates and self-check data are stored under `/var/db/NativeTouchID` (root `0700`/`0600`). This cannot protect against a compromised root account or unencrypted offline disk access. Enabling **FileVault** is strongly recommended.

## What's in the package

- `NativeTouchID.kext` (and dSYM) — Lilu plugin providing native Touch ID services
- `ntidd` — user-space daemon (sensor driver + enrollment/matching + template store)
- `ntidctl` — CLI for status/inspection
- `com.lzhoang2801.ntidd.plist` — LaunchDaemon definition
- `install_daemon.sh` — daemon installer/uninstaller
- `decrypt_psk.bat` — only for `goodix533c` Windows Hello dual-boot PSK flow

## Installation

1. **Back up** `EFI/OC/config.plist`, then copy `NativeTouchID.kext` into `EFI/OC/Kexts/`.
2. Add the kext to `Kernel -> Add` in `config.plist` **after `Lilu.kext`**:
   - `BundlePath`: `NativeTouchID.kext`
   - `ExecutablePath`: `Contents/MacOS/NativeTouchID`
   - `PlistPath`: `Contents/Info.plist`
   - `Enabled`: `true`
3. Reboot and confirm the kext is loaded:
   ```sh
   kmutil showloaded | grep -i NativeTouchID
   ```
4. Extract the release zip and install the daemon:
   ```sh
   cd NativeTouchID-1.0.1-elan70-RELEASE
   sudo ./install_daemon.sh --debug   # omit --debug for normal use
   ```
   This installs `/usr/local/libexec/ntidd`, `/usr/local/bin/ntidctl` and the LaunchDaemon, and loads it.
   `--debug` logs daemon output to `/var/log/ntidd.log` (otherwise `sudo log show` / unified logging).
5. Verify the sensor is ready:
   ```sh
   sudo ntidctl status
   sudo ntidctl sensors    # expect: elan70 ... present=1 / ready, pid=0x0c70 dim=80x80
   sudo ntidctl list
   ```
6. Open **System Settings → Touch ID & Password → Add Fingerprint** and follow the 10-press enrollment. Press **firmly** and lift the finger fully between presses; a light touch can be rejected by the quality/ridge gates (`ridge >= 0.50`, `quality >= 0.60`).
7. Optional — **Touch ID for sudo**: enable `pam_tid` via the system template:
   ```sh
   sed "s/^#auth/auth/" /etc/pam.d/sudo_local.template | sudo tee /etc/pam.d/sudo_local
   ```
   Then run `sudo -k true` in a terminal and press the sensor when prompted.
8. Optional — **Chrome password autofill**: in `chrome://password-manager/settings` enable **"Use your screen lock when filling passwords"** (off by default in Chrome).

## Daily usage notes

- Verified native scenarios on `04F3:0C70`: lock-screen unlock, System Settings enrollment, Passwords app unlock, LocalAuthentication prompts (third-party apps), sudo Touch ID, Safari & Chrome Passkeys (WebAuthn), Safari & Chrome password autofill.
- **Not supported on Hackintosh (no Secure Enclave)**: App Store purchase/download Touch ID confirmation and Apple Pay — App Store falls back to the Apple Account password; FileVault pre-boot unlock is not available (no `ntidd` at pre-boot).
- Enroll quality: a passing match adds a new template view automatically when `0.66 <= score < 0.90` (extend-enroll, up to 16 views). If you see occasional false rejects, add another press in System Settings or re-enroll with firmer presses.
- Sleep/wake re-initializes the sensor automatically; if a press ever seems stuck, wait a moment and press again. Do not run another fingerprint daemon (e.g. a PAM-level `fpcd`) against the same USB device.
- Match threshold is `0.66`; the sensor is a raw 80×80 image stream processed and matched on the host (CPU).

## Uninstall

```sh
cd NativeTouchID-1.0.1-elan70-RELEASE
sudo ./install_daemon.sh uninstall            # keeps templates/PSK
sudo ./install_daemon.sh uninstall --purge    # also deletes /var/db/NativeTouchID data
```
Then remove `NativeTouchID.kext` from `EFI/OC/Kexts` and its `Kernel -> Add` entry, restore your backed-up `config.plist`, and reboot.
