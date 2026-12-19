# NativeTouchID

A [Lilu](https://github.com/acidanthera/Lilu) plugin providing native macOS Touch ID support for third-party fingerprint sensors on macOS.

> [!WARNING]
> Unlike Apple's Touch ID, NativeTouchID runs fingerprint matching and stores templates and the sensor PSK on the host under `root` (`0700`/`0600`) without a hardware Secure Enclave, so it cannot protect against a compromised `root` account or unencrypted offline disk access. Enabling **FileVault** is strongly recommended, and any leftover `.dpapi` or `.psk` files on Windows or external media should be deleted after setup.
>
> This project is provided as-is for convenience and interoperability. Use it at your own risk, and do not rely on it for high-security environments.

#### Screenshots

![Touch ID Settings, sudo Prompt, and Sensor Status](Assets/overview.jpg)

| Add Fingerprint | Passwords | Passkey |
| :---: | :---: | :---: |
| ![Add Fingerprint](Assets/add-fingerprint.png) | ![Unlock Passwords with Touch ID](Assets/passwords.png) | ![Microsoft Edge Passkey](Assets/passkey.png) |

#### Compatibility

NativeTouchID is compatible with macOS Ventura 13 up to macOS Tahoe 26.

Supported fingerprint sensors:

| Driver | USB ID / transport | Sensor | Notes |
|---|---|---|---|
| `goodix533c` | `27C6:533C` (USB) | Goodix `GF5288` / `GM168SEC` | Match-on-Host (Milan), TLS 1.2-PSK (Windows Hello dual-boot) |
| `gxfp5130` | ACPI (`SPBA` eSPI mailbox + GPIO) | Goodix GXFP5130 | Match-on-Host (GXFM matcher, local templates), TLS 1.2-PSK; requires the GXFP service in `NativeTouchID.kext` and a valid PSK file |

#### Boot Arguments
- `-ntidoff` to disable NativeTouchID
- `-ntiddbg` to enable debug logging (Debug builds)
- `-ntidbeta` to enable loading on unsupported macOS versions

#### Installation

1. Add `NativeTouchID.kext` to OpenCore `Kernel -> Add` **after** `Lilu.kext`, then reboot.
2. From the extracted release folder, install the daemon:
   ```sh
   ./install_daemon.sh
   ```
   Pass `--debug` to log daemon output to `/var/log/ntidd.log`. Before replacing or removing existing files, the installer backs them up to `/var/db/NativeTouchID-backups/<timestamp>/` (root-only). Uninstalling preserves `/var/db/NativeTouchID` unless `--purge` is passed.
3. Add your fingerprints in **System Settings -> Touch ID & Password**.
4. Optionally enable Touch ID for `sudo`:
   ```sh
   sed "s/^#auth/auth/" /etc/pam.d/sudo_local.template | sudo tee /etc/pam.d/sudo_local
   ```
5. Check daemon and sensor status:
   ```sh
   sudo ntidctl status
   sudo ntidctl sensors
   sudo ntidctl list
   ```

To uninstall, run `./install_daemon.sh uninstall` (add `--purge` to also delete saved fingerprints and PSK).

#### Windows Hello Dual-Boot

If your sensor is already configured with Windows Hello, NativeTouchID reuses its existing TLS 1.2 PSK read-only without breaking Windows Hello:

1. Run `./install_daemon.sh` on macOS. When a Windows-provisioned PSK is detected, it exports `<sensor>.dpapi` into the same folder.
2. Copy `<sensor>.dpapi` and `decrypt_psk.bat` to the Windows installation and run `decrypt_psk.bat` as Administrator to generate `<sensor>.psk`.
3. Copy `<sensor>.psk` back into the folder on macOS and re-run `./install_daemon.sh`.

Repeat these steps if Windows writes a new PSK to the sensor:
- Reinstalling or resetting Windows
- Clearing or resetting the TPM
- Resetting Windows Hello or reinstalling the Windows fingerprint driver

#### Goodix GXFP5130 (ACPI/eSPI)

The `gxfp5130` driver is an ACPI/eSPI-mailbox sensor path; it is not a USB device. It requires the GXFP5130 IOKit service from `NativeTouchID.kext` and the daemon sees it through `GXFP5130Service`.

- **PSK:** `/var/db/NativeTouchID/gxfp5130.psk` must exist as a regular, non-symlink file containing 32 raw bytes or 64 hex characters, owned by `root` with mode `0600`. A direct test run may override the path with `--opt psk-file=/path/to/file`. The daemon reads the PSK from this file only; neither the daemon nor `install_daemon.sh` reads it from the sensor, writes it to the sensor, or runs provisioning.
- **Windows Hello dual-boot:** for a sensor already provisioned by Windows Hello, obtain the 324-byte Windows DPAPI blob as `gxfp5130.dpapi` (for example from the Windows `Goodix_Cache.bin`, which stores that blob followed by 8 trailing bytes). Copy `gxfp5130.dpapi` and `Tools/decrypt_psk.bat` to the Windows installation that configured Windows Hello, run `decrypt_psk.bat` as Administrator to create `gxfp5130.psk`, copy `gxfp5130.psk` into the folder on macOS, and re-run `./install_daemon.sh`. The DPAPI blob cannot be decrypted on macOS. Until a valid PSK file is provided, the installer installs the files but does not start the LaunchDaemon.
- **Read-only diagnostics:**
  ```sh
  /usr/local/libexec/ntidd --list-sensors
  /usr/local/libexec/ntidd --sensor gxfp5130 --probe-only
  sudo ntidctl status
  sudo ntidctl info
  sudo ntidctl psk-info
  sudo ntidctl sensors
  ```
  These do not start a capture or write PSK material. `sudo ntidctl capture /path/out.pgm` runs a live TLS/FDT capture only after explicit approval.
- **Limits:** stage 4–6 code and synthetic/unit tests are complete, but live PSK handshake, enrollment, matching, threshold (`40`), sleep/wake, chunked RX and IRQ path have not been validated on a GXFP5130 yet. The matcher uses self-contained templates (`GXFM` v1) that are not byte-compatible with the Milan/533C format. Reset/provisioning commands (`0xE0`, `0xA1`, PSK upload) are never sent; cleanup on sleep/exit is best-effort `0x0E` notify plus `0xD2` sleep cleanup. A failed wake recovery leaves the sensor reporting `failed` until the next sleep/wake cycle or daemon restart.
- **Safety:** do not modify OpenCore EFI/config, NVRAM, `/Library/Extensions` kexts, the Windows installation or sensor firmware while testing this path. Use only a backed-up temporary test setup and restore the system afterwards.

#### Credits
- [Apple](https://www.apple.com) for macOS
- [vit9696](https://github.com/vit9696) for [Lilu](https://github.com/acidanthera/Lilu)
- [seaweeduk](https://github.com/seaweeduk) for [goodix53x5-libfprint](https://github.com/seaweeduk/goodix53x5-libfprint)
