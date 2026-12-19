#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null && pwd)"
LABEL="com.lzhoang2801.ntidd"
PLIST_NAME="${LABEL}.plist"
PLIST_DST="/Library/LaunchDaemons/${PLIST_NAME}"
DAEMON_DST="/usr/local/libexec/ntidd"
CLI_DST="/usr/local/bin/ntidctl"
STATE_DIR="/var/db/NativeTouchID"
SOCK_PATH="/var/run/ntid.sock"
LOG_PATH="/var/log/ntidd.log"
BAT_NAME="decrypt_psk.bat"

SUDO=""
if [ "${EUID}" -ne 0 ]; then
    SUDO="sudo"
fi

usage() {
    echo "Usage: $0 [--debug] | $0 uninstall [--purge]"
}

backup_existing_files() {
    local stamp backup_root backup_dir any p
    backup_root="/var/db/NativeTouchID-backups"
    stamp="$(date +%Y%m%d-%H%M%S)"
    backup_dir="${backup_root}/${stamp}"
    any=0
    for p in "${PLIST_DST}" "${DAEMON_DST}" "${CLI_DST}" "${STATE_DIR}"; do
        if ${SUDO} test -e "${p}" || ${SUDO} test -L "${p}"; then
            any=1
        fi
    done
    if [ "${any}" -eq 0 ]; then
        return 0
    fi
    ${SUDO} install -d -m 0700 -o root -g wheel "${backup_root}"
    ${SUDO} install -d -m 0700 -o root -g wheel "${backup_dir}"
    for p in "${PLIST_DST}" "${DAEMON_DST}" "${CLI_DST}" "${STATE_DIR}"; do
        if ${SUDO} test -e "${p}" || ${SUDO} test -L "${p}"; then
            ${SUDO} cp -Rp "${p}" "${backup_dir}/"
        fi
    done
    echo "Backed up existing NativeTouchID files to ${backup_dir} (root-only)."
}

psk_file_format_valid() {
    local path="$1"
    local size hex
    if ${SUDO} test -L "${path}"; then
        return 1
    fi
    if ! ${SUDO} test -f "${path}"; then
        return 1
    fi
    size="$(${SUDO} stat -f '%z' "${path}" 2>/dev/null || echo -1)"
    if [ "${size}" = "32" ]; then
        return 0
    fi
    # Only hex text files are read into memory; reject unexpectedly large
    # input before cat so a wrong file cannot be piped through the shell.
    if ! [[ "${size}" =~ ^[0-9]+$ ]] || [ "${size}" -lt 64 ] || [ "${size}" -gt 128 ]; then
        return 1
    fi
    hex="$(${SUDO} cat "${path}" 2>/dev/null | tr -d '[:space:]')"
    if [ "${#hex}" -eq 64 ] && printf '%s' "${hex}" | grep -Eq '^[0-9a-fA-F]{64}$'; then
        unset hex
        return 0
    fi
    unset hex
    return 1
}

cleanup_psk_temp_files() {
    local sensor_id="$1"
    local removed="" f
    for f in "${DIR}/${sensor_id}.psk" "${DIR}/${sensor_id}.dpapi"; do
        if [ -f "${f}" ]; then
            if rm -f "${f}" 2>/dev/null || ${SUDO} rm -f "${f}" 2>/dev/null; then
                removed="${removed:+${removed}, }$(basename "${f}")"
            else
                echo "Warning: could not remove ${f}. Please delete it manually." >&2
            fi
        fi
    done
    if [ -n "${removed}" ]; then
        echo "Removed temporary files from ${DIR}: ${removed}."
    fi
}

stop_service() {
    ${SUDO} launchctl bootout "system/${LABEL}" 2>/dev/null || true
    for _ in 1 2 3 4 5; do
        if ! ${SUDO} launchctl print "system/${LABEL}" >/dev/null 2>&1; then
            break
        fi
        sleep 0.2
    done
}

psk_file_sha256() {
    local path="$1"
    local size
    size="$(${SUDO} stat -f '%z' "${path}" 2>/dev/null || echo 0)"
    if [ "${size}" -eq 32 ]; then
        ${SUDO} shasum -a 256 "${path}" | awk '{print tolower($1)}'
        return 0
    fi
    local hex
    hex="$(${SUDO} cat "${path}" 2>/dev/null | tr -d '[:space:]')"
    if [ "${#hex}" -eq 64 ] && printf '%s' "${hex}" | grep -Eq '^[0-9a-fA-F]{64}$'; then
        printf '%s' "${hex}" | xxd -r -p | shasum -a 256 | awk '{print tolower($1)}'
        return 0
    fi
    return 1
}

do_install() {
    local debug="${1:-0}"
    local ntidd_src="${DIR}/ntidd"
    local ntidctl_src="${DIR}/ntidctl"
    local plist_src="${DIR}/${PLIST_NAME}"

    for f in "${ntidd_src}" "${ntidctl_src}" "${plist_src}"; do
        if [ ! -f "${f}" ]; then
            echo "Error: missing $(basename "${f}") in ${DIR}." >&2
            exit 1
        fi
    done

    stop_service
    backup_existing_files

    ${SUDO} install -d -m 0755 /usr/local/libexec /usr/local/bin
    ${SUDO} install -o root -g wheel -m 0755 "${ntidd_src}" "${DAEMON_DST}"
    ${SUDO} install -o root -g wheel -m 0755 "${ntidctl_src}" "${CLI_DST}"
    ${SUDO} install -o root -g wheel -m 0644 "${plist_src}" "${PLIST_DST}"

    if [ "${debug}" -eq 1 ]; then
        ${SUDO} /usr/libexec/PlistBuddy \
            -c "Add :ProgramArguments: string --verbose" \
            -c "Add :StandardOutPath string ${LOG_PATH}" \
            -c "Add :StandardErrorPath string ${LOG_PATH}" \
            "${PLIST_DST}"
    fi

    ${SUDO} xattr -d com.apple.quarantine "${DAEMON_DST}" "${CLI_DST}" "${PLIST_DST}" 2>/dev/null || true

    local sensor_id psk_name dpapi_name psk_dst probe_out chip_hash file_hash
    local have_valid_psk=0
    local cleaned_early=0
    sensor_id="$("${DAEMON_DST}" --list-sensors 2>/dev/null | awk '$3 == "present=1" {print $1; exit}')"

    if [ -n "${sensor_id}" ]; then
        psk_name="${sensor_id}.psk"
        dpapi_name="${sensor_id}.dpapi"
        psk_dst="${STATE_DIR}/${psk_name}"
        probe_out="$("${DAEMON_DST}" --sensor "${sensor_id}" --probe-only 2>/dev/null || true)"
        chip_hash="$(printf '%s\n' "${probe_out}" | sed -n 's/.*psk_sha256=\([0-9a-fA-F]\{64\}\).*/\1/p' | tr 'A-F' 'a-f')"

        if [ -e "${DIR}/${psk_name}" ] || [ -L "${DIR}/${psk_name}" ]; then
            if [ -L "${DIR}/${psk_name}" ] || [ ! -f "${DIR}/${psk_name}" ]; then
                echo "Error: ${DIR}/${psk_name} must be a regular file (symlinks are rejected)." >&2
                exit 1
            fi
            if ! psk_file_format_valid "${DIR}/${psk_name}"; then
                echo "Error: ${DIR}/${psk_name} must contain 32 raw bytes or 64 hex characters." >&2
                exit 1
            fi
            file_hash="$(psk_file_sha256 "${DIR}/${psk_name}" || true)"
            if [ -z "${file_hash}" ]; then
                echo "Error: unable to read ${DIR}/${psk_name}." >&2
                exit 1
            fi
            if [ -n "${chip_hash}" ] && [ "${file_hash}" != "${chip_hash}" ]; then
                echo "Error: ${DIR}/${psk_name} does not match sensor PSK hash." >&2
                echo "  sensor: ${chip_hash}" >&2
                echo "  file:   ${file_hash}" >&2
                exit 1
            fi
            ${SUDO} install -d -m 0700 -o root -g wheel "${STATE_DIR}"
            ${SUDO} install -o root -g wheel -m 0600 "${DIR}/${psk_name}" "${psk_dst}"
            echo "Installed ${psk_name} to ${psk_dst}."
            have_valid_psk=1
        elif ${SUDO} test -e "${psk_dst}" || ${SUDO} test -L "${psk_dst}"; then
            if ${SUDO} test -L "${psk_dst}" || ! ${SUDO} test -f "${psk_dst}"; then
                echo "Error: ${psk_dst} must be a regular file (symlinks are rejected)." >&2
                exit 1
            fi
            if ! psk_file_format_valid "${psk_dst}"; then
                echo "Error: ${psk_dst} must contain 32 raw bytes or 64 hex characters." >&2
                exit 1
            fi
            ${SUDO} chown root:wheel "${psk_dst}"
            ${SUDO} chmod 0600 "${psk_dst}"
            have_valid_psk=1
        fi

        if [ "${sensor_id}" = "gxfp5130" ]; then
            if [ "${have_valid_psk}" -ne 1 ]; then
                echo "Sensor (gxfp5130) requires a valid PSK file."
                echo "Expected ${psk_dst} (32 raw bytes or 64 hex, root-owned 0600)"
                echo "or ${DIR}/${psk_name} in this folder."
                echo ""
                echo "The GXFP5130 PSK is never read from or written to the sensor by"
                echo "this installer (no provisioning or PSK-write commands are run)."
                echo "For a Windows Hello provisioned sensor, obtain the DPAPI blob as"
                echo "${dpapi_name} (for example the 324-byte DPAPI blob from the Windows"
                echo "Goodix_Cache.bin), copy ${dpapi_name} and ${BAT_NAME} to that Windows"
                echo "installation, run ${BAT_NAME} as Administrator to create ${psk_name},"
                echo "copy ${psk_name} back here and re-run $0."
                echo "The DPAPI blob cannot be decrypted on macOS; keep it root-only and"
                echo "delete it from Windows/external media after setup."
                echo ""
                echo "Installed ${LABEL} files. Service not started until ${psk_name} is provided."
                exit 0
            fi
            # The GXFP5130 PSK is only supplied from a file (never extracted
            # from the sensor and never printed). Remove temporary copies
            # before starting the service.
            cleanup_psk_temp_files "${sensor_id}"
            cleaned_early=1
        elif printf '%s\n' "${probe_out}" | grep -q "Windows-provisioned custom PSK"; then
            file_hash=""
            if ${SUDO} test -f "${psk_dst}"; then
                file_hash="$(psk_file_sha256 "${psk_dst}" || true)"
            fi
            if [ -z "${chip_hash}" ] || [ "${file_hash}" != "${chip_hash}" ]; then
                "${DAEMON_DST}" --sensor "${sensor_id}" --tool extract-psk "${DIR}/${dpapi_name}" >/dev/null
                if [ "${EUID}" -eq 0 ] && [ -n "${SUDO_UID:-}" ]; then
                    chown "${SUDO_UID}:${SUDO_GID:-0}" "${DIR}/${dpapi_name}"
                fi
                echo "Sensor (${sensor_id}) uses a Windows Hello custom PSK."
                echo "Exported: ${DIR}/${dpapi_name}"
                echo ""
                echo "Next steps:"
                echo "  1. Copy ${dpapi_name} and ${BAT_NAME} to the Windows installation that configured Windows Hello."
                echo "  2. Run ${BAT_NAME} on Windows (accept the Administrator prompt) to generate ${psk_name}."
                echo "  3. Copy ${psk_name} back into ${DIR} and re-run $0."
                echo ""
                echo "Installed ${LABEL} files. Service not started until ${psk_name} is provided."
                exit 0
            fi
        fi
    fi

    ${SUDO} launchctl bootstrap system "${PLIST_DST}"

    if [ -n "${sensor_id}" ] && [ "${cleaned_early}" -ne 1 ]; then
        cleanup_psk_temp_files "${sensor_id}"
    fi

    if [ "${debug}" -eq 1 ]; then
        echo "Installed and started ${LABEL} (debug logging: ${LOG_PATH})."
    else
        echo "Installed and started ${LABEL}."
    fi
}

do_uninstall() {
    local purge="${1:-0}"

    stop_service
    if [ "${purge}" -ne 1 ]; then
        backup_existing_files
    fi
    ${SUDO} rm -f "${PLIST_DST}" "${DAEMON_DST}" "${CLI_DST}" "${SOCK_PATH}"

    if [ "${purge}" -eq 1 ]; then
        ${SUDO} rm -rf "${STATE_DIR}" "${LOG_PATH}"
        echo "Uninstalled ${LABEL} and removed ${STATE_DIR}."
    else
        echo "Uninstalled ${LABEL}. Preserved ${STATE_DIR} (pass --purge to remove templates and PSK)."
    fi
}

if [ "${1:-}" = "uninstall" ]; then
    shift
    purge=0
    if [ "${1:-}" = "--purge" ]; then
        purge=1
        shift
    fi
    if [ "$#" -ne 0 ]; then
        usage >&2
        exit 1
    fi
    do_uninstall "${purge}"
else
    debug=0
    case "${1:-}" in
        "")
            ;;
        --debug)
            debug=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 1
            ;;
    esac
    if [ "$#" -ne 0 ]; then
        usage >&2
        exit 1
    fi
    do_install "${debug}"
fi
