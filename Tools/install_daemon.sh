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

GXFP5A8B_CAB_URL="https://catalog.s.download.windowsupdate.com/c/msdownload/update/driver/drvs/2019/12/93885a6c-2f43-4992-9df4-1007d8e11d41_dd7e75b027e6e1347bcb82015dcbef3a4c42088b.cab"
GXFP5A8B_CAB_SHA256="dba78fdc5fd862f4ad67e8499fa1c571ca2d2cc3e13cff46eb87fde1d1032374"

SUDO=""
if [ "${EUID}" -ne 0 ]; then
    SUDO="sudo"
fi

usage() {
    echo "Usage: $0 [--debug] [--driver <cab|zip|Wbdi.dll>] | $0 uninstall [--purge]"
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

prepare_gxfp5a8b_assets() {
    local driver="${1:-}"
    local work dll digest
    work="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/gxfp5a8b.XXXXXXXX")"
    trap '/bin/rm -rf "${work:-}"' RETURN

    if [ -z "${driver}" ]; then
        driver="${work}/driver.cab"
        echo "Downloading Goodix 3.1.100.320 from Windows Update..."
        if ! /usr/bin/curl -q --fail --silent --show-error --proto '=https' --connect-timeout 10 \
            --max-time 45 --max-filesize 2097152 --retry 1 --output "${driver}" "${GXFP5A8B_CAB_URL}"; then
            echo "Error: download failed. Re-run with --driver <driver.cab|driver.zip|Wbdi.dll>." >&2
            exit 1
        fi
    fi

    if [ ! -f "${driver}" ] || [ -L "${driver}" ]; then
        echo "Error: expected a regular Goodix 3.1.100.320 driver file: ${driver}" >&2
        exit 1
    fi

    case "${driver}" in
        *.[cC][aA][bB])
            digest="$(/usr/bin/shasum -a 256 < "${driver}")"
            if [ "${digest%% *}" != "${GXFP5A8B_CAB_SHA256}" ]; then
                echo "Error: CAB checksum does not match Goodix 3.1.100.320." >&2
                exit 1
            fi
            dll="${work}/Wbdi.dll"
            /usr/bin/tar -xOf "${driver}" Wbdi.dll | /usr/bin/head -c 1971409 > "${dll}"
            ;;
        *.[zZ][iI][pP])
            dll="${work}/Wbdi.dll"
            /usr/bin/tar -xOf "${driver}" Wbdi.dll | /usr/bin/head -c 1971409 > "${dll}"
            ;;
        *.[dD][lL][lL])
            dll="$(cd "$(dirname "${driver}")" && pwd)/$(basename "${driver}")"
            ;;
        *)
            echo "Error: --driver expects a .cab, .zip, or Wbdi.dll file." >&2
            exit 1
            ;;
    esac

    (cd "${work}" && "${DAEMON_DST}" --sensor gxfp5a8b --tool extract-config "${dll}" >/dev/null)
    (cd "${work}" && "${DAEMON_DST}" --sensor gxfp5a8b --tool extract-firmware "${dll}" >/dev/null)
    ${SUDO} "${DAEMON_DST}" --sensor gxfp5a8b --tool install-config "${work}/sensor-config.bin"
    ${SUDO} "${DAEMON_DST}" --sensor gxfp5a8b --tool install-firmware "${work}/firmware.bin"
}

do_install() {
    local debug="${1:-0}"
    local driver_pkg="${2:-}"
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
    sensor_id="$("${DAEMON_DST}" --list-sensors 2>/dev/null | awk '$3 == "present=1" {print $1; exit}')"

    if [ "${sensor_id}" = "gxfp5a8b" ]; then
        local gxfp_dir="${STATE_DIR}/gxfp5a8b"
        if ! ${SUDO} test -f "${gxfp_dir}/sensor-config.bin" || ! ${SUDO} test -f "${gxfp_dir}/firmware.bin"; then
            prepare_gxfp5a8b_assets "${driver_pkg}"
        fi

        local gxfp_status need_pair=0
        gxfp_status="$(${SUDO} "${DAEMON_DST}" --sensor gxfp5a8b --tool status 2>/dev/null || true)"
        if ! printf '%s\n' "${gxfp_status}" | grep -q 'psk=zero-paired' ||
           ! printf '%s\n' "${gxfp_status}" | grep -q 'local-psk=present'; then
            need_pair=1
        fi

        if [ "${need_pair}" -eq 1 ]; then
            echo "Sensor (gxfp5a8b) needs to be paired with macOS before Touch ID can start."
            echo "Note: pairing replaces any existing sensor key (Windows Hello will re-pair if you boot Windows)."
            local answer=""
            if [ -t 0 ]; then
                printf "Pair sensor now? [Y/n] "
                read -r answer || answer="n"
            else
                answer="n"
            fi
            case "${answer}" in
                ""|[Yy]|[Yy][Ee][Ss])
                    ${SUDO} "${DAEMON_DST}" --sensor gxfp5a8b --tool pair
                    ;;
                *)
                    echo ""
                    echo "Skipped pairing. To pair later, run:"
                    echo "  sudo ${DAEMON_DST} --sensor gxfp5a8b --tool pair"
                    echo "  $0"
                    echo ""
                    echo "Installed ${LABEL} files. Service not started until pairing completes."
                    exit 0
                    ;;
            esac
        fi
    elif [ "${sensor_id}" = "goodix533c" ]; then
        psk_name="${sensor_id}.psk"
        dpapi_name="${sensor_id}.dpapi"
        psk_dst="${STATE_DIR}/${psk_name}"
        probe_out="$("${DAEMON_DST}" --sensor "${sensor_id}" --probe-only 2>/dev/null || true)"
        chip_hash="$(printf '%s\n' "${probe_out}" | sed -n 's/.*psk_sha256=\([0-9a-fA-F]\{64\}\).*/\1/p' | tr 'A-F' 'a-f')"

        if [ -f "${DIR}/${psk_name}" ]; then
            file_hash="$(psk_file_sha256 "${DIR}/${psk_name}" || true)"
            if [ -z "${file_hash}" ]; then
                echo "Error: ${DIR}/${psk_name} must contain 32 raw bytes or 64 hex characters." >&2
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
        fi

        if printf '%s\n' "${probe_out}" | grep -q "Windows-provisioned custom PSK"; then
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

    if [ "${sensor_id}" = "goodix533c" ]; then
        local removed=""
        local f
        for f in "${DIR}/${psk_name}" "${DIR}/${dpapi_name}"; do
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
    driver_pkg=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --debug)
                debug=1
                shift
                ;;
            --driver)
                if [ "$#" -lt 2 ]; then
                    usage >&2
                    exit 1
                fi
                driver_pkg="$2"
                shift 2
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
    done
    do_install "${debug}" "${driver_pkg}"
fi
