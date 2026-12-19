#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${DIR}/build/tests"
mkdir -p "${OUT_DIR}"

/usr/bin/clang++ -std=c++17 -Wall -Wextra -Werror -I "${DIR}" \
    "${DIR}/Tests/gxfp5130_proto_tests.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_proto.cpp" \
    -o "${OUT_DIR}/gxfp5130_proto_tests"

/usr/bin/clang++ -std=c++17 -Wall -Wextra -Werror -I "${DIR}" \
    "${DIR}/Tests/gxfp5130_image_tests.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_proto.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_image.cpp" \
    -o "${OUT_DIR}/gxfp5130_image_tests"

/usr/bin/clang++ -std=c++17 -Wall -Wextra -Werror -I "${DIR}" \
    "${DIR}/Tests/gxfp5130_fdt_tests.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_proto.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_fdt.cpp" \
    -o "${OUT_DIR}/gxfp5130_fdt_tests"

/usr/bin/clang++ -std=c++17 -Wall -Wextra -Werror -I "${DIR}" \
    "${DIR}/Tests/gxfp5130_tls_tests.cpp" \
    "${DIR}/NativeTouchID/daemon/transport/ntid_tls_psk.cpp" \
    -framework Security \
    -o "${OUT_DIR}/gxfp5130_tls_tests"

/usr/bin/clang++ -std=c++17 -Wall -Wextra -Werror -I "${DIR}" \
    "${DIR}/Tests/gxfp5130_session_tests.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_proto.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_image.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_fdt.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_psk.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_milanl.cpp" \
    "${DIR}/NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_session.cpp" \
    "${DIR}/NativeTouchID/daemon/transport/ntid_tls_psk.cpp" \
    -framework Security \
    -o "${OUT_DIR}/gxfp5130_session_tests"

/usr/bin/clang++ -std=c++17 -O2 -Wall -Wextra -Werror -I "${DIR}" \
    "${DIR}/Tests/gxfp5130_matcher_tests.cpp" \
    "${DIR}/NativeTouchID/daemon/matcher/gxfp5130/gxfp5130_matcher.cpp" \
    -o "${OUT_DIR}/gxfp5130_matcher_tests"

"${OUT_DIR}/gxfp5130_proto_tests"
"${OUT_DIR}/gxfp5130_image_tests"
"${OUT_DIR}/gxfp5130_fdt_tests"
"${OUT_DIR}/gxfp5130_tls_tests"
"${OUT_DIR}/gxfp5130_session_tests"
"${OUT_DIR}/gxfp5130_matcher_tests"
