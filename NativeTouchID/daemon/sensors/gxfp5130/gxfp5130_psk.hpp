//
// gxfp5130_psk.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_PSK_HPP
#define GXFP5130_PSK_HPP

#include <stddef.h>
#include <stdint.h>
#include <string>

namespace gxfp5130 {

constexpr size_t kPskLen = 32U;
constexpr const char *kDefaultPskFilePath = "/var/db/NativeTouchID/gxfp5130.psk";

// Parses either 32 raw bytes or exactly 64 hex characters (whitespace such as
// a trailing newline is ignored for the hex form). The input buffer is not
// logged or included in error messages.
bool parsePskBlob(const uint8_t *data, size_t length, uint8_t out[kPskLen], std::string *errorOut = nullptr);

// Loads the PSK from a regular, non-symlink file owned/accessible only by the
// caller (no group/other permission bits). Provides 32 raw bytes or 64 hex.
bool loadPskFile(const std::string &path, uint8_t out[kPskLen], std::string *errorOut = nullptr);

} // namespace gxfp5130

#endif
