// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "scion/error_codes.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>


/// \brief Combine key fields into a single big-endian byte string as expected
/// by the Vitis Net P4 table driver.
/// \param format Key format string of the table's CAM configuration, e.g.,
/// "16c:16c:32c". The format string lists key fields from least to most
/// significant, which is the reverse of the order in the P4 source. Only exact
/// match fields ('c', 'b') are supported.
/// \param keySizeBits Total size of the key in bits. Must be equal to the sum
/// of the field widths in `format`.
/// \param keys Key fields in the order of the P4 table declaration (most
/// significant field first). Fields wider than 64 bits are split into 64-bit
/// chunks, most significant bits first.
scion::Maybe<std::vector<std::byte>> formatKey(
    std::string_view format, std::uint32_t keySizeBits, std::span<const std::uint64_t> keys);

/// \brief Combine action parameters into a single big-endian byte string.
/// \param paramWidths Width of each action parameter in bits in the order of
/// the P4 action declaration. The first parameter is the most significant.
/// \param params Parameters. Parameters wider than 64 bits are split into 64-bit
/// chunks, most significant bits first.
scion::Maybe<std::vector<std::byte>> formatActionParams(
    std::span<const std::uint32_t> paramWidths, std::span<const std::uint64_t> params);
