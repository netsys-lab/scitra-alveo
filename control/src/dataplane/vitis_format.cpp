// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/vitis_format.hpp"
#include "dataplane/dataplane.hpp"

#include "scion/bit_stream.hpp"

#include <algorithm>
#include <charconv>
#include <ranges>

using scion::Error;
using scion::Maybe;


// Writes `width` bits from `fields` to `ws`, consuming one element of `fields`
// per 64 bits.
static std::error_code serializeField(
    scion::WriteStream& ws, std::uint32_t width,
    std::span<const std::uint64_t> fields, std::size_t& next)
{
    // The first chunk holds the most significant (width % 64) bits if the
    // width is not a multiple of 64.
    std::uint32_t chunk = width % 64;
    if (chunk == 0) chunk = 64;
    for (std::uint32_t remaining = width; remaining > 0; remaining -= chunk, chunk = 64) {
        if (next >= fields.size()) return DriverError::TooFewArguments;
        auto value = fields[next++];
        if (chunk < 64) value &= (1ull << chunk) - 1;
        // WriteStream::serializeBits() accepts at most 57 bits at a time
        if (chunk > 32) {
            if (!ws.serializeBits(value >> 32, chunk - 32, scion::NullStreamError))
                return DriverError::InternalError;
            if (!ws.serializeBits(value & 0xffff'ffffull, 32, scion::NullStreamError))
                return DriverError::InternalError;
        } else {
            if (!ws.serializeBits(value, chunk, scion::NullStreamError))
                return DriverError::InternalError;
        }
    }
    return DriverError::Ok;
}

Maybe<std::vector<std::byte>> formatKey(
    std::string_view format, std::uint32_t keySizeBits, std::span<const std::uint64_t> keys)
{
    const std::uint32_t keyBytes = (keySizeBits + 7) / 8;
    std::vector<std::byte> key(std::max(keyBytes, 1u));
    scion::WriteStream ws(key);

    // Pad on the left to a full byte
    if (std::uint32_t padding = (8 - keySizeBits % 8) % 8; padding) {
        if (!ws.serializeBits(0ull, padding, scion::NullStreamError))
            return Error(DriverError::InternalError);
    }

    // Parse format string. The generated table configurations list the key
    // fields starting from the least significant field, i.e., in the reverse
    // order of the P4 key declaration.
    std::vector<std::uint32_t> widths;
    const char* p = format.data();
    const char* end = format.data() + format.size();
    while (p < end) {
        std::uint32_t width = 0;
        auto [ptr, ec] = std::from_chars(p, end, width);
        if (ec != std::errc() || ptr == end || width == 0) return Error(DriverError::InternalError);
        // only exact matches ('c') and bit fields with full mask ('b')
        if (*ptr != 'c' && *ptr != 'b') return Error(DriverError::NotImplemented);
        p = ptr + 1;
        if (p < end) {
            if (*p != ':') return Error(DriverError::InternalError);
            ++p;
        }
        widths.push_back(width);
    }

    // Serialize fields in P4 declaration order, most significant field first
    std::uint32_t totalBits = 0;
    std::size_t next = 0;
    for (auto width : std::views::reverse(widths)) {
        if (auto ec = serializeField(ws, width, keys, next); ec) return Error(ec);
        totalBits += width;
    }
    if (totalBits != keySizeBits) return Error(DriverError::InternalError);
    if (next != keys.size()) return Error(DriverError::TooManyArguments);
    return key;
}

Maybe<std::vector<std::byte>> formatActionParams(
    std::span<const std::uint32_t> paramWidths, std::span<const std::uint64_t> params)
{
    std::uint32_t paramBits = 0;
    for (auto w : paramWidths) paramBits += w;
    const std::uint32_t paramBytes = (paramBits + 7) / 8;

    // The driver expects a valid buffer even for actions without parameters.
    std::vector<std::byte> buffer(std::max(paramBytes, 1u));
    scion::WriteStream ws(buffer);

    if (std::uint32_t padding = (8 - paramBits % 8) % 8; padding) {
        if (!ws.serializeBits(0ull, padding, scion::NullStreamError))
            return Error(DriverError::InternalError);
    }

    std::size_t next = 0;
    for (auto width : paramWidths) {
        if (width == 0) continue;
        if (auto ec = serializeField(ws, width, params, next); ec) return Error(ec);
    }
    if (next != params.size()) return Error(DriverError::TooManyArguments);
    return buffer;
}
