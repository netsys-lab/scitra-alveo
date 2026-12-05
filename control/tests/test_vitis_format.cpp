// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/dataplane.hpp"
#include "dataplane/vitis_format.hpp"

#include "gtest/gtest.h"
#include "utilities.hpp"

#include <cstdint>
#include <utility>
#include <vector>

using std::byte;

namespace {

// Reference implementation: Concatenate (value, width) pairs MSB first and
// left-pad to full bytes.
std::vector<byte> concatBits(const std::vector<std::pair<std::uint64_t, unsigned>>& fields)
{
    std::vector<bool> bits;
    for (auto [value, width] : fields) {
        for (int i = (int)width - 1; i >= 0; --i)
            bits.push_back(i < 64 && ((value >> i) & 1));
    }
    while (bits.size() % 8) bits.insert(bits.begin(), false);
    std::vector<byte> bytes(bits.size() / 8);
    for (std::size_t i = 0; i < bits.size(); ++i) {
        if (bits[i]) bytes[i / 8] |= byte(0x80 >> (i % 8));
    }
    return bytes;
}

std::vector<byte> bytesOf(std::initializer_list<unsigned> list)
{
    std::vector<byte> v;
    for (auto x : list) v.push_back(byte(x));
    return v;
}

} // namespace

// tab_dynamic_ports_ipv4: key (ipv4.src, udp.src, udp.dst)
TEST(VitisFormat, KeyFieldOrder)
{
    std::vector<std::uint64_t> keys = {0x0a000001, 0x1234, 0x5678};
    auto key = formatKey("16c:16c:32c", 64, keys);
    ASSERT_TRUE(key.has_value()) << scion::fmtError(key.error());
    EXPECT_EQ(*key, bytesOf({0x0a, 0x00, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78}));
}

// tab_flow: key (isd, asn, dstIs4, isTcp, host, dport, sport), 130 bits
TEST(VitisFormat, KeyPadding)
{
    std::vector<std::uint64_t> keys = {
        0x0002, 0xff00'0000'fdf1, 1, 0, 0xc0a8'0102, 443, 32000};
    auto key = formatKey("16c:16c:32c:1c:1c:48c:16c", 130, keys);
    ASSERT_TRUE(key.has_value()) << scion::fmtError(key.error());
    auto expected = concatBits({
        {0x0002, 16}, {0xff00'0000'fdf1, 48}, {1, 1}, {0, 1},
        {0xc0a8'0102, 32}, {443, 16}, {32000, 16}});
    ASSERT_EQ(key->size(), 17);
    EXPECT_EQ(*key, expected) << printBufferDiff(*key, expected);
}

// tab_icmp: key (not_translated 1b, icmp_type 9b) -> format lists 9c first
TEST(VitisFormat, KeySmallFields)
{
    std::vector<std::uint64_t> keys = {1, 128};
    auto key = formatKey("9c:1c", 10, keys);
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(*key, concatBits({{1, 1}, {128, 9}}));
    EXPECT_EQ(*key, bytesOf({0x02, 0x80}));
}

TEST(VitisFormat, KeyWideFields)
{
    // 128-bit field
    std::vector<std::uint64_t> keys = {0xfc00'0000'0000'0001, 0x0000'0000'0a00'0001};
    auto key = formatKey("128c", 128, keys);
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(*key, concatBits({{keys[0], 64}, {keys[1], 64}}));

    // 128-bit address followed by a 16-bit port (P4 order)
    keys = {0x2001'0db8'0000'0000, 0x0000'0000'0000'0001, 0x1f90};
    key = formatKey("16c:128c", 144, keys);
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(*key, concatBits({{keys[0], 64}, {keys[1], 64}, {keys[2], 16}}));
}

TEST(VitisFormat, KeyErrors)
{
    std::vector<std::uint64_t> keys = {1, 2};
    EXPECT_EQ(formatKey("16c:16c:32c", 64, keys).error(), DriverError::TooFewArguments);
    keys = {1, 2, 3, 4};
    EXPECT_EQ(formatKey("16c:16c:32c", 64, keys).error(), DriverError::TooManyArguments);
    keys = {1, 2, 3};
    EXPECT_EQ(formatKey("16c:16c:32c", 63, keys).error(), DriverError::InternalError);
    keys = {1};
    EXPECT_EQ(formatKey("32p", 32, keys).error(), DriverError::NotImplemented);
}

TEST(VitisFormat, ActionParams)
{
    // set_path(PathIndex_t path (10), NextHop_t nh (4), bit<8> length, bit<16> mps)
    std::vector<std::uint32_t> widths = {10, 4, 8, 16};
    std::vector<std::uint64_t> params = {513, 7, 24, 1400};
    auto buf = formatActionParams(widths, params);
    ASSERT_TRUE(buf.has_value());
    EXPECT_EQ(*buf, concatBits({{513, 10}, {7, 4}, {24, 8}, {1400, 16}}));
    EXPECT_EQ(buf->size(), 5);

    // Values are truncated to the field width
    params = {0xffff, 0, 0, 0};
    buf = formatActionParams(widths, params);
    ASSERT_TRUE(buf.has_value());
    EXPECT_EQ(*buf, concatBits({{0x3ff, 10}, {0, 4}, {0, 8}, {0, 16}}));
}

TEST(VitisFormat, ActionParams96)
{
    // set_hop_N(bit<96> hf): upper 32 bits first, then lower 64 bits
    std::vector<std::uint32_t> widths = {96};
    std::vector<std::uint64_t> params = {0x0011'2233, 0x4455'6677'8899'aabb};
    auto buf = formatActionParams(widths, params);
    ASSERT_TRUE(buf.has_value());
    EXPECT_EQ(*buf, bytesOf({
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}));
}

TEST(VitisFormat, ActionNoParams)
{
    auto buf = formatActionParams({}, {});
    ASSERT_TRUE(buf.has_value());
    EXPECT_EQ(buf->size(), 1);

    std::vector<std::uint64_t> params = {1};
    EXPECT_EQ(formatActionParams({}, params).error(), DriverError::TooManyArguments);
}
