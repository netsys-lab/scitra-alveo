// SPDX-License-Identifier: AGPL-3.0-or-later

#include "cpu_port.hpp"
#include "scitra/packet.hpp"

#include "gtest/gtest.h"
#include "utilities.hpp"

#include <algorithm>
#include <vector>

using std::byte;

namespace {

// Build the datagram payload the egress translator sends to the CPU for an
// IPv6 packet: CPU header followed by the original L4 header with the
// checksum zeroed. Fills `info` like CpuPort::recv() does from the
// encapsulating IPv6 header with swapped addresses.
std::vector<byte> makeCpuDatagram(
    std::span<const byte> ipv6, CpuReason reason, CpuPacketInfo& info)
{
    using namespace scion;
    const auto nh = (std::uint8_t)ipv6[6];
    std::vector<byte> dgram = {byte((std::uint8_t)reason), byte(nh), byte(0), byte(0)};
    dgram.insert(dgram.end(), ipv6.begin() + 40, ipv6.end());
    // P4 does not update the checksum
    std::size_t chksum = nh == 6 ? 16 : (nh == 17 ? 6 : 2);
    dgram[CPU_HDR_SIZE + chksum] = dgram[CPU_HDR_SIZE + chksum + 1] = byte(0);

    info.local = generic::IPAddress::MakeIPv6(std::span<const byte, 16>(ipv6.subspan(8, 16)));
    info.remote = generic::IPAddress::MakeIPv6(std::span<const byte, 16>(ipv6.subspan(24, 16)));
    info.tclass = (std::uint8_t)((((std::uint8_t)ipv6[0] & 0x0f) << 4) | ((std::uint8_t)ipv6[1] >> 4));
    return dgram;
}

// Expected result of reconstruction: Flow label is lost, hop limit is reset.
std::vector<byte> expectedPacket(std::span<const byte> ipv6)
{
    std::vector<byte> exp(ipv6.begin(), ipv6.end());
    exp[1] &= byte(0xf0);
    exp[2] = exp[3] = byte(0);
    exp[7] = byte(64);
    return exp;
}

void testReconstruct(const char* file)
{
    using namespace scion;
    using namespace scion::scitra;

    auto data = loadPackets(file);
    auto& input = data.at(0);
    ASSERT_EQ((std::uint8_t)input.at(0) >> 4, 6);

    CpuPacketInfo info;
    auto dgram = makeCpuDatagram(input, CpuReason::EgressNewFlow, info);
    auto l4 = parseCpuHeader(dgram, info);
    ASSERT_TRUE(l4.has_value());
    EXPECT_EQ(info.reason, CpuReason::EgressNewFlow);
    EXPECT_EQ(info.nextHdr, (std::uint8_t)input[6]);
    EXPECT_EQ(l4->size(), input.size() - 40);

    PacketBuffer pkt(std::pmr::vector<byte>(2048));
    auto ec = reconstructEgressPacket(info, *l4, pkt, 512);
    ASSERT_FALSE(ec) << fmtError(ec);

    auto emitted = pkt.emitPacket(false);
    ASSERT_FALSE(isError(emitted)) << fmtError(emitted.error());
    auto expected = expectedPacket(input);
    EXPECT_TRUE(std::ranges::equal(*emitted, expected)) << printBufferDiff(*emitted, expected);
}

} // namespace

TEST(CpuPort, ParseHeader)
{
    CpuPacketInfo info;
    std::vector<byte> dgram = {byte(4), byte(17), byte(0), byte(0), byte(0xaa)};
    auto rest = parseCpuHeader(dgram, info);
    ASSERT_TRUE(rest.has_value());
    EXPECT_EQ(info.reason, CpuReason::EgressNewFlow);
    EXPECT_EQ(info.nextHdr, 17);
    ASSERT_EQ(rest->size(), 1);
    EXPECT_EQ((*rest)[0], byte(0xaa));

    dgram[0] = byte(0);
    EXPECT_FALSE(parseCpuHeader(dgram, info).has_value());
    dgram[0] = byte(5);
    EXPECT_FALSE(parseCpuHeader(dgram, info).has_value());
    EXPECT_FALSE(parseCpuHeader(std::span(dgram).first(3), info).has_value());
}

TEST(CpuPort, ReconstructUdp)
{
    testReconstruct("data/translate_udp_ipv4.bin");
}

TEST(CpuPort, ReconstructTcp)
{
    testReconstruct("data/translate_tcp_ipv4.bin");
}

TEST(CpuPort, ReconstructRejectsIngress)
{
    using namespace scion;
    CpuPacketInfo info;
    info.reason = CpuReason::IngressScmp;
    info.local = unwrap(generic::IPAddress::Parse("fc00::1"));
    info.remote = unwrap(generic::IPAddress::Parse("fc00::2"));
    scitra::PacketBuffer pkt(std::pmr::vector<byte>(2048));
    std::vector<byte> l4(8);
    EXPECT_TRUE(reconstructEgressPacket(info, l4, pkt, 512));
}
