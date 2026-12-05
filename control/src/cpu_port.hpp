// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "scitra/packet.hpp"

#include "scion/addr/generic_ip.hpp"
#include "scion/error_codes.hpp"

#include <boost/asio.hpp>

#include <cstdint>
#include <span>


/// \brief Reason a packet was sent to the CPU (see cpu_header.p4).
enum class CpuReason : std::uint8_t
{
    Unknown = 0,
    IngressScmp = 1,   ///< SCMP message from the network that is not translated
    EgressScmp = 2,    ///< (unused)
    EgressIcmp = 3,    ///< ICMPv6 message from the host that is not translated
    EgressNewFlow = 4, ///< Packet from the host without matching flow
};

const char* toString(CpuReason reason);

/// \brief Size of the CPU header in bytes.
inline constexpr std::size_t CPU_HDR_SIZE = 4;

/// \brief Metadata of a packet received from the data plane.
struct CpuPacketInfo
{
    CpuReason reason = CpuReason::Unknown;
    /// Original IPv6 next header.
    std::uint8_t nextHdr = 0;
    /// Destination address of the encapsulating packet (the local host).
    scion::generic::IPAddress local;
    /// Source address of the encapsulating packet (the remote host or the
    /// original sender of an SCMP message).
    scion::generic::IPAddress remote;
    /// Interface the packet was received on.
    unsigned int ifindex = 0;
    /// IPv6 traffic class.
    std::uint8_t tclass = 0;
};

/// \brief Parse the CPU header at the beginning of `datagram` into `info`.
/// \returns View of the data following the CPU header.
scion::Maybe<std::span<const std::byte>> parseCpuHeader(
    std::span<const std::byte> datagram, CpuPacketInfo& info);

/// \brief Reconstruct the IPv6 packet the local host originally sent from a
/// packet the egress translator forwarded to the CPU.
///
/// The packet is placed in `pkt` and parsed. The L4 checksum is recomputed, as
/// the data plane does not maintain it.
/// \param info Packet metadata. `reason` must be EgressNewFlow or EgressIcmp.
/// \param l4 L4 header and payload as returned by parseCpuHeader().
/// \param headroom Space reserved in front of the packet for header growth.
std::error_code reconstructEgressPacket(
    const CpuPacketInfo& info, std::span<const std::byte> l4,
    scion::scitra::PacketBuffer& pkt, std::size_t headroom);

/// \brief UDP socket receiving packets the data plane forwards to the CPU.
class CpuPort
{
public:
    explicit CpuPort(boost::asio::io_context& ioCtx);
    ~CpuPort();

    /// \brief Open the socket bound to [::]:port.
    std::error_code open(std::uint16_t port);

    void close();

    /// \brief Receive one datagram into `buffer`. Fills `info` except the
    /// fields derived from the CPU header.
    /// \returns The number of bytes received.
    boost::asio::awaitable<scion::Maybe<std::size_t>> recv(
        std::span<std::byte> buffer, CpuPacketInfo& info);

private:
    boost::asio::posix::stream_descriptor m_socket;
};
