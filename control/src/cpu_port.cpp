// SPDX-License-Identifier: AGPL-3.0-or-later

#include "cpu_port.hpp"
#include "error_codes.hpp"

#include "scion/hdr/details.hpp"
#include "scion/hdr/ip.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

#ifndef UDP_NO_CHECK6_RX
#define UDP_NO_CHECK6_RX 102
#endif

using namespace scion;
using scion::generic::IPAddress;
namespace asio = boost::asio;


const char* toString(CpuReason reason)
{
    switch (reason) {
    case CpuReason::IngressScmp:
        return "ingress SCMP";
    case CpuReason::EgressScmp:
        return "egress SCMP";
    case CpuReason::EgressIcmp:
        return "egress ICMP";
    case CpuReason::EgressNewFlow:
        return "new flow";
    default:
        return "unknown";
    }
}

Maybe<std::span<const std::byte>> parseCpuHeader(
    std::span<const std::byte> datagram, CpuPacketInfo& info)
{
    if (datagram.size() < CPU_HDR_SIZE) return Error(ScitraError::InvalidPacket);
    auto reason = (std::uint8_t)datagram[0];
    if (reason < (std::uint8_t)CpuReason::IngressScmp || reason > (std::uint8_t)CpuReason::EgressNewFlow)
        return Error(ScitraError::InvalidPacket);
    info.reason = (CpuReason)reason;
    info.nextHdr = (std::uint8_t)datagram[1];
    return datagram.subspan(CPU_HDR_SIZE);
}

// Offset of the checksum in an L4 header.
static std::optional<std::size_t> checksumOffset(std::uint8_t proto, std::size_t length)
{
    std::size_t offset = 0;
    switch (proto) {
    case (std::uint8_t)hdr::IPProto::TCP:
        offset = 16;
        break;
    case (std::uint8_t)hdr::IPProto::UDP:
        offset = 6;
        break;
    case (std::uint8_t)hdr::IPProto::ICMPv6:
        offset = 2;
        break;
    default:
        return std::nullopt;
    }
    if (length < offset + 2) return std::nullopt;
    return offset;
}

std::error_code reconstructEgressPacket(
    const CpuPacketInfo& info, std::span<const std::byte> l4,
    scion::scitra::PacketBuffer& pkt, std::size_t headroom)
{
    if (info.reason != CpuReason::EgressNewFlow && info.reason != CpuReason::EgressIcmp)
        return ScitraError::InvalidArgument;
    if (!info.local.is6() || !info.remote.is6()) return ScitraError::InvalidArgument;
    if (l4.size() > 0xffff) return ScitraError::InvalidPacket;

    hdr::IPv6 ip;
    ip.tc = info.tclass;
    ip.hlim = 64;
    ip.nh = (hdr::IPProto)info.nextHdr;
    ip.plen = (std::uint16_t)l4.size();
    ip.fl = 0;
    ip.src = info.local;
    ip.dst = info.remote;

    auto buffer = pkt.clearAndGetBuffer(headroom);
    if (buffer.size() < ip.size() + l4.size()) return ScitraError::BufferTooSmall;

    WriteStream ws(buffer.subspan(0, ip.size()));
    if (!ip.serialize(ws, NullStreamError)) return ScitraError::LogicError;
    auto seg = buffer.subspan(ip.size(), l4.size());
    std::ranges::copy(l4, seg.begin());

    // Recompute L4 checksum
    if (auto offset = checksumOffset(info.nextHdr, seg.size()); offset) {
        seg[*offset] = seg[*offset + 1] = std::byte{0};
        auto chksum = hdr::details::internetChecksum(seg, ip.checksum(ip.plen));
        if (info.nextHdr == (std::uint8_t)hdr::IPProto::UDP && chksum == 0) chksum = 0xffff;
        seg[*offset] = std::byte(chksum >> 8);
        seg[*offset + 1] = std::byte(chksum & 0xff);
    }

    if (auto ec = pkt.parsePacket(ip.size() + l4.size(), false); ec) return ec;
    if (pkt.ipValid != scion::scitra::PacketBuffer::IPValidity::IPv6)
        return ScitraError::InvalidPacket;
    return ScitraError::Ok;
}

/////////////
// CpuPort //
/////////////

CpuPort::CpuPort(asio::io_context& ioCtx)
    : m_socket(ioCtx)
{}

CpuPort::~CpuPort()
{
    close();
}

std::error_code CpuPort::open(std::uint16_t port)
{
    if (m_socket.is_open()) return std::make_error_code(std::errc::already_connected);

    int s = ::socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (s < 0) return std::error_code(errno, std::system_category());

    auto fail = [s] () {
        auto ec = std::error_code(errno, std::system_category());
        ::close(s);
        return ec;
    };

    const int one = 1;
    // The data plane does not compute UDP checksums.
    if (setsockopt(s, IPPROTO_UDP, UDP_NO_CHECK6_RX, &one, sizeof(one)) < 0) return fail();
    if (setsockopt(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) < 0) return fail();
    if (setsockopt(s, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof(one)) < 0) return fail();
    // Bind to IPv6 only, the data plane always sends IPv6.
    if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) < 0) return fail();
    const int rcvbuf = 4 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)); // best effort

    sockaddr_in6 addr = {};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = htons(port);
    if (bind(s, (sockaddr*)&addr, sizeof(addr)) < 0) return fail();

    boost::system::error_code ec;
    m_socket.assign(s, ec);
    if (ec) {
        ::close(s);
        return ec;
    }
    return ScitraError::Ok;
}

void CpuPort::close()
{
    if (m_socket.is_open()) {
        boost::system::error_code ec;
        m_socket.close(ec);
    }
}

asio::awaitable<Maybe<std::size_t>> CpuPort::recv(
    std::span<std::byte> buffer, CpuPacketInfo& info)
{
    constexpr auto token = asio::as_tuple(asio::use_awaitable);
    while (true) {
        sockaddr_in6 from = {};
        iovec iov = {buffer.data(), buffer.size()};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(in6_pktinfo)) + CMSG_SPACE(sizeof(int))];
        msghdr msg = {};
        msg.msg_name = &from;
        msg.msg_namelen = sizeof(from);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);

        auto n = ::recvmsg(m_socket.native_handle(), &msg, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                auto [ec] = co_await m_socket.async_wait(
                    asio::posix::stream_descriptor::wait_read, token);
                if (ec) {
                    if (ec == asio::error::operation_aborted)
                        co_return Error(ScitraError::Cancelled);
                    co_return Error(ec);
                }
                continue;
            } else if (errno == EINTR) {
                continue;
            }
            co_return Error(std::error_code(errno, std::system_category()));
        }
        if (msg.msg_flags & MSG_TRUNC) continue; // too large, drop

        info = CpuPacketInfo{};
        info.remote = IPAddress::MakeIPv6(
            std::span<const std::byte, 16>((const std::byte*)from.sin6_addr.s6_addr, 16));
        for (auto cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level != IPPROTO_IPV6) continue;
            if (cmsg->cmsg_type == IPV6_PKTINFO) {
                in6_pktinfo pi;
                std::memcpy(&pi, CMSG_DATA(cmsg), sizeof(pi));
                info.local = IPAddress::MakeIPv6(
                    std::span<const std::byte, 16>((const std::byte*)pi.ipi6_addr.s6_addr, 16));
                info.ifindex = pi.ipi6_ifindex;
            } else if (cmsg->cmsg_type == IPV6_TCLASS) {
                int tc = 0;
                std::memcpy(&tc, CMSG_DATA(cmsg), sizeof(tc));
                info.tclass = (std::uint8_t)tc;
            }
        }
        co_return (std::size_t)n;
    }
}
