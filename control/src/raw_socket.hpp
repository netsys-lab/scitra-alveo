// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "error_codes.hpp"
#include "scitra/packet.hpp"

#include "scion/addr/generic_ip.hpp"
#include "scion/posix/sockaddr.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <system_error>


/// \brief Raw IP socket for sending packets from the slow path. Packets
/// include the IP header.
class RawSocket
{
private:
    int m_family = 0;
    int m_socket = -1;

public:
    RawSocket() = default;
    RawSocket(const RawSocket&) = delete;
    RawSocket& operator=(const RawSocket&) = delete;
    ~RawSocket()
    {
        close();
    }

    /// \brief Open a raw socket for address family AF_INET or AF_INET6.
    std::error_code open(int family)
    {
        if (m_socket >= 0) return std::make_error_code(std::errc::already_connected);
        if (family != AF_INET && family != AF_INET6) return ScitraError::InvalidArgument;

        m_socket = ::socket(family, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
        if (m_socket < 0) return std::error_code(errno, std::system_category());

        // IPPROTO_RAW implies that the IP header is included, but set the
        // option explicitly anyway.
        const int enb = 1;
        int res = 0;
        if (family == AF_INET)
            res = setsockopt(m_socket, IPPROTO_IP, IP_HDRINCL, &enb, sizeof(enb));
        else
            res = setsockopt(m_socket, IPPROTO_IPV6, IPV6_HDRINCL, &enb, sizeof(enb));
        if (res < 0) {
            auto ec = std::error_code(errno, std::system_category());
            ::close(m_socket);
            m_socket = -1;
            return ec;
        }

        ::shutdown(m_socket, SHUT_RD);
        m_family = family;
        return ScitraError::Ok;
    }

    void close() noexcept
    {
        if (m_socket >= 0) {
            ::close(m_socket);
            m_socket = -1;
            m_family = 0;
        }
    }

    bool isOpen() const { return m_socket >= 0; }

    /// \brief Emit the packet headers and send the packet. The packet must
    /// have an IP header of the socket's address family.
    std::error_code sendPacket(scion::scitra::PacketBuffer& pkt)
    {
        using scion::scitra::PacketBuffer;
        if (m_socket < 0) return ScitraError::SocketClosed;

        auto buffer = pkt.emitPacket(false);
        if (!buffer.has_value()) return buffer.error();

        ssize_t n = 0;
        if (m_family == AF_INET) {
            if (pkt.ipValid != PacketBuffer::IPValidity::IPv4)
                return ScitraError::InvalidArgument;
            sockaddr_in dst = {};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(pkt.ipv4.dst.getIPv4());
            n = ::sendto(m_socket, buffer->data(), buffer->size(), 0, (sockaddr*)&dst, sizeof(dst));
        } else {
            if (pkt.ipValid != PacketBuffer::IPValidity::IPv6)
                return ScitraError::InvalidArgument;
            sockaddr_in6 dst = {};
            dst.sin6_family = AF_INET6;
            dst.sin6_addr = scion::generic::toUnderlay<in6_addr>(pkt.ipv6.dst);
            n = ::sendto(m_socket, buffer->data(), buffer->size(), 0, (sockaddr*)&dst, sizeof(dst));
        }
        if (n < 0) return std::error_code(errno, std::system_category());
        if ((std::size_t)n != buffer->size()) return ScitraError::PartialWrite;
        return ScitraError::Ok;
    }
};
