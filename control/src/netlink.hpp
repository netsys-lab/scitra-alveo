// Copyright (c) 2024-2025 Lars-Christian Schulz
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#pragma once

#include "error_codes.hpp"
#include "scion/addr/generic_ip.hpp"

#include <libmnl/libmnl.h>

#include <array>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <system_error>

using namespace scion;


/// \brief Ethernet MAC address.
struct MacAddress
{
    std::array<std::uint8_t, 6> bytes = {};

    auto operator<=>(const MacAddress&) const = default;

    /// \brief Returns the address as 48-bit integer.
    std::uint64_t toUint64() const
    {
        std::uint64_t value = 0;
        for (auto b : bytes) value = (value << 8) | b;
        return value;
    }

    static MacAddress FromUint64(std::uint64_t value)
    {
        MacAddress mac;
        for (int i = 5; i >= 0; --i) {
            mac.bytes[i] = (std::uint8_t)(value & 0xff);
            value >>= 8;
        }
        return mac;
    }
};

template <>
struct std::formatter<MacAddress>
{
    constexpr auto parse(auto& ctx)
    {
        return ctx.begin();
    }

    auto format(const MacAddress& mac, auto& ctx) const
    {
        const auto& b = mac.bytes;
        return std::format_to(ctx.out(), "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]);
    }
};

/// \brief Provides network configuration via a netlink ROUTE socket.
class NetlinkRoute
{
public:
    NetlinkRoute();
    NetlinkRoute(const NetlinkRoute& other) = delete;
    NetlinkRoute& operator=(const NetlinkRoute& other) = delete;

    /// \brief Open NetlinkRoute socket.
    std::error_code open();

    void close();

    ~NetlinkRoute() { close(); }

    using IPAddress = scion::generic::IPAddress;
    using PrefixLen = unsigned char;

    /// \brief Returns the first interface that has the address `addr`.
    Maybe<std::string> findInterfaceByAddr(const IPAddress& addr);

    /// \brief Set a network interface administratively up or down. Equivalent
    /// to "ip link set dev <dev> up".
    std::error_code setInterfaceState(const std::string& dev, bool up);

    /// \brief Get the current MTU of interface `dev`.
    Maybe<std::uint32_t> getInterfaceMTU(const std::string& dev);

    /// \brief Set the MTU of interface `dev`.
    std::error_code setInterfaceMTU(const std::string& dev, std::uint32_t mtu);

    /// \brief Add an address to interface `dev`.
    std::error_code addAddress(const IPAddress& addr, PrefixLen prefixlen, const std::string& dev)
    {
        return modAddress(addr, prefixlen, dev, false);
    }

    /// \brief Remove an address from interface `dev`.
    std::error_code delAddress(const IPAddress& addr, PrefixLen prefixlen, const std::string& dev)
    {
        return modAddress(addr, prefixlen, dev, true);
    }

    /// \brief Check whether interface `dev` has the address `addr`.
    Maybe<bool> hasAddress(const IPAddress& addr, const std::string& dev);

    /// \brief Get the hardware address of interface `dev`.
    Maybe<MacAddress> getInterfaceMac(const std::string& dev);

    /// \brief Index of the main routing table.
    static const std::uint8_t TABLE_MAIN;

    /// \brief Add a route to the IPv4/6 network `dst` via `interface dev` to
    /// the routing table with index `table`. Optionally, the preferred source
    /// address can be set by supplying an IP address in `src` and a gateway
    /// can be given in `gateway`.
    std::error_code addRoute(
        std::uint8_t table, const IPAddress& dst, PrefixLen prefixlen,
        const std::string& dev, const IPAddress* src = nullptr,
        const IPAddress* gateway = nullptr);

    /// \brief Remove all routes to the IPv4/6 network `dst` via `dev` from the
    /// routing table with index `table`.
    std::error_code delRoute(
        std::uint8_t table, const IPAddress& dst, PrefixLen prefixlen, const std::string& dev);

    struct RouteInfo
    {
        unsigned int oif = 0;               ///< Output interface index
        std::optional<IPAddress> gateway;   ///< Gateway if not on-link
        std::optional<IPAddress> prefSrc;   ///< Preferred source address
    };

    /// \brief Look up the route the kernel would use to reach `dst`.
    /// Equivalent to "ip route get <dst>".
    Maybe<RouteInfo> getRoute(const IPAddress& dst);

    /// \brief Look up the link-layer address of neighbor `ip` on interface
    /// `ifindex`. Returns ENOENT if there is no valid entry (e.g., because
    /// address resolution has not completed yet).
    Maybe<MacAddress> getNeighbor(const IPAddress& ip, unsigned int ifindex);

    /// \brief Add or replace a neighbor entry. Equivalent to
    /// "ip neigh replace <ip> lladdr <mac> dev <dev> nud permanent".
    std::error_code addNeighbor(const IPAddress& ip, const MacAddress& mac, const std::string& dev);

    /// \brief Remove a neighbor entry.
    std::error_code delNeighbor(const IPAddress& ip, const std::string& dev);

    /// \brief Add a source routing rule to the routing policy database that
    /// causes packets with a source address matching `src` (with prefix length
    /// `prefixlen`) to be routed according to the routing table with the index
    /// `table`.
    std::error_code addSourceRoutingRule(
        const IPAddress& src, PrefixLen prefixlen, std::uint8_t table);

private:
    std::error_code modAddress(
        const IPAddress& addr, PrefixLen prefixlen, const std::string& dev, bool del);
    std::error_code executeOne(nlmsghdr* nlh, char* buf, size_t bufsize, unsigned int seq);
    std::error_code executeOneCb(nlmsghdr* nlh, char* buf, size_t bufsize, unsigned int seq,
        mnl_cb_t cb, void* data);
    std::error_code executeAll(nlmsghdr* nlh, char* buf, size_t bufsize, unsigned int seq,
        mnl_cb_t cb, void* data);

private:
    mnl_socket* nl = nullptr;
    uint32_t seq = 0;
};
