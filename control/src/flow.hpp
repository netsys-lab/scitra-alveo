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

#include "scion/addr/address.hpp"
#include "scion/addr/endpoint.hpp"
#include "scion/addr/generic_ip.hpp"
#include "scion/hdr/ip.hpp"
#include "scion/hdr/proto.hpp"
#include "scion/path/path.hpp"

#include <chrono>
#include <compare>
#include <cstdint>
#include <format>
#include <functional>


inline const char* protoToString(int proto)
{
    using namespace scion::hdr;
    switch (proto) {
    case (int)IPProto::ICMP:
        return "ICMP";
    case (int)IPProto::TCP:
        return "TCP";
    case (int)IPProto::UDP:
        return "UDP";
    case (int)IPProto::ICMPv6:
        return "ICMPv6";
    case (int)ScionProto::SCMP:
        return "SCMP";
    default:
        return "error";
    }
}

/// \brief Identifies a flow by its 5-tuple. The source is always the local
/// host as flows are created by packets leaving the host.
struct FlowID
{
    scion::ScIPEndpoint src;
    scion::ScIPEndpoint dst;
    scion::hdr::ScionProto proto = scion::hdr::ScionProto::TCP;

    FlowID() = default;
    FlowID(const scion::ScIPAddress& src, const scion::ScIPAddress& dst,
        std::uint16_t sport, std::uint16_t dport, scion::hdr::ScionProto proto)
        : src(src, sport)
        , dst(dst, dport)
        , proto(mapProto((int)proto))
    {}

    bool operator==(const FlowID&) const = default;

private:
    static scion::hdr::ScionProto mapProto(int proto)
    {
        // Throw SCMP and ICMPv6 into the same bucket as we freely translate
        // between them.
        if (proto == (int)scion::hdr::IPProto::ICMPv6)
            return scion::hdr::ScionProto::SCMP;
        return scion::hdr::ScionProto(proto);
    }
};

template <>
struct std::formatter<FlowID>
{
    constexpr auto parse(auto& ctx)
    {
        return ctx.begin();
    }

    auto format(const FlowID& id, auto& ctx) const
    {
        return std::format_to(ctx.out(), "{} -> {} ({})",
            id.src, id.dst, protoToString((int)id.proto));
    }
};

template <>
struct std::hash<FlowID>
{
    std::size_t operator()(const FlowID& addr) const noexcept
    {
        std::hash<scion::ScIPEndpoint> h1;
        return h1(addr.src) ^ (h1(addr.dst) << 1) ^ (std::size_t)addr.proto;
    }
};

/// \brief Match key of a flow in the data plane's flow table (tab_flow).
struct HwFlowKey
{
    std::uint16_t isd = 0;
    std::uint64_t asn = 0;
    bool dstIs4 = false;
    bool isTcp = false;
    std::uint32_t host = 0; ///< Lower 32 bits of the destination host address
    std::uint16_t dport = 0;
    std::uint16_t sport = 0;

    auto operator<=>(const HwFlowKey&) const = default;

    /// \brief Compute the data plane key of a flow.
    static HwFlowKey FromFlow(const FlowID& id)
    {
        HwFlowKey key;
        const auto& dst = id.dst.address();
        key.isd = (std::uint16_t)dst.isdAsn().isd();
        key.asn = (std::uint64_t)dst.isdAsn().asn();
        key.dstIs4 = dst.host().is4();
        key.isTcp = id.proto == scion::hdr::ScionProto::TCP;
        if (dst.host().is4())
            key.host = dst.host().getIPv4();
        else
            key.host = (std::uint32_t)(dst.host().getIPv6().second & 0xffff'ffffull);
        // The data plane only knows ports for TCP and UDP
        if (id.proto == scion::hdr::ScionProto::TCP || id.proto == scion::hdr::ScionProto::UDP) {
            key.dport = id.dst.port();
            key.sport = id.src.port();
        }
        return key;
    }
};

/// \brief State of a flow in the data plane.
enum class HwState
{
    Pending,   ///< Waiting for installation in hardware
    Installed, ///< Flow is translated by the data plane
    SlowPath,  ///< Flow can't be installed and is translated in software
};

inline const char* toString(HwState state)
{
    switch (state) {
    case HwState::Pending:
        return "pending";
    case HwState::Installed:
        return "hw";
    case HwState::SlowPath:
        return "sw";
    default:
        return "error";
    }
}

/// \brief Bookkeeping data of a flow. Owned by the control plane's worker
/// thread.
struct Flow
{
    using Clock = std::chrono::steady_clock;

    FlowID id;
    HwFlowKey hwKey;
    std::uint8_t tc = 0;

    HwState hwState = HwState::Pending;
    /// Number of failed attempts to install the flow.
    std::uint32_t installAttempts = 0;
    /// Current path. Null if no path has been selected yet.
    scion::PathPtr path;
    /// Path MTU (SCION MTU).
    std::uint16_t mtu = 0;
    /// Path installed in the data plane.
    scion::PathPtr hwPath;
    /// Maximum SCION payload size installed in the data plane.
    std::uint16_t hwMps = 0;

    /// Path slot in the data plane (0 = empty path or not installed).
    std::uint32_t slot = 0;
    /// Ingress match index in the data plane (-1 = none).
    std::int32_t dynIndex = -1;
    /// Whether a host route and neighbor entry have been installed for the
    /// destination (only AS-local flows).
    bool hostRoute = false;
    /// Path needs to be reselected (e.g. after a policy change)
    bool reselect = false;

    Clock::time_point created;
    /// Time the flow was last seen active.
    Clock::time_point lastActive;

    /// Packets/bytes translated in software.
    std::uint64_t swPkts = 0;
    std::uint64_t swBytes = 0;
    /// Packets matching the flow's path slot in the data plane. Counts packets
    /// of all flows sharing the slot.
    std::uint64_t hwPkts = 0;
    /// Whether the last activity poll saw ingress packets.
    bool ingressActive = false;
};
