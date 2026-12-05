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

#include "error_codes.hpp"
#include "netlink.hpp"

#include "scion/posix/sockaddr.hpp"

#include <arpa/inet.h>
#include <net/if.h> // must come before linux/if.h
#include <linux/if_arp.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include <cstring>
#include <memory>

using namespace scion::generic;
using std::uint32_t;
using std::size_t;

// Documentation for Linux routing sockets is available in man 7 rtnetlink.

const std::uint8_t NetlinkRoute::TABLE_MAIN = RT_TABLE_MAIN;

// Append an IP address attribute in network byte order.
static bool putAddrAttr(nlmsghdr* nlh, size_t bufsize, std::uint16_t type, const IPAddress& ip)
{
    if (ip.is4()) {
        std::uint32_t addr = htonl(ip.getIPv4());
        return mnl_attr_put_check(nlh, bufsize, type, sizeof(addr), &addr);
    } else {
        auto addr = scion::generic::toUnderlay<in6_addr>(ip);
        return mnl_attr_put_check(nlh, bufsize, type, sizeof(addr), &addr);
    }
}

// Parse an IP address attribute.
static std::optional<IPAddress> getAddrAttr(const nlattr* attr)
{
    const auto ptr = static_cast<const std::byte*>(mnl_attr_get_payload(attr));
    const auto len = mnl_attr_get_payload_len(attr);
    if (len == 4)
        return IPAddress::MakeIPv4(std::span<const std::byte, 4>(ptr, 4));
    else if (len == 16)
        return IPAddress::MakeIPv6(std::span<const std::byte, 16>(ptr, 16));
    return std::nullopt;
}

// Iterate over the attributes of a netlink message with a fixed size header
// of `hdrSize` bytes.
template <typename F>
static void forEachAttr(const nlmsghdr* nlh, std::size_t hdrSize, F f)
{
    auto attr = (const nlattr*)mnl_nlmsg_get_payload_offset(nlh, hdrSize);
    while (mnl_attr_ok(attr, (int)((char*)mnl_nlmsg_get_payload_tail(nlh) - (char*)attr))) {
        f(attr);
        attr = mnl_attr_next(attr);
    }
}

NetlinkRoute::NetlinkRoute()
    : seq((std::uint32_t)time(NULL))
{}

std::error_code NetlinkRoute::open()
{
    nl = mnl_socket_open(NETLINK_ROUTE);
    if (!nl) return ScitraError::SocketClosed;
    if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
        mnl_socket_close(nl);
        return std::error_code(errno, std::generic_category());
    }
    return ScitraError::Ok;
}

void NetlinkRoute::close()
{
    if (nl) mnl_socket_close(nl);
    nl = nullptr;
}

struct GetAddrData
{
    IPAddress addr;
    unsigned int index = 0;
};

static int getAddrCb(const nlmsghdr* nlh, void* data) noexcept
{
    auto ctx = reinterpret_cast<GetAddrData*>(data);
    auto ifa = (const ifaddrmsg*)mnl_nlmsg_get_payload(nlh);

    // see mnl_attr_for_each
    const nlattr* addr = nullptr;
    auto attr = (const nlattr*)mnl_nlmsg_get_payload_offset(nlh, sizeof(ifaddrmsg));
    while (mnl_attr_ok(attr, (int)((char*)mnl_nlmsg_get_payload_tail(nlh) - (char*)attr))) {
        if (mnl_attr_get_type(attr) == IFA_ADDRESS) {
            addr = attr;
            break;
        }
        attr = mnl_attr_next(attr);
    }
    if (!addr) return MNL_CB_OK;

    IPAddress ip;
    const auto ptr = mnl_attr_get_payload(addr);
    const auto len = mnl_attr_get_payload_len(addr);
    if (ctx->addr.is4() && len == 4) {
        ip = IPAddress::MakeIPv4(
            std::span<const std::byte, 4>(static_cast<const std::byte*>(ptr), len));
    } else if (len == 16) {
        ip = IPAddress::MakeIPv6(
            std::span<const std::byte, 16>(static_cast<const std::byte*>(ptr), len));
    } else {
        return MNL_CB_OK;
    }

    if (ctx->addr == ip) {
        ctx->index = ifa->ifa_index;
    }
    return MNL_CB_OK;
}

Maybe<std::string> NetlinkRoute::findInterfaceByAddr(const IPAddress& addr)
{
    if (!nl) return Error(ScitraError::SocketClosed);
    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_GETADDR;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    nlh->nlmsg_seq = seq++;

    auto msg = (ifaddrmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ifaddrmsg));
    msg->ifa_family = addr.is4() ? AF_INET : AF_INET6;

    GetAddrData ctx = {
        .addr = addr,
        .index = 0,
    };
    auto ec = executeAll(nlh, buf.get(), bufsize, nlh->nlmsg_seq, &getAddrCb, &ctx);
    if (ec) return Error(ec);

    char name[IF_NAMESIZE] = {};
    // Could use RTM_GETLINK instead of if_indextoname
    if (!ctx.index || !if_indextoname(ctx.index, name))
        return Error(std::error_code(ESRCH, std::generic_category()));
    return std::string(name);
}

std::error_code NetlinkRoute::setInterfaceState(const std::string& dev, bool up)
{
    if (!nl) return ScitraError::SocketClosed;
    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_SETLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto info = (ifinfomsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ifinfomsg));
    info->ifi_flags = up ? IFF_UP : 0;
    info->ifi_change = 0xffffffff; // reserved for future use (see man rtnetlink)
    if (!mnl_attr_put_strz_check(nlh, bufsize, IFLA_IFNAME, dev.c_str()))
        return ScitraError::LogicError;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

Maybe<uint32_t> NetlinkRoute::getInterfaceMTU(const std::string& dev)
{
    if (!nl) return Error(ScitraError::SocketClosed);
    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_GETLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq++;

    auto info = (ifinfomsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ifinfomsg));
    info->ifi_change = 0xffffffff; // reserved for future use (see man rtnetlink)
    if (!mnl_attr_put_strz_check(nlh, bufsize, IFLA_IFNAME, dev.c_str()))
        return Error(ScitraError::LogicError);

    if (auto ec = executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq); ec) {
        return Error(ec);
    }

    // Parse response
    if (mnl_nlmsg_ok(nlh, (int)bufsize) && nlh->nlmsg_type == RTM_NEWLINK) {
        if (mnl_nlmsg_get_payload_len(nlh) > sizeof(ifinfomsg)) {
            // see mnl_attr_for_each
            auto attr = (const nlattr*)mnl_nlmsg_get_payload_offset(nlh, sizeof(ifinfomsg));
            while (mnl_attr_ok(attr, (int)((char*)mnl_nlmsg_get_payload_tail(nlh) - (char*)attr))) {
                if (attr->nla_type == IFLA_MTU) {
                    return mnl_attr_get_u32(attr);
                }
                attr = mnl_attr_next(attr);
            }
        }
    }
    return Error(ScitraError::LogicError);
}

std::error_code NetlinkRoute::setInterfaceMTU(const std::string& dev, uint32_t mtu)
{
    if (!nl) return ScitraError::SocketClosed;
    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_SETLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto info = (ifinfomsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ifinfomsg));
    info->ifi_change = 0xffffffff; // reserved for future use (see man rtnetlink)
    if (!mnl_attr_put_strz_check(nlh, bufsize, IFLA_IFNAME, dev.c_str()))
        return ScitraError::LogicError;
    if (!mnl_attr_put_u32_check(nlh, bufsize, IFLA_MTU, mtu))
        return ScitraError::LogicError;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

std::error_code NetlinkRoute::addRoute(
    std::uint8_t table, const IPAddress& dst, PrefixLen prefixlen,
    const std::string& dev, const IPAddress* src, const IPAddress* gateway)
{
    if (!nl) return ScitraError::SocketClosed;
    int iface = if_nametoindex(dev.c_str());
    if (iface == 0) return ScitraError::InterfaceNotFound;
    if (src && src->is4() != dst.is4()) return ScitraError::InvalidArgument;
    if (gateway && gateway->is4() != dst.is4()) return ScitraError::InvalidArgument;

    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_NEWROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto rtm = (rtmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(rtmsg));
    rtm->rtm_family = dst.is4() ? AF_INET : AF_INET6;
    rtm->rtm_dst_len = prefixlen;
    rtm->rtm_protocol = RTPROT_STATIC;
    rtm->rtm_table = table;
    rtm->rtm_scope = gateway ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    rtm->rtm_type = RTN_UNICAST;
    if (!mnl_attr_put_u32_check(nlh, bufsize, RTA_OIF, iface))
        return ScitraError::LogicError;
    if (!putAddrAttr(nlh, bufsize, RTA_DST, dst))
        return ScitraError::LogicError;
    if (src && !putAddrAttr(nlh, bufsize, RTA_PREFSRC, *src))
        return ScitraError::LogicError;
    if (gateway && !putAddrAttr(nlh, bufsize, RTA_GATEWAY, *gateway))
        return ScitraError::LogicError;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

std::error_code NetlinkRoute::delRoute(
    std::uint8_t table, const IPAddress& dst, PrefixLen prefixlen, const std::string& dev)
{
    using namespace std::literals;

    if (!nl) return ScitraError::SocketClosed;
    int iface = if_nametoindex(dev.c_str());
    if (iface == 0) return ScitraError::InterfaceNotFound;

    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_DELROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto rtm = (rtmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(rtmsg));
    rtm->rtm_dst_len = prefixlen;
    rtm->rtm_table = table;
    if (!mnl_attr_put_u32_check(nlh, bufsize, RTA_OIF, iface))
        return ScitraError::LogicError;
    rtm->rtm_family = dst.is4() ? AF_INET : AF_INET6;
    if (!putAddrAttr(nlh, bufsize, RTA_DST, dst))
        return ScitraError::LogicError;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

std::error_code NetlinkRoute::addSourceRoutingRule(
    const IPAddress& src, PrefixLen srcPrefix, std::uint8_t table)
{
    if (!nl) return ScitraError::SocketClosed;

    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_NEWRULE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto rtm = (rtmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(rtmsg));
    rtm->rtm_src_len = srcPrefix;
    rtm->rtm_protocol = RTPROT_STATIC;
    rtm->rtm_table = table;
    rtm->rtm_scope = RT_SCOPE_UNIVERSE;
    rtm->rtm_type = RTN_UNICAST;
    rtm->rtm_family = src.is4() ? AF_INET : AF_INET6;
    if (!putAddrAttr(nlh, bufsize, RTA_SRC, src))
        return ScitraError::LogicError;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

struct HasAddrData
{
    IPAddress addr;
    unsigned int index = 0;
    bool found = false;
};

static int hasAddrCb(const nlmsghdr* nlh, void* data) noexcept
{
    auto ctx = reinterpret_cast<HasAddrData*>(data);
    auto ifa = (const ifaddrmsg*)mnl_nlmsg_get_payload(nlh);
    if (ifa->ifa_index != ctx->index) return MNL_CB_OK;
    forEachAttr(nlh, sizeof(ifaddrmsg), [&](const nlattr* attr) {
        auto type = mnl_attr_get_type(attr);
        if (type == IFA_ADDRESS || type == IFA_LOCAL) {
            if (auto ip = getAddrAttr(attr); ip && *ip == ctx->addr) ctx->found = true;
        }
    });
    return MNL_CB_OK;
}

Maybe<bool> NetlinkRoute::hasAddress(const IPAddress& addr, const std::string& dev)
{
    if (!nl) return Error(ScitraError::SocketClosed);
    auto iface = if_nametoindex(dev.c_str());
    if (iface == 0) return Error(ScitraError::InterfaceNotFound);

    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_GETADDR;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    nlh->nlmsg_seq = seq++;

    auto msg = (ifaddrmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ifaddrmsg));
    msg->ifa_family = addr.is4() ? AF_INET : AF_INET6;

    HasAddrData ctx = {.addr = addr, .index = iface, .found = false};
    auto ec = executeAll(nlh, buf.get(), bufsize, nlh->nlmsg_seq, &hasAddrCb, &ctx);
    if (ec) return Error(ec);
    return ctx.found;
}

Maybe<MacAddress> NetlinkRoute::getInterfaceMac(const std::string& dev)
{
    if (!nl) return Error(ScitraError::SocketClosed);
    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_GETLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq++;

    auto info = (ifinfomsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ifinfomsg));
    info->ifi_change = 0xffffffff;
    if (!mnl_attr_put_strz_check(nlh, bufsize, IFLA_IFNAME, dev.c_str()))
        return Error(ScitraError::LogicError);

    if (auto ec = executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq); ec) {
        return Error(ec);
    }

    std::optional<MacAddress> mac;
    if (mnl_nlmsg_ok(nlh, (int)bufsize) && nlh->nlmsg_type == RTM_NEWLINK) {
        forEachAttr(nlh, sizeof(ifinfomsg), [&](const nlattr* attr) {
            if (mnl_attr_get_type(attr) == IFLA_ADDRESS && mnl_attr_get_payload_len(attr) == 6) {
                MacAddress m;
                std::memcpy(m.bytes.data(), mnl_attr_get_payload(attr), 6);
                mac = m;
            }
        });
    }
    if (!mac) return Error(ScitraError::InterfaceNotFound);
    return *mac;
}

struct GetRouteData
{
    NetlinkRoute::RouteInfo info;
    bool found = false;
};

static int getRouteCb(const nlmsghdr* nlh, void* data) noexcept
{
    auto ctx = reinterpret_cast<GetRouteData*>(data);
    if (nlh->nlmsg_type != RTM_NEWROUTE) return MNL_CB_OK;
    ctx->found = true;
    forEachAttr(nlh, sizeof(rtmsg), [&](const nlattr* attr) {
        switch (mnl_attr_get_type(attr)) {
        case RTA_OIF:
            ctx->info.oif = mnl_attr_get_u32(attr);
            break;
        case RTA_GATEWAY:
            ctx->info.gateway = getAddrAttr(attr);
            break;
        case RTA_PREFSRC:
            ctx->info.prefSrc = getAddrAttr(attr);
            break;
        default:
            break;
        }
    });
    return MNL_CB_OK;
}

Maybe<NetlinkRoute::RouteInfo> NetlinkRoute::getRoute(const IPAddress& dst)
{
    if (!nl) return Error(ScitraError::SocketClosed);
    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_GETROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq++;

    auto rtm = (rtmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(rtmsg));
    rtm->rtm_family = dst.is4() ? AF_INET : AF_INET6;
    rtm->rtm_dst_len = dst.is4() ? 32 : 128;
    if (!putAddrAttr(nlh, bufsize, RTA_DST, dst))
        return Error(ScitraError::LogicError);

    GetRouteData ctx;
    auto ec = executeOneCb(nlh, buf.get(), bufsize, nlh->nlmsg_seq, &getRouteCb, &ctx);
    if (ec) return Error(ec);
    if (!ctx.found) return Error(std::error_code(ENETUNREACH, std::generic_category()));
    return ctx.info;
}

struct GetNeighData
{
    IPAddress ip;
    unsigned int index = 0;
    std::optional<MacAddress> mac;
};

static int getNeighCb(const nlmsghdr* nlh, void* data) noexcept
{
    constexpr auto VALID_STATES = NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE
        | NUD_PERMANENT | NUD_NOARP;
    auto ctx = reinterpret_cast<GetNeighData*>(data);
    if (nlh->nlmsg_type != RTM_NEWNEIGH) return MNL_CB_OK;
    auto ndm = (const ndmsg*)mnl_nlmsg_get_payload(nlh);
    if (ndm->ndm_ifindex != (int)ctx->index || !(ndm->ndm_state & VALID_STATES))
        return MNL_CB_OK;

    std::optional<IPAddress> dst;
    std::optional<MacAddress> lladdr;
    forEachAttr(nlh, sizeof(ndmsg), [&](const nlattr* attr) {
        auto type = mnl_attr_get_type(attr);
        if (type == NDA_DST) {
            dst = getAddrAttr(attr);
        } else if (type == NDA_LLADDR && mnl_attr_get_payload_len(attr) == 6) {
            MacAddress m;
            std::memcpy(m.bytes.data(), mnl_attr_get_payload(attr), 6);
            lladdr = m;
        }
    });
    if (dst && lladdr && *dst == ctx->ip) ctx->mac = lladdr;
    return MNL_CB_OK;
}

Maybe<MacAddress> NetlinkRoute::getNeighbor(const IPAddress& ip, unsigned int ifindex)
{
    if (!nl) return Error(ScitraError::SocketClosed);
    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_GETNEIGH;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    nlh->nlmsg_seq = seq++;

    auto ndm = (ndmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ndmsg));
    ndm->ndm_family = ip.is4() ? AF_INET : AF_INET6;
    ndm->ndm_ifindex = (int)ifindex;

    GetNeighData ctx = {.ip = ip, .index = ifindex, .mac = std::nullopt};
    auto ec = executeAll(nlh, buf.get(), bufsize, nlh->nlmsg_seq, &getNeighCb, &ctx);
    if (ec) return Error(ec);
    if (!ctx.mac) return Error(std::error_code(ENOENT, std::generic_category()));
    return *ctx.mac;
}

std::error_code NetlinkRoute::addNeighbor(
    const IPAddress& ip, const MacAddress& mac, const std::string& dev)
{
    if (!nl) return ScitraError::SocketClosed;
    int iface = if_nametoindex(dev.c_str());
    if (iface == 0) return ScitraError::InterfaceNotFound;

    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_NEWNEIGH;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto ndm = (ndmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ndmsg));
    ndm->ndm_family = ip.is4() ? AF_INET : AF_INET6;
    ndm->ndm_ifindex = iface;
    ndm->ndm_state = NUD_PERMANENT;
    ndm->ndm_type = RTN_UNICAST;
    if (!putAddrAttr(nlh, bufsize, NDA_DST, ip))
        return ScitraError::LogicError;
    if (!mnl_attr_put_check(nlh, bufsize, NDA_LLADDR, mac.bytes.size(), mac.bytes.data()))
        return ScitraError::LogicError;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

std::error_code NetlinkRoute::delNeighbor(const IPAddress& ip, const std::string& dev)
{
    if (!nl) return ScitraError::SocketClosed;
    int iface = if_nametoindex(dev.c_str());
    if (iface == 0) return ScitraError::InterfaceNotFound;

    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = RTM_DELNEIGH;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto ndm = (ndmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ndmsg));
    ndm->ndm_family = ip.is4() ? AF_INET : AF_INET6;
    ndm->ndm_ifindex = iface;
    if (!putAddrAttr(nlh, bufsize, NDA_DST, ip))
        return ScitraError::LogicError;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

std::error_code NetlinkRoute::modAddress(
    const IPAddress& addr, PrefixLen prefixlen, const std::string& dev, bool del)
{
    if (!nl) return ScitraError::SocketClosed;
    int iface = if_nametoindex(dev.c_str());
    if (iface == 0) return ScitraError::InterfaceNotFound;

    size_t bufsize = MNL_SOCKET_BUFFER_SIZE;
    auto buf = std::make_unique<char[]>(bufsize);

    auto nlh = mnl_nlmsg_put_header(buf.get());
    nlh->nlmsg_type = del ? RTM_DELADDR : RTM_NEWADDR;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq++;

    auto msg = (ifaddrmsg*)mnl_nlmsg_put_extra_header(nlh, sizeof(ifaddrmsg));
    msg->ifa_prefixlen = prefixlen;
    msg->ifa_family = addr.is4() ? AF_INET : AF_INET6;
    // Make IPv6 addresses usable immediately. Duplicate address detection
    // would not work anyway, since NDP messages for SCION-mapped addresses
    // never reach another host.
    if (addr.is6()) msg->ifa_flags = IFA_F_NODAD;
    if (!putAddrAttr(nlh, bufsize, IFA_LOCAL, addr))
        return ScitraError::LogicError;
    if (!putAddrAttr(nlh, bufsize, IFA_ADDRESS, addr))
        return ScitraError::LogicError;
    msg->ifa_index = iface;

    return executeOne(nlh, buf.get(), bufsize, nlh->nlmsg_seq);
}

std::error_code NetlinkRoute::executeOne(nlmsghdr* nlh, char* buf, size_t bufsize, unsigned int seq)
{
    auto portid = mnl_socket_get_portid(nl);
    if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
        return std::error_code(errno, std::generic_category());
    }
    ssize_t numbytes = mnl_socket_recvfrom(nl, buf, bufsize);
    if (numbytes < 0) {
        return std::error_code(errno, std::generic_category());
    }
    if (mnl_cb_run(buf, numbytes, seq, portid, nullptr, nullptr) < 0) {
        return std::error_code(errno, std::generic_category());
    }
    return ScitraError::Ok;
}

std::error_code NetlinkRoute::executeOneCb(
    nlmsghdr* nlh, char* buf, size_t bufsize, unsigned int seq,
    mnl_cb_t cb, void* data)
{
    auto portid = mnl_socket_get_portid(nl);
    if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
        return std::error_code(errno, std::generic_category());
    }
    ssize_t numbytes = mnl_socket_recvfrom(nl, buf, bufsize);
    if (numbytes < 0) {
        return std::error_code(errno, std::generic_category());
    }
    if (mnl_cb_run(buf, numbytes, seq, portid, cb, data) < 0) {
        return std::error_code(errno, std::generic_category());
    }
    return ScitraError::Ok;
}

std::error_code NetlinkRoute::executeAll(
    nlmsghdr* nlh, char* buf, size_t bufsize, unsigned int seq,
    mnl_cb_t cb, void* data)
{
    auto portid = mnl_socket_get_portid(nl);
    if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
        return std::error_code(errno, std::generic_category());
    }
    ssize_t numbytes = 0;
    while ((numbytes = mnl_socket_recvfrom(nl, buf, bufsize)) > 0) {
        auto ret = mnl_cb_run(buf, numbytes, seq, portid, cb, data);
        if (ret == MNL_CB_STOP) break;
        else if (ret < 0) return std::error_code(errno, std::generic_category());
    }
    if (numbytes < 0) {
        return std::error_code(errno, std::generic_category());
    }
    return ScitraError::Ok;
}
