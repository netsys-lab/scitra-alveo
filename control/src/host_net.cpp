// SPDX-License-Identifier: AGPL-3.0-or-later

#include "host_net.hpp"
#include "error_codes.hpp"

#include "scion/error_codes.hpp"

#include <spdlog/spdlog.h>

#include <chrono>
#include <thread>

using namespace scion;
using scion::generic::IPAddress;
using namespace std::chrono_literals;

// fe80::5c17:a1:fe
const IPAddress HostNetwork::GATEWAY = IPAddress::MakeIPv6(0xfe80'0000'0000'0000ull, 0x0000'5c17'00a1'00feull);

static const IPAddress SCION_PREFIX = IPAddress::MakeIPv6(0xfcull << 56, 0);
static constexpr NetlinkRoute::PrefixLen SCION_PREFIX_LEN = 8;

HostNetwork::HostNetwork(NetlinkRoute& netlink, std::string device, IPAddress mappedIP)
    : netlink(netlink), device(std::move(device)), mappedIP(std::move(mappedIP))
{}

HostNetwork::~HostNetwork()
{
    teardown();
}

std::error_code HostNetwork::setup()
{
    // SCION-mapped address
    auto has = netlink.hasAddress(mappedIP, device);
    if (!has) return has.error();
    if (!*has) {
        if (auto ec = netlink.addAddress(mappedIP, 128, device); ec) {
            spdlog::error("Adding {} to {} failed: {}", mappedIP, device, fmtError(ec));
            return ec;
        }
        addedAddress = true;
        spdlog::info("Added {} to {}", mappedIP, device);
    }

    // Fake gateway
    auto mac = netlink.getInterfaceMac(device);
    if (!mac) {
        spdlog::error("Can't get MAC address of {}: {}", device, fmtError(mac.error()));
        return mac.error();
    }
    if (auto ec = netlink.addNeighbor(GATEWAY, *mac, device); ec) {
        spdlog::error("Adding neighbor {} failed: {}", GATEWAY, fmtError(ec));
        return ec;
    }
    addedNeighbor = true;

    // Route to SCION-mapped addresses. The new address may not be usable as
    // preferred source immediately.
    std::error_code ec;
    for (int i = 0; i < 5; ++i) {
        ec = netlink.addRoute(NetlinkRoute::TABLE_MAIN, SCION_PREFIX, SCION_PREFIX_LEN,
            device, &mappedIP, &GATEWAY);
        if (ec != std::errc::invalid_argument && ec != std::errc::address_not_available) break;
        std::this_thread::sleep_for(100ms);
    }
    if (ec) {
        spdlog::error("Adding route to {}/{} failed: {}",
            SCION_PREFIX, SCION_PREFIX_LEN, fmtError(ec));
        return ec;
    }
    addedRoute = true;
    spdlog::info("Added route to {}/{} via {} dev {} src {}",
        SCION_PREFIX, SCION_PREFIX_LEN, GATEWAY, device, mappedIP);
    return ScitraError::Ok;
}

void HostNetwork::teardown()
{
    for (auto& [dst, _] : hostRoutes) {
        netlink.delRoute(NetlinkRoute::TABLE_MAIN, dst, 128, device);
        netlink.delNeighbor(dst, device);
    }
    hostRoutes.clear();
    if (addedRoute) {
        if (auto ec = netlink.delRoute(NetlinkRoute::TABLE_MAIN, SCION_PREFIX, SCION_PREFIX_LEN, device); ec)
            spdlog::warn("Removing route to {}/{} failed: {}", SCION_PREFIX, SCION_PREFIX_LEN, fmtError(ec));
        addedRoute = false;
    }
    if (addedNeighbor) {
        netlink.delNeighbor(GATEWAY, device);
        addedNeighbor = false;
    }
    if (addedAddress) {
        if (auto ec = netlink.delAddress(mappedIP, 128, device); ec)
            spdlog::warn("Removing {} from {} failed: {}", mappedIP, device, fmtError(ec));
        else
            spdlog::info("Removed {} from {}", mappedIP, device);
        addedAddress = false;
    }
}

std::error_code HostNetwork::addHostRoute(const IPAddress& dst, const MacAddress& mac)
{
    if (auto i = hostRoutes.find(dst); i != hostRoutes.end() && i->second == mac)
        return ScitraError::Ok;
    if (auto ec = netlink.addNeighbor(dst, mac, device); ec) {
        spdlog::error("Adding neighbor {} failed: {}", dst, fmtError(ec));
        return ec;
    }
    if (auto ec = netlink.addRoute(NetlinkRoute::TABLE_MAIN, dst, 128, device, &mappedIP); ec) {
        spdlog::error("Adding route to {} failed: {}", dst, fmtError(ec));
        netlink.delNeighbor(dst, device);
        return ec;
    }
    hostRoutes[dst] = mac;
    spdlog::debug("Added host route to {} ({})", dst, mac);
    return ScitraError::Ok;
}

void HostNetwork::delHostRoute(const IPAddress& dst)
{
    if (auto i = hostRoutes.find(dst); i != hostRoutes.end()) {
        netlink.delRoute(NetlinkRoute::TABLE_MAIN, dst, 128, device);
        netlink.delNeighbor(dst, device);
        hostRoutes.erase(i);
        spdlog::debug("Removed host route to {}", dst);
    }
}
