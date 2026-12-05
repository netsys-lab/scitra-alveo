// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "netlink.hpp"

#include "scion/addr/generic_ip.hpp"

#include <map>
#include <string>
#include <system_error>


/// \brief Manages the host network configuration necessary for the kernel to
/// send packets to SCION-mapped destinations through the NIC.
///
/// The kernel must resolve a link-layer address before it sends the first
/// packet to a destination. Since neighbor discovery does not work for
/// SCION-mapped addresses, a route via a fake link-local gateway with a
/// permanent neighbor entry is installed for fc00::/8. The data plane rewrites
/// the MAC address of packets sent to border routers. Packets to destinations
/// in the local AS keep the kernel's MAC address, so every such destination
/// gets a host route and a neighbor entry with the destination's real MAC.
///
/// All changes are undone in teardown() or the destructor.
class HostNetwork
{
public:
    /// \brief Link-local address of the fake gateway.
    static const scion::generic::IPAddress GATEWAY;

    HostNetwork(NetlinkRoute& netlink, std::string device, scion::generic::IPAddress mappedIP);
    HostNetwork(const HostNetwork&) = delete;
    HostNetwork& operator=(const HostNetwork&) = delete;
    ~HostNetwork();

    /// \brief Add the SCION-mapped address to the interface and set up the
    /// route to fc00::/8.
    std::error_code setup();

    /// \brief Undo all changes.
    void teardown();

    /// \brief Add a host route and neighbor entry for an AS-local destination.
    std::error_code addHostRoute(
        const scion::generic::IPAddress& dst, const MacAddress& mac);

    /// \brief Remove a host route added by addHostRoute().
    void delHostRoute(const scion::generic::IPAddress& dst);

private:
    NetlinkRoute& netlink;
    std::string device;
    scion::generic::IPAddress mappedIP;
    bool addedAddress = false;
    bool addedNeighbor = false;
    bool addedRoute = false;
    std::map<scion::generic::IPAddress, MacAddress> hostRoutes;
};
