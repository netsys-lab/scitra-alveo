// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "dataplane/dataplane.hpp"
#include "flow.hpp"
#include "netlink.hpp"

#include "scion/addr/generic_ip.hpp"
#include "scion/error_codes.hpp"
#include "scion/path/path.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <vector>


/// \brief Constants mirroring the P4 programs in scitra-alveo/p4.
namespace p4 {

// Ingress Classifier
inline constexpr const char* TAB_LOCAL_ADDR_IPV4 = "tab_local_addr_ipv4";
inline constexpr const char* TAB_LOCAL_ADDR_IPV6 = "tab_local_addr_ipv6";
inline constexpr const char* TAB_STATIC_PORTS_IPV4 = "tab_static_ports_ipv4";
inline constexpr const char* TAB_STATIC_PORTS_IPV6 = "tab_static_ports_ipv6";
inline constexpr const char* TAB_DYNAMIC_PORTS_IPV4 = "tab_dynamic_ports_ipv4";
inline constexpr const char* TAB_DYNAMIC_PORTS_IPV6 = "tab_dynamic_ports_ipv6";
inline constexpr const char* CNT_DYNAMIC_IPV4_HIT = "cnt_dynamic_ipv4_hit";
inline constexpr const char* CNT_DYNAMIC_IPV6_HIT = "cnt_dynamic_ipv6_hit";
inline constexpr const char* CNT_PACKETS = "cnt_packets";

// Ingress Translator
inline constexpr const char* TAB_DEST_IA = "tab_dest_ia";
inline constexpr const char* TAB_SOURCE_TRANSLATION_46 = "tab_source_translation_46";
inline constexpr const char* TAB_DEST_TRANSLATION_46 = "tab_dest_translation_46";
inline constexpr const char* TAB_SCMP = "tab_scmp";
inline constexpr const char* CNT_IG_DROPPED = "cntDropped";
inline constexpr const char* CNT_IG_TRANSLATED = "cntTranslated";

// Egress Translator
inline constexpr const char* TAB_SRC_ADDR = "tab_src_addr";
inline constexpr const char* TAB_DST_HOST = "tab_dst_host";
inline constexpr const char* TAB_ICMP = "tab_icmp";
inline constexpr const char* TAB_FLOW = "tab_flow";
inline constexpr const char* TAB_NEXT_HOP = "tab_next_hop";
inline constexpr const char* TAB_PATH_META = "tab_path_meta";
inline constexpr const char* CNT_FLOW_HIT = "cnt_flow_hit";
inline constexpr const char* CNT_EG_DROPPED = "cnt_dropped";
inline constexpr const char* CNT_TDEST = "cnt_tdest";

/// Maximum number of info fields.
inline constexpr std::uint32_t MAX_INF_FIELDS = 3;
/// Maximum number of hop fields.
inline constexpr std::uint32_t MAX_HOP_FIELDS = 16;
/// Number of path slots (PathIndex_t is 10 bits wide).
inline constexpr std::uint32_t PATH_SLOTS = 1024;
/// Number of next hops (NextHop_t is 4 bits wide).
inline constexpr std::uint32_t NEXT_HOPS = 16;
/// Maximum Ethernet frame size the data plane can handle.
inline constexpr std::uint32_t MAX_PACKET_SIZE = 24 * 64;
/// Port to which packets for the CPU are sent.
inline constexpr std::uint16_t CPU_PORT = 13666;

// Values of cnt_packets
enum IcCounter : std::uint32_t {
    IC_DROPPED = 0, IC_OTHER, IC_TOTAL_IPV4, IC_TOTAL_IPV6, IC_SCION_IPV4, IC_SCION_IPV6,
    IC_COUNT
};
// Values of cntDropped (ingress translator)
enum ItDropCounter : std::uint32_t {
    IT_DROP_PARSER = 0, IT_DROP_CHKSUM, IT_DROP_SRC_ADDR, IT_DROP_DST_ADDR, IT_DROP_COUNT
};
// Values of cntTranslated (ingress translator)
enum ItXlatCounter : std::uint32_t {
    IT_NOT_TRANSLATED = 0, IT_TO_CPU, IT_SCMP, IT_UDP, IT_TCP, IT_XLAT_COUNT
};
// Values of cnt_dropped (egress translator)
enum EtDropCounter : std::uint32_t {
    ET_DROP_PARSER = 0, ET_DROP_MTU, ET_DROP_COUNT
};
// Values of cnt_tdest (egress translator)
enum EtDestCounter : std::uint32_t {
    ET_TO_NET = 0, ET_TO_CPU, ET_DEST_COUNT
};

} // namespace p4

/// \brief Snapshot of the global packet counters of the data plane.
struct GlobalCounters
{
    std::array<std::uint64_t, p4::IC_COUNT> classifier = {};
    std::array<std::uint64_t, p4::IT_DROP_COUNT> igDropped = {};
    std::array<std::uint64_t, p4::IT_XLAT_COUNT> igTranslated = {};
    std::array<std::uint64_t, p4::ET_DROP_COUNT> egDropped = {};
    std::array<std::uint64_t, p4::ET_DEST_COUNT> egDest = {};
};

/// \brief Number of used and total entries in the dynamic tables.
struct Occupancy
{
    std::uint32_t flows = 0, flowsMax = 0;
    std::uint32_t slots = 0, slotsMax = 0;
    std::uint32_t nextHops = 0, nextHopsMax = 0;
    std::uint32_t dynamic = 0, dynamicMax = 0;
};

/// \brief Information on a next hop entry.
struct NextHopInfo
{
    scion::generic::IPEndpoint br;
    MacAddress mac;
    std::uint32_t refs = 0;
};

/// \brief Result of an activity poll.
struct Activity
{
    /// Packets that hit a path slot since the last poll.
    std::vector<std::uint64_t> slotDelta;
    /// Current value of the path slot counters.
    std::vector<std::uint64_t> slotTotal;
    /// Whether the dynamic ingress entry at a given index has been hit since
    /// the last poll.
    std::vector<bool> dynamicHit;
};

/// \brief Static configuration of the data plane.
struct StaticConfig
{
    /// Public IPv4 address of the translator.
    scion::generic::IPAddress publicIP;
    /// UDP ports for which incoming UDP/IP packets are always considered SCION.
    std::vector<std::uint16_t> staticPorts;
};

/// \brief Check whether a path can be stored in the data plane's path tables.
bool pathFitsDataplane(const scion::Path& path);

/// \brief Typed interface to the tables and counters of the Scitra-Alveo P4
/// pipeline. Keeps a mirror of the dynamic table contents for reference
/// counting and deduplication.
/// \warning Not thread-safe.
class Pipeline
{
public:
    explicit Pipeline(Dataplane& dp);

    Dataplane& dataplane() { return dp; }

    /// \brief Clear all tables and counters and install the static table
    /// entries.
    std::error_code initStatic(const StaticConfig& cfg);

    /// \brief Remove all dynamic entries (flows, paths, next hops, dynamic
    /// ports) from the data plane.
    std::error_code clearDynamic();

    // Path slots

    /// \brief Install a path in a path slot. If an identical path with the
    /// same next hop is already installed, its slot is reused.
    /// \param path Path with SCION path type.
    /// \param mac MAC address of the next hop (border router).
    /// \returns Slot index (1 to PATH_SLOTS-1).
    scion::Maybe<std::uint32_t> acquirePath(const scion::Path& path, const MacAddress& mac);

    /// \brief Release a reference to a path slot. Releases the slot's next
    /// hop if it is no longer used.
    void releasePath(std::uint32_t slot);

    /// \brief Get the next hop index used by a slot.
    std::optional<std::uint32_t> slotNextHop(std::uint32_t slot) const;

    /// \brief Get the number of flows referencing a slot.
    std::uint32_t slotRefs(std::uint32_t slot) const;

    // Next hops

    /// \brief Get information on a next hop.
    std::optional<NextHopInfo> nextHop(std::uint32_t index) const;

    /// \brief Get all used next hops by index.
    std::vector<std::pair<std::uint32_t, NextHopInfo>> nextHops() const;

    /// \brief Update the MAC address of a next hop.
    std::error_code updateNextHopMac(std::uint32_t index, const MacAddress& mac);

    // Flows

    /// \brief Install a flow. `slot` must have been acquired before. Slot 0
    /// installs a flow with an empty path.
    /// \param pathBytes Length of the encoded path in bytes.
    /// \param mps Maximum SCION payload size.
    /// \returns ScitraError::KeyCollision if a flow with the same key
    /// exists already.
    std::error_code insertFlow(
        const HwFlowKey& key, std::uint32_t slot, std::size_t pathBytes, std::uint16_t mps);

    /// \brief Change the action of an installed flow.
    std::error_code updateFlow(
        const HwFlowKey& key, std::uint32_t slot, std::size_t pathBytes, std::uint16_t mps);

    /// \brief Remove a flow.
    std::error_code deleteFlow(const HwFlowKey& key);

    /// \brief Check whether a flow key is in use.
    bool hasFlow(const HwFlowKey& key) const { return flows.contains(key); }

    // Dynamic ingress ports

    /// \brief Mark incoming UDP/IPv4 packets from `remote` to local port
    /// `localPort` as SCION.
    /// \returns Index of the entry's hit counter.
    scion::Maybe<std::uint32_t> acquireDynamicPort(
        const scion::generic::IPEndpoint& remote, std::uint16_t localPort);

    /// \brief Release a reference to a dynamic port entry.
    void releaseDynamicPort(std::uint32_t index);

    // Counters

    /// \brief Read path slot counters and dynamic ingress hit flags. The hit
    /// flags are reset afterwards.
    std::error_code pollActivity(Activity& activity);

    /// \brief Read all global counters.
    GlobalCounters readGlobalCounters();

    /// \brief Get the number of used table entries.
    Occupancy occupancy() const;

private:
    struct NextHop
    {
        scion::generic::IPEndpoint br;
        MacAddress mac;
        std::uint32_t refs = 0;
    };

    struct PathSlot
    {
        std::vector<std::byte> path;
        std::uint32_t nextHop = 0;
        std::uint32_t refs = 0;
        // Number of info and hop field entries currently in the tables,
        // including stale ones from previous paths in this slot.
        std::uint32_t hwInf = 0;
        std::uint32_t hwHf = 0;
        bool hwMeta = false;
    };

    struct DynamicKey
    {
        std::uint32_t remoteIP;
        std::uint16_t remotePort;
        std::uint16_t localPort;
        auto operator<=>(const DynamicKey&) const = default;
    };

    struct DynamicEntry
    {
        std::uint32_t index;
        std::uint32_t refs;
    };

    struct FlowEntry
    {
        std::uint32_t slot;
    };

    scion::Maybe<std::uint32_t> acquireNextHop(
        const scion::generic::IPEndpoint& br, const MacAddress& mac);
    void releaseNextHop(std::uint32_t index);
    std::error_code writeNextHop(std::uint32_t index, bool update);
    std::error_code writePath(std::uint32_t slot, const scion::Path& path);
    std::error_code writeFlow(
        const HwFlowKey& key, std::uint32_t slot, std::size_t pathBytes, std::uint16_t mps,
        bool update);
    std::error_code readCounters(P4Program prog, const char* name, std::span<std::uint64_t> out);

private:
    Dataplane& dp;
    scion::generic::IPAddress publicIP;

    std::uint32_t flowTableSize = 0;
    std::array<NextHop, p4::NEXT_HOPS> hops = {};
    std::array<PathSlot, p4::PATH_SLOTS> slots = {};
    std::map<std::pair<std::vector<std::byte>, std::uint32_t>, std::uint32_t> slotIndex;
    std::map<HwFlowKey, FlowEntry> flows;
    std::map<DynamicKey, DynamicEntry> dynamic;
    std::vector<DynamicKey> dynamicByIndex;
    std::vector<std::uint32_t> freeDynamic;
    std::uint32_t dynamicTableSize = 0;

    std::vector<std::uint64_t> lastSlotCounters;
};
