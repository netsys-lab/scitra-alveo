// SPDX-License-Identifier: AGPL-3.0-or-later

#include "pipeline.hpp"
#include "error_codes.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <format>
#include <string>

using namespace scion;
using scion::generic::IPAddress;
using scion::generic::IPEndpoint;

static constexpr auto IC = P4_PROG_IG_CLASSIFIER;
static constexpr auto IT = P4_PROG_IG_TRANSLATOR;
static constexpr auto ET = P4_PROG_EG_TRANSLATOR;

// SCMP/ICMPv6 types
static constexpr std::uint64_t SCMP_DEST_UNREACHABLE = 1;
static constexpr std::uint64_t SCMP_PARAM_PROBLEM = 4;
static constexpr std::uint64_t SCMP_ECHO_REQUEST = 128;
static constexpr std::uint64_t SCMP_ECHO_REPLY = 129;
static constexpr std::uint64_t ICMP_DEST_UNREACHABLE = 1;
static constexpr std::uint64_t ICMP_PACKET_TOO_BIG = 2;
static constexpr std::uint64_t ICMP_TIME_EXCEEDED = 3;
static constexpr std::uint64_t ICMP_PARAM_PROBLEM = 4;
static constexpr std::uint64_t ICMP_ECHO_REQUEST = 128;
static constexpr std::uint64_t ICMP_ECHO_REPLY = 129;

namespace {

/// Decoded path meta header of a standard SCION path.
struct PathLayout
{
    std::uint64_t currInf = 0, currHf = 0;
    std::array<std::uint64_t, 3> segLen = {};
    std::uint32_t numInf = 0, numHf = 0;
};

Maybe<PathLayout> decodeLayout(std::span<const std::byte> raw)
{
    if (raw.size() < 4) return Error(ScitraError::InvalidArgument);
    std::uint32_t meta = 0;
    for (int i = 0; i < 4; ++i) meta = (meta << 8) | (std::uint32_t)raw[i];
    PathLayout layout;
    layout.currInf = (meta >> 30) & 0x03;
    layout.currHf = (meta >> 24) & 0x3f;
    layout.segLen[0] = (meta >> 12) & 0x3f;
    layout.segLen[1] = (meta >> 6) & 0x3f;
    layout.segLen[2] = meta & 0x3f;
    for (auto len : layout.segLen) {
        if (len > 0) ++layout.numInf;
        layout.numHf += (std::uint32_t)len;
    }
    if (raw.size() != 4 + 8 * layout.numInf + 12 * layout.numHf)
        return Error(ScitraError::InvalidArgument);
    return layout;
}

std::uint64_t loadBE(std::span<const std::byte> bytes)
{
    std::uint64_t value = 0;
    for (auto b : bytes) value = (value << 8) | (std::uint64_t)b;
    return value;
}

std::string infTable(std::uint32_t i) { return std::format("tab_inf_{}", i); }
std::string infAction(std::uint32_t i) { return std::format("set_inf_{}", i); }
std::string hfTable(std::uint32_t i) { return std::format("tab_hf_{}", i); }
std::string hfAction(std::uint32_t i) { return std::format("set_hop_{}", i); }

} // namespace

bool pathFitsDataplane(const Path& path)
{
    if (path.empty()) return true;
    if (path.type() != hdr::PathType::SCION) return false;
    auto layout = decodeLayout(path.encoded());
    return layout && layout->numInf <= p4::MAX_INF_FIELDS && layout->numHf <= p4::MAX_HOP_FIELDS;
}

Pipeline::Pipeline(Dataplane& dp)
    : dp(dp)
{}

std::error_code Pipeline::initStatic(const StaticConfig& cfg)
{
    if (!cfg.publicIP.is4()) return ScitraError::InvalidArgument;
    publicIP = cfg.publicIP;

    if (auto size = dp.tableSize(ET, p4::TAB_FLOW); size) {
        flowTableSize = *size;
    } else {
        spdlog::error("Can't get size of {}: {}", p4::TAB_FLOW, fmtError(size.error()));
        return size.error();
    }
    if (auto size = dp.tableSize(IC, p4::TAB_DYNAMIC_PORTS_IPV4); size) {
        dynamicTableSize = *size;
    } else {
        spdlog::error("Can't get size of {}: {}",
            p4::TAB_DYNAMIC_PORTS_IPV4, fmtError(size.error()));
        return size.error();
    }

    // Clear all tables
    const std::pair<P4Program, const char*> staticTables[] = {
        {IC, p4::TAB_LOCAL_ADDR_IPV4},
        {IC, p4::TAB_LOCAL_ADDR_IPV6},
        {IC, p4::TAB_STATIC_PORTS_IPV4},
        {IC, p4::TAB_STATIC_PORTS_IPV6},
        {IT, p4::TAB_DEST_IA},
        {IT, p4::TAB_SOURCE_TRANSLATION_46},
        {IT, p4::TAB_DEST_TRANSLATION_46},
        {IT, p4::TAB_SCMP},
        {ET, p4::TAB_SRC_ADDR},
        {ET, p4::TAB_DST_HOST},
        {ET, p4::TAB_ICMP},
    };
    for (auto [prog, tab] : staticTables) {
        if (auto ec = dp.tableReset(prog, tab); ec) {
            spdlog::error("Can't reset {}: {}", tab, fmtError(ec));
            return ec;
        }
    }
    if (auto ec = clearDynamic(); ec) return ec;

    // Reset counters
    for (auto prog : {IC, IT, ET}) {
        for (const auto& ctr : dp.listCounters(prog)) {
            if (auto ec = dp.counterReset(prog, ctr.name.c_str()); ec) {
                spdlog::warn("Can't reset counter {}: {}", ctr.name, fmtError(ec));
            }
        }
    }

    auto insert = [this] (P4Program prog, const char* tab,
        std::initializer_list<std::uint64_t> keys, const char* action,
        std::initializer_list<std::uint64_t> params = {}) -> std::error_code
    {
        auto ec = dp.tableInsert(prog, tab, keys, action, params);
        if (ec) spdlog::error("Inserting into {} failed: {}", tab, fmtError(ec));
        return ec;
    };
    std::error_code ec;

    // === Ingress Classifier ===
    // Local addresses
    if ((ec = insert(IC, p4::TAB_LOCAL_ADDR_IPV4, {publicIP.getIPv4()}, "NoAction")))
        return ec;
    // Ports that always carry SCION
    for (auto port : cfg.staticPorts) {
        if ((ec = insert(IC, p4::TAB_STATIC_PORTS_IPV4, {port}, "static_ipv4_is_scion")))
            return ec;
    }

    // === Ingress Translator ===
    // Mappable source and destination ASes. Keys are the upper four ISD bits
    // and the upper 16 ASN bits.
    if ((ec = insert(IT, p4::TAB_SOURCE_TRANSLATION_46, {0, 0}, "translateSource46BGP")))
        return ec;
    if ((ec = insert(IT, p4::TAB_SOURCE_TRANSLATION_46, {0, 2}, "translateSource46SCION")))
        return ec;
    if ((ec = insert(IT, p4::TAB_DEST_TRANSLATION_46, {0, 0}, "translateDest46BGP")))
        return ec;
    if ((ec = insert(IT, p4::TAB_DEST_TRANSLATION_46, {0, 2}, "translateDest46SCION")))
        return ec;
    // SCMP messages translated in hardware. All others go to the CPU.
    for (auto type : {SCMP_DEST_UNREACHABLE, SCMP_PARAM_PROBLEM,
        SCMP_ECHO_REQUEST, SCMP_ECHO_REPLY}) {
        if ((ec = insert(IT, p4::TAB_SCMP, {type}, "scmpTranslate")))
            return ec;
    }

    // === Egress Translator ===
    // ICMP messages from the host. Keys are (not_translated, icmp_type).
    for (auto type : {ICMP_DEST_UNREACHABLE, ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY}) {
        if ((ec = insert(ET, p4::TAB_ICMP, {0, type}, "icmpTranslate")))
            return ec;
    }
    for (auto type : {ICMP_PACKET_TOO_BIG, ICMP_TIME_EXCEEDED, ICMP_PARAM_PROBLEM}) {
        if ((ec = insert(ET, p4::TAB_ICMP, {0, type}, "icmpToCPU")))
            return ec;
    }

    // Path slot 0 is reserved for flows with empty path. The path tables are
    // direct mapped, so we must make sure slot 0 does not contain a path.
    slots[0].refs = 1;

    return ScitraError::Ok;
}

std::error_code Pipeline::clearDynamic()
{
    std::vector<std::pair<P4Program, std::string>> tables = {
        {IC, p4::TAB_DYNAMIC_PORTS_IPV4},
        {IC, p4::TAB_DYNAMIC_PORTS_IPV6},
        {ET, p4::TAB_FLOW},
        {ET, p4::TAB_NEXT_HOP},
        {ET, p4::TAB_PATH_META},
    };
    for (std::uint32_t i = 0; i < p4::MAX_INF_FIELDS; ++i)
        tables.emplace_back(ET, infTable(i));
    for (std::uint32_t i = 0; i < p4::MAX_HOP_FIELDS; ++i)
        tables.emplace_back(ET, hfTable(i));

    for (const auto& [prog, tab] : tables) {
        if (auto ec = dp.tableReset(prog, tab.c_str()); ec) {
            spdlog::error("Can't reset {}: {}", tab, fmtError(ec));
            return ec;
        }
    }

    hops = {};
    slots = {};
    slots[0].refs = 1; // reserved
    slotIndex.clear();
    flows.clear();
    dynamic.clear();
    dynamicByIndex.assign(dynamicTableSize, DynamicKey{});
    freeDynamic.clear();
    freeDynamic.reserve(dynamicTableSize);
    for (std::uint32_t i = dynamicTableSize; i > 0; --i) freeDynamic.push_back(i - 1);
    lastSlotCounters.clear();
    return ScitraError::Ok;
}

/////////////////
// Next Hops //
/////////////////

Maybe<std::uint32_t> Pipeline::acquireNextHop(const IPEndpoint& br, const MacAddress& mac)
{
    if (!br.host().is4()) return Error(ScitraError::ProtocolNotSupported);

    std::optional<std::uint32_t> free;
    for (std::uint32_t i = 0; i < hops.size(); ++i) {
        if (hops[i].refs > 0 && hops[i].br == br) {
            ++hops[i].refs;
            if (hops[i].mac != mac) {
                // Newer MAC address
                hops[i].mac = mac;
                if (auto ec = writeNextHop(i, true); ec) {
                    --hops[i].refs;
                    return Error(ec);
                }
            }
            return i;
        }
        if (!free && hops[i].refs == 0) free = i;
    }
    if (!free) return Error(ScitraError::TableFull);

    auto i = *free;
    hops[i] = NextHop{br, mac, 1};
    if (auto ec = writeNextHop(i, false); ec) {
        hops[i] = NextHop{};
        return Error(ec);
    }
    spdlog::debug("Next hop {} = {} ({})", i, br, mac);
    return i;
}

void Pipeline::releaseNextHop(std::uint32_t index)
{
    if (index >= hops.size() || hops[index].refs == 0) {
        spdlog::error("Releasing unused next hop {}", index);
        return;
    }
    if (--hops[index].refs == 0) {
        std::uint64_t key = index;
        if (auto ec = dp.tableDelete(ET, p4::TAB_NEXT_HOP, std::span(&key, 1)); ec) {
            spdlog::warn("Deleting next hop {} failed: {}", index, fmtError(ec));
        }
        spdlog::debug("Next hop {} removed", index);
        hops[index] = NextHop{};
    }
}

std::error_code Pipeline::writeNextHop(std::uint32_t index, bool update)
{
    const auto& nh = hops[index];
    std::uint64_t key = index;
    std::uint64_t params[] = {
        nh.mac.toUint64(),
        publicIP.getIPv4(),
        nh.br.host().getIPv4(),
        nh.br.port(),
    };
    if (update)
        return dp.tableUpdate(ET, p4::TAB_NEXT_HOP, std::span(&key, 1), "forward_to_br_v4", params);
    else
        return dp.tableInsert(ET, p4::TAB_NEXT_HOP, std::span(&key, 1), "forward_to_br_v4", params);
}

std::optional<NextHopInfo> Pipeline::nextHop(std::uint32_t index) const
{
    if (index >= hops.size() || hops[index].refs == 0) return std::nullopt;
    return NextHopInfo{hops[index].br, hops[index].mac, hops[index].refs};
}

std::vector<std::pair<std::uint32_t, NextHopInfo>> Pipeline::nextHops() const
{
    std::vector<std::pair<std::uint32_t, NextHopInfo>> list;
    for (std::uint32_t i = 0; i < hops.size(); ++i) {
        if (hops[i].refs > 0)
            list.emplace_back(i, NextHopInfo{hops[i].br, hops[i].mac, hops[i].refs});
    }
    return list;
}

std::error_code Pipeline::updateNextHopMac(std::uint32_t index, const MacAddress& mac)
{
    if (index >= hops.size() || hops[index].refs == 0) return ScitraError::InvalidArgument;
    if (hops[index].mac == mac) return ScitraError::Ok;
    auto old = hops[index].mac;
    hops[index].mac = mac;
    if (auto ec = writeNextHop(index, true); ec) {
        hops[index].mac = old;
        return ec;
    }
    spdlog::info("Next hop {} ({}) changed MAC from {} to {}", index, hops[index].br, old, mac);
    return ScitraError::Ok;
}

////////////////
// Path Slots //
////////////////

Maybe<std::uint32_t> Pipeline::acquirePath(const Path& path, const MacAddress& mac)
{
    if (path.type() != hdr::PathType::SCION) return Error(ScitraError::InvalidArgument);
    auto layout = decodeLayout(path.encoded());
    if (!layout) return propagateError(layout);
    if (layout->numInf > p4::MAX_INF_FIELDS || layout->numHf > p4::MAX_HOP_FIELDS)
        return Error(ScitraError::PathTooLong);

    auto nh = acquireNextHop(path.nextHop(), mac);
    if (!nh) return propagateError(nh);

    std::vector<std::byte> raw(path.encoded().begin(), path.encoded().end());
    auto key = std::make_pair(raw, *nh);
    if (auto i = slotIndex.find(key); i != slotIndex.end()) {
        // Path is installed already, the slot holds a reference to the next
        // hop already.
        ++slots[i->second].refs;
        releaseNextHop(*nh);
        return i->second;
    }

    // Find free slot. Prefer slots with few stale entries.
    std::optional<std::uint32_t> free;
    for (std::uint32_t i = 1; i < slots.size(); ++i) {
        if (slots[i].refs == 0) {
            if (!free || (slots[i].hwHf + slots[i].hwInf) < (slots[*free].hwHf + slots[*free].hwInf))
                free = i;
            if (!slots[i].hwMeta) break; // never used
        }
    }
    if (!free) {
        releaseNextHop(*nh);
        return Error(ScitraError::TableFull);
    }

    auto slot = *free;
    slots[slot].path = raw;
    slots[slot].nextHop = *nh;
    slots[slot].refs = 1;
    if (auto ec = writePath(slot, path); ec) {
        spdlog::error("Writing path to slot {} failed: {}", slot, fmtError(ec));
        slots[slot].path.clear();
        slots[slot].refs = 0;
        releaseNextHop(*nh);
        return Error(ec);
    }
    slotIndex.emplace(std::move(key), slot);
    spdlog::debug("Path slot {} = {} via next hop {}", slot, path, *nh);
    return slot;
}

void Pipeline::releasePath(std::uint32_t slot)
{
    if (slot == 0) return;
    if (slot >= slots.size() || slots[slot].refs == 0) {
        spdlog::error("Releasing unused path slot {}", slot);
        return;
    }
    auto& s = slots[slot];
    if (--s.refs == 0) {
        // Table entries are left in place, they are overwritten when the slot
        // is reused.
        slotIndex.erase(std::make_pair(s.path, s.nextHop));
        releaseNextHop(s.nextHop);
        s.path.clear();
        spdlog::debug("Path slot {} freed", slot);
    }
}

std::optional<std::uint32_t> Pipeline::slotNextHop(std::uint32_t slot) const
{
    if (slot == 0 || slot >= slots.size() || slots[slot].refs == 0) return std::nullopt;
    return slots[slot].nextHop;
}

std::uint32_t Pipeline::slotRefs(std::uint32_t slot) const
{
    if (slot == 0 || slot >= slots.size()) return 0;
    return slots[slot].refs;
}

std::error_code Pipeline::writePath(std::uint32_t slot, const Path& path)
{
    auto& s = slots[slot];
    auto raw = path.encoded();
    auto layout = decodeLayout(raw);
    if (!layout) return layout.error();
    const std::uint64_t key = slot;
    const auto keys = std::span(&key, 1);

    auto write = [&] (const std::string& tab, const std::string& action,
        std::span<const std::uint64_t> params, bool exists) -> std::error_code
    {
        if (exists)
            return dp.tableUpdate(ET, tab.c_str(), keys, action.c_str(), params);
        else
            return dp.tableInsert(ET, tab.c_str(), keys, action.c_str(), params);
    };

    // Info fields
    std::size_t offset = 4;
    for (std::uint32_t i = 0; i < layout->numInf; ++i, offset += 8) {
        std::uint64_t param = loadBE(raw.subspan(offset, 8));
        if (auto ec = write(infTable(i), infAction(i), std::span(&param, 1), i < s.hwInf); ec)
            return ec;
        s.hwInf = std::max(s.hwInf, i + 1);
    }
    // Hop fields (96 bit, split into upper 32 bits and lower 64 bits)
    for (std::uint32_t i = 0; i < layout->numHf; ++i, offset += 12) {
        std::uint64_t params[] = {
            loadBE(raw.subspan(offset, 4)),
            loadBE(raw.subspan(offset + 4, 8)),
        };
        if (auto ec = write(hfTable(i), hfAction(i), params, i < s.hwHf); ec)
            return ec;
        s.hwHf = std::max(s.hwHf, i + 1);
    }
    // Remove stale entries from previous paths
    while (s.hwInf > layout->numInf) {
        auto tab = infTable(s.hwInf - 1);
        if (auto ec = dp.tableDelete(ET, tab.c_str(), keys); ec && ec != DriverError::KeyNotFound)
            return ec;
        --s.hwInf;
    }
    while (s.hwHf > layout->numHf) {
        auto tab = hfTable(s.hwHf - 1);
        if (auto ec = dp.tableDelete(ET, tab.c_str(), keys); ec && ec != DriverError::KeyNotFound)
            return ec;
        --s.hwHf;
    }
    // Meta header
    std::uint64_t meta[] = {
        layout->currInf, layout->currHf, layout->segLen[0], layout->segLen[1], layout->segLen[2],
    };
    if (auto ec = write(p4::TAB_PATH_META, "set_path_meta", meta, s.hwMeta); ec)
        return ec;
    s.hwMeta = true;
    return ScitraError::Ok;
}

///////////
// Flows //
///////////

static std::array<std::uint64_t, 7> flowKey(const HwFlowKey& key)
{
    return {key.isd, key.asn, key.dstIs4, key.isTcp, key.host, key.dport, key.sport};
}

std::error_code Pipeline::writeFlow(
    const HwFlowKey& key, std::uint32_t slot, std::size_t pathBytes, std::uint16_t mps,
    bool update)
{
    auto keys = flowKey(key);
    std::error_code ec;
    if (slot == 0) {
        std::uint64_t params[] = {mps};
        if (update)
            ec = dp.tableUpdate(ET, p4::TAB_FLOW, keys, "set_empty_path", params);
        else
            ec = dp.tableInsert(ET, p4::TAB_FLOW, keys, "set_empty_path", params);
    } else {
        auto nh = slotNextHop(slot);
        if (!nh) return ScitraError::InvalidArgument;
        if (pathBytes % 4 != 0 || pathBytes / 4 > 255) return ScitraError::InvalidArgument;
        std::uint64_t params[] = {slot, *nh, pathBytes / 4, mps};
        if (update)
            ec = dp.tableUpdate(ET, p4::TAB_FLOW, keys, "set_path", params);
        else
            ec = dp.tableInsert(ET, p4::TAB_FLOW, keys, "set_path", params);
    }
    return ec;
}

std::error_code Pipeline::insertFlow(
    const HwFlowKey& key, std::uint32_t slot, std::size_t pathBytes, std::uint16_t mps)
{
    if (flows.contains(key)) return ScitraError::KeyCollision;
    if (flows.size() >= flowTableSize) return ScitraError::TableFull;
    if (auto ec = writeFlow(key, slot, pathBytes, mps, false); ec) return ec;
    flows.emplace(key, FlowEntry{slot});
    return ScitraError::Ok;
}

std::error_code Pipeline::updateFlow(
    const HwFlowKey& key, std::uint32_t slot, std::size_t pathBytes, std::uint16_t mps)
{
    auto i = flows.find(key);
    if (i == flows.end()) return ScitraError::InvalidArgument;
    if (auto ec = writeFlow(key, slot, pathBytes, mps, true); ec) return ec;
    i->second.slot = slot;
    return ScitraError::Ok;
}

std::error_code Pipeline::deleteFlow(const HwFlowKey& key)
{
    auto i = flows.find(key);
    if (i == flows.end()) return ScitraError::InvalidArgument;
    flows.erase(i);
    auto keys = flowKey(key);
    return dp.tableDelete(ET, p4::TAB_FLOW, keys);
}

///////////////////
// Dynamic Ports //
///////////////////

Maybe<std::uint32_t> Pipeline::acquireDynamicPort(const IPEndpoint& remote, std::uint16_t localPort)
{
    if (!remote.host().is4()) return Error(ScitraError::ProtocolNotSupported);
    DynamicKey key = {remote.host().getIPv4(), remote.port(), localPort};
    if (auto i = dynamic.find(key); i != dynamic.end()) {
        ++i->second.refs;
        return i->second.index;
    }
    if (freeDynamic.empty()) return Error(ScitraError::TableFull);
    auto index = freeDynamic.back();

    // Key: (ipv4.src, udp.src, udp.dst)
    std::uint64_t keys[] = {key.remoteIP, key.remotePort, key.localPort};
    std::uint64_t params[] = {index};
    auto ec = dp.tableInsert(IC, p4::TAB_DYNAMIC_PORTS_IPV4, keys, "dynamic_ipv4_is_scion", params);
    if (ec) return Error(ec);

    freeDynamic.pop_back();
    dynamic.emplace(key, DynamicEntry{index, 1});
    dynamicByIndex[index] = key;
    spdlog::debug("Dynamic port {}: {} -> {}", index, remote, localPort);
    return index;
}

void Pipeline::releaseDynamicPort(std::uint32_t index)
{
    if (index >= dynamicByIndex.size()) return;
    auto i = dynamic.find(dynamicByIndex[index]);
    if (i == dynamic.end() || i->second.index != index) {
        spdlog::error("Releasing unused dynamic port {}", index);
        return;
    }
    if (--i->second.refs == 0) {
        const auto& key = i->first;
        std::uint64_t keys[] = {key.remoteIP, key.remotePort, key.localPort};
        if (auto ec = dp.tableDelete(IC, p4::TAB_DYNAMIC_PORTS_IPV4, keys); ec) {
            spdlog::warn("Deleting dynamic port {} failed: {}", index, fmtError(ec));
        }
        dynamic.erase(i);
        freeDynamic.push_back(index);
        spdlog::debug("Dynamic port {} removed", index);
    }
}

//////////////
// Counters //
//////////////

std::error_code Pipeline::readCounters(
    P4Program prog, const char* name, std::span<std::uint64_t> out)
{
    return dp.counterReadRange(prog, name, 0, out);
}

std::error_code Pipeline::pollActivity(Activity& activity)
{
    // Path slot counters (32 bit, wrapping)
    activity.slotTotal.resize(p4::PATH_SLOTS);
    if (auto ec = readCounters(ET, p4::CNT_FLOW_HIT, activity.slotTotal); ec) return ec;
    activity.slotDelta.assign(p4::PATH_SLOTS, 0);
    if (lastSlotCounters.size() == p4::PATH_SLOTS) {
        for (std::uint32_t i = 0; i < p4::PATH_SLOTS; ++i) {
            activity.slotDelta[i] = (activity.slotTotal[i] - lastSlotCounters[i]) & 0xffff'ffffull;
        }
    }
    lastSlotCounters = activity.slotTotal;

    // Dynamic ingress hit flags
    activity.dynamicHit.assign(dynamicTableSize, false);
    if (!dynamic.empty()) {
        std::vector<std::uint64_t> hits(dynamicTableSize);
        if (auto ec = readCounters(IC, p4::CNT_DYNAMIC_IPV4_HIT, hits); ec) return ec;
        if (auto ec = dp.counterReset(IC, p4::CNT_DYNAMIC_IPV4_HIT); ec) return ec;
        for (std::uint32_t i = 0; i < dynamicTableSize; ++i)
            activity.dynamicHit[i] = hits[i] != 0;
    }
    return ScitraError::Ok;
}

GlobalCounters Pipeline::readGlobalCounters()
{
    GlobalCounters ctrs;
    auto read = [this] (P4Program prog, const char* name, std::span<std::uint64_t> out) {
        if (auto ec = readCounters(prog, name, out); ec) {
            spdlog::debug("Reading counter {} failed: {}", name, fmtError(ec));
        }
    };
    read(IC, p4::CNT_PACKETS, ctrs.classifier);
    read(IT, p4::CNT_IG_DROPPED, ctrs.igDropped);
    read(IT, p4::CNT_IG_TRANSLATED, ctrs.igTranslated);
    read(ET, p4::CNT_EG_DROPPED, ctrs.egDropped);
    read(ET, p4::CNT_TDEST, ctrs.egDest);
    return ctrs;
}

Occupancy Pipeline::occupancy() const
{
    Occupancy occ;
    occ.flows = (std::uint32_t)flows.size();
    occ.flowsMax = flowTableSize;
    occ.slots = (std::uint32_t)slotIndex.size();
    occ.slotsMax = p4::PATH_SLOTS - 1;
    occ.nextHops = (std::uint32_t)std::ranges::count_if(hops, [] (auto& h) { return h.refs > 0; });
    occ.nextHopsMax = p4::NEXT_HOPS;
    occ.dynamic = (std::uint32_t)dynamic.size();
    occ.dynamicMax = dynamicTableSize;
    return occ;
}
