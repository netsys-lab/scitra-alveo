// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/mock_dataplane.hpp"
#include "error_codes.hpp"
#include "pipeline.hpp"

#include "scion/path/path.hpp"

#include "gtest/gtest.h"
#include "utilities.hpp"

#include <cstdint>
#include <vector>

using std::byte;
using Key = MockDataplane::Key;

namespace {

constexpr auto IC = P4_PROG_IG_CLASSIFIER;
constexpr auto IT = P4_PROG_IG_TRANSLATOR;
constexpr auto ET = P4_PROG_EG_TRANSLATOR;

// Build a standard SCION path with the given segment lengths. `tag` is
// written into the first hop field to make otherwise identical paths
// distinct.
std::vector<byte> makeRawPath(unsigned seg0, unsigned seg1, unsigned seg2, std::uint16_t tag = 0)
{
    std::uint32_t meta = (seg0 << 12) | (seg1 << 6) | seg2;
    unsigned numInf = (seg0 > 0) + (seg1 > 0) + (seg2 > 0);
    unsigned numHf = seg0 + seg1 + seg2;
    std::vector<byte> raw(4 + 8 * numInf + 12 * numHf);
    for (int i = 0; i < 4; ++i) raw[i] = byte(meta >> (24 - 8 * i));
    // Fill info and hop fields with recognizable content
    for (std::size_t i = 4; i < raw.size(); ++i) raw[i] = byte(i);
    auto hf0 = 4 + 8 * numInf;
    raw[hf0 + 2] = byte(tag >> 8);
    raw[hf0 + 3] = byte(tag & 0xff);
    return raw;
}

scion::PathPtr makeTestPath(const std::vector<byte>& raw, const char* nh = "10.0.0.254:31002")
{
    using namespace scion;
    return makePath(
        IsdAsn(Isd(1), Asn(64496)),
        IsdAsn(Isd(2), Asn(64497)),
        hdr::PathType::SCION,
        Path::Expiry::clock::now() + std::chrono::hours(1),
        1472,
        unwrap(generic::IPEndpoint::Parse(nh)),
        raw);
}

std::uint64_t loadBE(std::span<const byte> bytes)
{
    std::uint64_t value = 0;
    for (auto b : bytes) value = (value << 8) | (std::uint64_t)b;
    return value;
}

HwFlowKey makeFlowKey(std::uint16_t sport)
{
    HwFlowKey key;
    key.isd = 2;
    key.asn = 64497;
    key.dstIs4 = true;
    key.isTcp = true;
    key.host = 0x0a000002;
    key.dport = 443;
    key.sport = sport;
    return key;
}

Key flowTableKey(const HwFlowKey& k)
{
    return {k.isd, k.asn, k.dstIs4, k.isTcp, k.host, k.dport, k.sport};
}

const auto MAC1 = MacAddress::FromUint64(0x02'00'00'00'00'01);
const auto MAC2 = MacAddress::FromUint64(0x02'00'00'00'00'02);

class PipelineTest : public testing::Test
{
protected:
    void SetUp() override
    {
        dp = MockDataplane::createScitraPipeline();
        ASSERT_FALSE(dp->initialize(""));
        pipeline = std::make_unique<Pipeline>(*dp);
        StaticConfig cfg;
        cfg.publicIP = unwrap(scion::generic::IPAddress::Parse("10.0.0.1"));
        cfg.staticPorts = {30041, 32000};
        auto ec = pipeline->initStatic(cfg);
        ASSERT_FALSE(ec) << scion::fmtError(ec);
    }

    std::unique_ptr<MockDataplane> dp;
    std::unique_ptr<Pipeline> pipeline;
};

} // namespace

TEST_F(PipelineTest, StaticEntries)
{
    auto local = dp->getEntries(IC, p4::TAB_LOCAL_ADDR_IPV4);
    ASSERT_EQ(local.size(), 1);
    EXPECT_EQ(local.begin()->first, Key{0x0a000001});

    auto ports = dp->getEntries(IC, p4::TAB_STATIC_PORTS_IPV4);
    ASSERT_EQ(ports.size(), 2);
    EXPECT_TRUE(ports.contains(Key{30041}));
    EXPECT_TRUE(ports.contains(Key{32000}));

    auto src = dp->getEntries(IT, p4::TAB_SOURCE_TRANSLATION_46);
    ASSERT_EQ(src.size(), 2);
    EXPECT_EQ(src.at(Key({0, 0})).action, "translateSource46BGP");
    EXPECT_EQ(src.at(Key({0, 2})).action, "translateSource46SCION");
    auto dst = dp->getEntries(IT, p4::TAB_DEST_TRANSLATION_46);
    ASSERT_EQ(dst.size(), 2);

    auto scmp = dp->getEntries(IT, p4::TAB_SCMP);
    EXPECT_EQ(scmp.size(), 4);
    for (std::uint64_t type : {1, 4, 128, 129})
        EXPECT_EQ(scmp.at(Key{type}).action, "scmpTranslate");

    auto icmp = dp->getEntries(ET, p4::TAB_ICMP);
    EXPECT_EQ(icmp.size(), 6);
    EXPECT_EQ(icmp.at(Key({0, 128})).action, "icmpTranslate");
    EXPECT_EQ(icmp.at(Key({0, 2})).action, "icmpToCPU");

    EXPECT_TRUE(dp->getEntries(ET, p4::TAB_FLOW).empty());
    EXPECT_TRUE(dp->getEntries(ET, p4::TAB_PATH_META).empty());

    // Re-initialization must succeed and not duplicate entries
    StaticConfig cfg;
    cfg.publicIP = unwrap(scion::generic::IPAddress::Parse("10.0.0.1"));
    ASSERT_FALSE(pipeline->initStatic(cfg));
    EXPECT_EQ(dp->getEntries(IC, p4::TAB_STATIC_PORTS_IPV4).size(), 0);
    EXPECT_EQ(dp->getEntries(IT, p4::TAB_SCMP).size(), 4);
}

TEST_F(PipelineTest, PathSlot)
{
    auto raw = makeRawPath(3, 2, 4);
    auto path = makeTestPath(raw);
    auto slot = pipeline->acquirePath(*path, MAC1);
    ASSERT_TRUE(slot.has_value()) << scion::fmtError(slot.error());
    EXPECT_EQ(*slot, 1); // slot 0 is reserved

    // Next hop
    auto nh = pipeline->slotNextHop(*slot);
    ASSERT_TRUE(nh.has_value());
    auto nhEntry = dp->getEntry(ET, p4::TAB_NEXT_HOP, Key{*nh});
    ASSERT_TRUE(nhEntry.has_value());
    EXPECT_EQ(nhEntry->action, "forward_to_br_v4");
    EXPECT_EQ(nhEntry->params, (std::vector<std::uint64_t>{
        MAC1.toUint64(), 0x0a000001, 0x0a0000fe, 31002}));

    // Meta
    auto meta = dp->getEntry(ET, p4::TAB_PATH_META, Key{*slot});
    ASSERT_TRUE(meta.has_value());
    EXPECT_EQ(meta->params, (std::vector<std::uint64_t>{0, 0, 3, 2, 4}));

    // Info fields
    for (unsigned i = 0; i < 3; ++i) {
        auto inf = dp->getEntry(ET, std::format("tab_inf_{}", i), Key{*slot});
        ASSERT_TRUE(inf.has_value());
        EXPECT_EQ(inf->action, std::format("set_inf_{}", i));
        EXPECT_EQ(inf->params, (std::vector<std::uint64_t>{
            loadBE(std::span(raw).subspan(4 + 8 * i, 8))}));
    }
    // Hop fields: upper 32 bits, lower 64 bits
    for (unsigned i = 0; i < 9; ++i) {
        auto hf = dp->getEntry(ET, std::format("tab_hf_{}", i), Key{*slot});
        ASSERT_TRUE(hf.has_value());
        auto offset = 4 + 24 + 12 * i;
        EXPECT_EQ(hf->params, (std::vector<std::uint64_t>{
            loadBE(std::span(raw).subspan(offset, 4)),
            loadBE(std::span(raw).subspan(offset + 4, 8))}));
    }
    EXPECT_FALSE(dp->getEntry(ET, "tab_hf_9", Key{*slot}).has_value());

    // Same path shares the slot
    auto slot2 = pipeline->acquirePath(*makeTestPath(raw), MAC1);
    ASSERT_TRUE(slot2.has_value());
    EXPECT_EQ(*slot2, *slot);
    EXPECT_EQ(pipeline->slotRefs(*slot), 2);
    EXPECT_EQ(pipeline->nextHop(*nh)->refs, 1);

    // Different path, same next hop
    auto slot3 = pipeline->acquirePath(*makeTestPath(makeRawPath(2, 0, 0)), MAC1);
    ASSERT_TRUE(slot3.has_value());
    EXPECT_EQ(*slot3, 2);
    EXPECT_EQ(pipeline->slotNextHop(*slot3), nh);
    EXPECT_EQ(pipeline->nextHop(*nh)->refs, 2);
    EXPECT_EQ(dp->getEntries(ET, p4::TAB_NEXT_HOP).size(), 1);

    // Same path, different next hop
    auto slot4 = pipeline->acquirePath(*makeTestPath(raw, "10.0.0.253:31002"), MAC2);
    ASSERT_TRUE(slot4.has_value());
    EXPECT_EQ(*slot4, 3);
    EXPECT_NE(pipeline->slotNextHop(*slot4), nh);
    EXPECT_EQ(dp->getEntries(ET, p4::TAB_NEXT_HOP).size(), 2);

    // Release
    pipeline->releasePath(*slot);
    EXPECT_EQ(pipeline->slotRefs(*slot), 1);
    pipeline->releasePath(*slot);
    EXPECT_EQ(pipeline->slotRefs(*slot), 0);
    EXPECT_EQ(pipeline->nextHop(*nh)->refs, 1);
    pipeline->releasePath(*slot3);
    EXPECT_FALSE(pipeline->nextHop(*nh).has_value());
    EXPECT_EQ(dp->getEntries(ET, p4::TAB_NEXT_HOP).size(), 1);
    pipeline->releasePath(*slot4);
    EXPECT_TRUE(dp->getEntries(ET, p4::TAB_NEXT_HOP).empty());
    EXPECT_EQ(pipeline->occupancy().slots, 0);
}

TEST_F(PipelineTest, NextHopMacUpdate)
{
    auto slot = pipeline->acquirePath(*makeTestPath(makeRawPath(2, 0, 0)), MAC1);
    ASSERT_TRUE(slot.has_value());
    auto nh = *pipeline->slotNextHop(*slot);
    ASSERT_FALSE(pipeline->updateNextHopMac(nh, MAC2));
    EXPECT_EQ(dp->getEntry(ET, p4::TAB_NEXT_HOP, Key{nh})->params.at(0), MAC2.toUint64());
    EXPECT_EQ(pipeline->nextHop(nh)->mac, MAC2);

    // Acquiring a path with a new MAC updates the next hop
    auto slot2 = pipeline->acquirePath(*makeTestPath(makeRawPath(3, 0, 0)), MAC1);
    ASSERT_TRUE(slot2.has_value());
    EXPECT_EQ(*pipeline->slotNextHop(*slot2), nh);
    EXPECT_EQ(dp->getEntry(ET, p4::TAB_NEXT_HOP, Key{nh})->params.at(0), MAC1.toUint64());
}

TEST_F(PipelineTest, PathTooLong)
{
    auto path = makeTestPath(makeRawPath(6, 6, 6));
    EXPECT_FALSE(pathFitsDataplane(*path));
    auto slot = pipeline->acquirePath(*path, MAC1);
    ASSERT_FALSE(slot.has_value());
    EXPECT_EQ(slot.error(), ScitraError::PathTooLong);
    EXPECT_TRUE(dp->getEntries(ET, p4::TAB_NEXT_HOP).empty());

    EXPECT_TRUE(pathFitsDataplane(*makeTestPath(makeRawPath(6, 6, 4))));
    EXPECT_TRUE(pathFitsDataplane(*scion::makeEmptyPath(scion::IsdAsn(scion::Isd(1), scion::Asn(1)))));
}

TEST_F(PipelineTest, SlotReuseRemovesStaleFields)
{
    // Long path in slot 1
    auto slot = pipeline->acquirePath(*makeTestPath(makeRawPath(3, 2, 4)), MAC1);
    ASSERT_EQ(*slot, 1);
    // Fill all other slots
    for (std::uint16_t i = 2; i < p4::PATH_SLOTS; ++i) {
        auto s = pipeline->acquirePath(*makeTestPath(makeRawPath(1, 0, 0, i)), MAC1);
        ASSERT_TRUE(s.has_value()) << i;
        ASSERT_EQ(*s, i);
    }
    auto full = pipeline->acquirePath(*makeTestPath(makeRawPath(1, 0, 0, 0xffff)), MAC1);
    ASSERT_FALSE(full.has_value());
    EXPECT_EQ(full.error(), ScitraError::TableFull);

    // Reuse slot 1 for a short path
    pipeline->releasePath(1);
    auto raw = makeRawPath(2, 0, 0, 0xffff);
    auto reused = pipeline->acquirePath(*makeTestPath(raw), MAC1);
    ASSERT_TRUE(reused.has_value());
    EXPECT_EQ(*reused, 1);
    EXPECT_EQ(dp->getEntry(ET, p4::TAB_PATH_META, Key{1})->params,
        (std::vector<std::uint64_t>{0, 0, 2, 0, 0}));
    EXPECT_TRUE(dp->getEntry(ET, "tab_inf_0", Key{1}).has_value());
    EXPECT_FALSE(dp->getEntry(ET, "tab_inf_1", Key{1}).has_value());
    EXPECT_FALSE(dp->getEntry(ET, "tab_inf_2", Key{1}).has_value());
    EXPECT_EQ(dp->getEntry(ET, "tab_hf_1", Key{1})->params.at(1),
        loadBE(std::span(raw).subspan(4 + 8 + 12 + 4, 8)));
    for (unsigned i = 2; i < 9; ++i)
        EXPECT_FALSE(dp->getEntry(ET, std::format("tab_hf_{}", i), Key{1}).has_value()) << i;
}

TEST_F(PipelineTest, Flows)
{
    auto raw = makeRawPath(3, 2, 4);
    auto slot = *pipeline->acquirePath(*makeTestPath(raw), MAC1);
    auto nh = *pipeline->slotNextHop(slot);

    auto key = makeFlowKey(40000);
    ASSERT_FALSE(pipeline->insertFlow(key, slot, raw.size(), 1300));
    auto entry = dp->getEntry(ET, p4::TAB_FLOW, flowTableKey(key));
    ASSERT_TRUE(entry.has_value());
    EXPECT_EQ(entry->action, "set_path");
    EXPECT_EQ(entry->params, (std::vector<std::uint64_t>{slot, nh, raw.size() / 4, 1300}));
    EXPECT_TRUE(pipeline->hasFlow(key));

    // Collision
    EXPECT_EQ(pipeline->insertFlow(key, slot, raw.size(), 1300), ScitraError::KeyCollision);

    // Change to empty path
    ASSERT_FALSE(pipeline->updateFlow(key, 0, 0, 1400));
    entry = dp->getEntry(ET, p4::TAB_FLOW, flowTableKey(key));
    EXPECT_EQ(entry->action, "set_empty_path");
    EXPECT_EQ(entry->params, (std::vector<std::uint64_t>{1400}));

    // Remove
    ASSERT_FALSE(pipeline->deleteFlow(key));
    EXPECT_FALSE(pipeline->hasFlow(key));
    EXPECT_TRUE(dp->getEntries(ET, p4::TAB_FLOW).empty());
    EXPECT_TRUE(pipeline->deleteFlow(key));

    // Slot without next hop
    EXPECT_TRUE(pipeline->insertFlow(makeFlowKey(1), 100, raw.size(), 1300));
}

TEST_F(PipelineTest, DynamicPorts)
{
    auto remote = unwrap(scion::generic::IPEndpoint::Parse("10.0.0.254:31002"));
    auto i1 = pipeline->acquireDynamicPort(remote, 40000);
    ASSERT_TRUE(i1.has_value());
    auto i2 = pipeline->acquireDynamicPort(remote, 40000);
    ASSERT_TRUE(i2.has_value());
    EXPECT_EQ(*i1, *i2);
    auto i3 = pipeline->acquireDynamicPort(remote, 40001);
    ASSERT_TRUE(i3.has_value());
    EXPECT_NE(*i1, *i3);

    auto entries = dp->getEntries(IC, p4::TAB_DYNAMIC_PORTS_IPV4);
    ASSERT_EQ(entries.size(), 2);
    auto& e = entries.at(Key({0x0a0000fe, 31002, 40000}));
    EXPECT_EQ(e.action, "dynamic_ipv4_is_scion");
    EXPECT_EQ(e.params, (std::vector<std::uint64_t>{*i1}));

    pipeline->releaseDynamicPort(*i1);
    EXPECT_EQ(dp->getEntries(IC, p4::TAB_DYNAMIC_PORTS_IPV4).size(), 2);
    pipeline->releaseDynamicPort(*i1);
    EXPECT_EQ(dp->getEntries(IC, p4::TAB_DYNAMIC_PORTS_IPV4).size(), 1);
    pipeline->releaseDynamicPort(*i3);
    EXPECT_TRUE(dp->getEntries(IC, p4::TAB_DYNAMIC_PORTS_IPV4).empty());
}

TEST_F(PipelineTest, Activity)
{
    auto remote = unwrap(scion::generic::IPEndpoint::Parse("10.0.0.254:31002"));
    auto dyn = *pipeline->acquireDynamicPort(remote, 40000);

    Activity act;
    ASSERT_FALSE(pipeline->pollActivity(act));
    EXPECT_EQ(act.slotDelta.at(5), 0);
    EXPECT_FALSE(act.dynamicHit.at(dyn));

    dp->setCounter(ET, p4::CNT_FLOW_HIT, 5, 100);
    dp->incCounter(IC, p4::CNT_DYNAMIC_IPV4_HIT, dyn);
    ASSERT_FALSE(pipeline->pollActivity(act));
    EXPECT_EQ(act.slotDelta.at(5), 100);
    EXPECT_EQ(act.slotTotal.at(5), 100);
    EXPECT_EQ(act.slotDelta.at(6), 0);
    EXPECT_TRUE(act.dynamicHit.at(dyn));

    // Hit flags are reset after reading
    ASSERT_FALSE(pipeline->pollActivity(act));
    EXPECT_EQ(act.slotDelta.at(5), 0);
    EXPECT_FALSE(act.dynamicHit.at(dyn));

    // 32-bit wrap around
    dp->setCounter(ET, p4::CNT_FLOW_HIT, 5, 0xffff'fff0);
    ASSERT_FALSE(pipeline->pollActivity(act));
    dp->setCounter(ET, p4::CNT_FLOW_HIT, 5, 0x10);
    ASSERT_FALSE(pipeline->pollActivity(act));
    EXPECT_EQ(act.slotDelta.at(5), 0x20);
}

TEST_F(PipelineTest, GlobalCounters)
{
    dp->setCounter(IC, p4::CNT_PACKETS, p4::IC_SCION_IPV4, 42);
    dp->setCounter(ET, p4::CNT_TDEST, p4::ET_TO_CPU, 7);
    auto ctrs = pipeline->readGlobalCounters();
    EXPECT_EQ(ctrs.classifier[p4::IC_SCION_IPV4], 42);
    EXPECT_EQ(ctrs.egDest[p4::ET_TO_CPU], 7);
    EXPECT_EQ(ctrs.egDest[p4::ET_TO_NET], 0);
}

TEST_F(PipelineTest, ClearDynamic)
{
    auto raw = makeRawPath(2, 0, 0);
    auto slot = *pipeline->acquirePath(*makeTestPath(raw), MAC1);
    ASSERT_FALSE(pipeline->insertFlow(makeFlowKey(1), slot, raw.size(), 1300));
    auto remote = unwrap(scion::generic::IPEndpoint::Parse("10.0.0.254:31002"));
    ASSERT_TRUE(pipeline->acquireDynamicPort(remote, 1).has_value());

    ASSERT_FALSE(pipeline->clearDynamic());
    EXPECT_TRUE(dp->getEntries(ET, p4::TAB_FLOW).empty());
    EXPECT_TRUE(dp->getEntries(ET, p4::TAB_NEXT_HOP).empty());
    EXPECT_TRUE(dp->getEntries(IC, p4::TAB_DYNAMIC_PORTS_IPV4).empty());
    EXPECT_EQ(pipeline->occupancy().flows, 0);
    EXPECT_EQ(pipeline->occupancy().slots, 0);
    EXPECT_EQ(pipeline->occupancy().dynamic, 0);
    // Static entries remain
    EXPECT_EQ(dp->getEntries(IC, p4::TAB_STATIC_PORTS_IPV4).size(), 2);
}
