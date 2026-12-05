// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/mock_dataplane.hpp"

#include <algorithm>

using scion::Error;
using scion::Maybe;


std::unique_ptr<MockDataplane> MockDataplane::createScitraPipeline()
{
    auto dp = std::make_unique<MockDataplane>();

    // Ingress Classifier
    const auto ic = P4_PROG_IG_CLASSIFIER;
    dp->declareTable(ic, "tab_local_addr_ipv4", 8);
    dp->declareTable(ic, "tab_local_addr_ipv6", 8);
    dp->declareTable(ic, "tab_static_ports_ipv4", 1024);
    dp->declareTable(ic, "tab_static_ports_ipv6", 1024);
    dp->declareTable(ic, "tab_dynamic_ports_ipv4", 8192);
    dp->declareTable(ic, "tab_dynamic_ports_ipv6", 8192);
    dp->declareCounter(ic, "cnt_dynamic_ipv4_hit", 8192, 1);
    dp->declareCounter(ic, "cnt_dynamic_ipv6_hit", 8192, 1);
    dp->declareCounter(ic, "cnt_packets", 6, 64);

    // Ingress Translator
    const auto it = P4_PROG_IG_TRANSLATOR;
    dp->declareTable(it, "tab_dest_ia", 8);
    dp->declareTable(it, "tab_source_translation_46", 2);
    dp->declareTable(it, "tab_dest_translation_46", 2);
    dp->declareTable(it, "tab_scmp", 256);
    dp->declareCounter(it, "cntDropped", 4, 64);
    dp->declareCounter(it, "cntTranslated", 5, 64);

    // Egress Translator
    const auto et = P4_PROG_EG_TRANSLATOR;
    dp->declareTable(et, "tab_src_addr", 8);
    dp->declareTable(et, "tab_dst_host", 128);
    dp->declareTable(et, "tab_icmp", 16);
    dp->declareTable(et, "tab_flow", 4096);
    dp->declareTable(et, "tab_next_hop", 16);
    dp->declareTable(et, "tab_path_meta", 1024);
    for (int i = 0; i < 3; ++i)
        dp->declareTable(et, "tab_inf_" + std::to_string(i), 1024);
    for (int i = 0; i < 16; ++i)
        dp->declareTable(et, "tab_hf_" + std::to_string(i), 1024);
    dp->declareCounter(et, "cnt_flow_hit", 4096, 32);
    dp->declareCounter(et, "cnt_dropped", 2, 64);
    dp->declareCounter(et, "cnt_tdest", 2, 64);

    return dp;
}

void MockDataplane::declareTable(P4Program prog, const std::string& name, std::uint32_t size)
{
    std::lock_guard lock(m_mutex);
    m_tables[prog][name] = Table{size, {}};
}

void MockDataplane::declareCounter(
    P4Program prog, const std::string& name, std::uint32_t count, std::uint32_t width)
{
    std::lock_guard lock(m_mutex);
    m_counters[prog][name] = Counter{width, std::vector<std::uint64_t>(count)};
}

std::map<MockDataplane::Key, MockDataplane::Entry> MockDataplane::getEntries(
    P4Program prog, const std::string& name) const
{
    std::lock_guard lock(m_mutex);
    auto i = m_tables[prog].find(name);
    if (i == m_tables[prog].end()) return {};
    return i->second.entries;
}

std::optional<MockDataplane::Entry> MockDataplane::getEntry(
    P4Program prog, const std::string& name, const Key& key) const
{
    std::lock_guard lock(m_mutex);
    auto i = m_tables[prog].find(name);
    if (i == m_tables[prog].end()) return std::nullopt;
    auto j = i->second.entries.find(key);
    if (j == i->second.entries.end()) return std::nullopt;
    return j->second;
}

void MockDataplane::setCounter(
    P4Program prog, const std::string& name, std::uint32_t index, std::uint64_t value)
{
    std::lock_guard lock(m_mutex);
    auto i = m_counters[prog].find(name);
    if (i != m_counters[prog].end() && index < i->second.values.size()) {
        if (i->second.width < 64) value &= (1ull << i->second.width) - 1;
        i->second.values[index] = value;
    }
}

void MockDataplane::incCounter(
    P4Program prog, const std::string& name, std::uint32_t index, std::uint64_t inc)
{
    std::lock_guard lock(m_mutex);
    auto i = m_counters[prog].find(name);
    if (i != m_counters[prog].end() && index < i->second.values.size()) {
        auto& v = i->second.values[index];
        if (i->second.width == 1) {
            v = 1; // flag
        } else {
            v += inc;
            if (i->second.width < 64) v &= (1ull << i->second.width) - 1;
        }
    }
}

std::uint64_t MockDataplane::writeOps() const
{
    std::lock_guard lock(m_mutex);
    return m_writeOps;
}

std::error_code MockDataplane::initialize(const std::string&)
{
    std::lock_guard lock(m_mutex);
    if (m_open) return DriverError::AlreadyOpen;
    m_open = true;
    return DriverError::Ok;
}

void MockDataplane::close()
{
    std::lock_guard lock(m_mutex);
    m_open = false;
}

Maybe<std::uint32_t> MockDataplane::readRegister(std::uint32_t)
{
    return 0;
}

Maybe<std::uint32_t> MockDataplane::tableSize(P4Program prog, const char* name)
{
    std::lock_guard lock(m_mutex);
    if (prog >= P4_PROG_COUNT) return Error(DriverError::NotFound);
    auto i = m_tables[prog].find(name);
    if (i == m_tables[prog].end()) return Error(DriverError::NotFound);
    return i->second.size;
}

std::error_code MockDataplane::tableInsert(
    P4Program prog, const char* name,
    std::span<const std::uint64_t> keys,
    const char* action,
    std::span<const std::uint64_t> params)
{
    std::lock_guard lock(m_mutex);
    if (!m_open) return DriverError::NotInitialized;
    if (prog >= P4_PROG_COUNT) return DriverError::NotFound;
    auto i = m_tables[prog].find(name);
    if (i == m_tables[prog].end()) return DriverError::NotFound;
    auto& tab = i->second;
    Key key(keys.begin(), keys.end());
    if (tab.entries.contains(key)) return DriverError::DuplicateKey;
    if (tab.entries.size() >= tab.size) return DriverError::TableFull;
    tab.entries.emplace(std::move(key), Entry{action, {params.begin(), params.end()}});
    ++m_writeOps;
    return DriverError::Ok;
}

std::error_code MockDataplane::tableUpdate(
    P4Program prog, const char* name,
    std::span<const std::uint64_t> keys,
    const char* action,
    std::span<const std::uint64_t> params)
{
    std::lock_guard lock(m_mutex);
    if (!m_open) return DriverError::NotInitialized;
    if (prog >= P4_PROG_COUNT) return DriverError::NotFound;
    auto i = m_tables[prog].find(name);
    if (i == m_tables[prog].end()) return DriverError::NotFound;
    auto j = i->second.entries.find(Key(keys.begin(), keys.end()));
    if (j == i->second.entries.end()) return DriverError::KeyNotFound;
    j->second = Entry{action, {params.begin(), params.end()}};
    ++m_writeOps;
    return DriverError::Ok;
}

std::error_code MockDataplane::tableDelete(
    P4Program prog, const char* name, std::span<const std::uint64_t> keys)
{
    std::lock_guard lock(m_mutex);
    if (!m_open) return DriverError::NotInitialized;
    if (prog >= P4_PROG_COUNT) return DriverError::NotFound;
    auto i = m_tables[prog].find(name);
    if (i == m_tables[prog].end()) return DriverError::NotFound;
    if (i->second.entries.erase(Key(keys.begin(), keys.end())) == 0)
        return DriverError::KeyNotFound;
    ++m_writeOps;
    return DriverError::Ok;
}

std::error_code MockDataplane::tableReset(P4Program prog, const char* name)
{
    std::lock_guard lock(m_mutex);
    if (!m_open) return DriverError::NotInitialized;
    if (prog >= P4_PROG_COUNT) return DriverError::NotFound;
    auto i = m_tables[prog].find(name);
    if (i == m_tables[prog].end()) return DriverError::NotFound;
    i->second.entries.clear();
    ++m_writeOps;
    return DriverError::Ok;
}

std::vector<CounterInfo> MockDataplane::listCounters(P4Program prog)
{
    std::lock_guard lock(m_mutex);
    std::vector<CounterInfo> list;
    if (prog >= P4_PROG_COUNT) return list;
    for (const auto& [name, ctr] : m_counters[prog])
        list.emplace_back(name, (std::uint32_t)ctr.values.size(), ctr.width);
    return list;
}

std::error_code MockDataplane::counterReset(P4Program prog, const char* name)
{
    std::lock_guard lock(m_mutex);
    if (!m_open) return DriverError::NotInitialized;
    if (prog >= P4_PROG_COUNT) return DriverError::NotFound;
    auto i = m_counters[prog].find(name);
    if (i == m_counters[prog].end()) return DriverError::NotFound;
    std::ranges::fill(i->second.values, 0);
    return DriverError::Ok;
}

Maybe<std::uint64_t> MockDataplane::counterRead(
    P4Program prog, const char* name, std::uint32_t index)
{
    std::lock_guard lock(m_mutex);
    if (!m_open) return Error(DriverError::NotInitialized);
    if (prog >= P4_PROG_COUNT) return Error(DriverError::NotFound);
    auto i = m_counters[prog].find(name);
    if (i == m_counters[prog].end()) return Error(DriverError::NotFound);
    if (index >= i->second.values.size()) return Error(DriverError::OutOfRange);
    return i->second.values[index];
}

std::error_code MockDataplane::counterReadRange(
    P4Program prog, const char* name, std::uint32_t first, std::span<std::uint64_t> out)
{
    std::lock_guard lock(m_mutex);
    if (!m_open) return DriverError::NotInitialized;
    if (prog >= P4_PROG_COUNT) return DriverError::NotFound;
    auto i = m_counters[prog].find(name);
    if (i == m_counters[prog].end()) return DriverError::NotFound;
    const auto& values = i->second.values;
    if (out.empty()) return DriverError::Ok;
    if (first >= values.size() || out.size() > values.size() - first)
        return DriverError::OutOfRange;
    std::copy_n(values.begin() + first, out.size(), out.begin());
    return DriverError::Ok;
}
