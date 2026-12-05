// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "dataplane/dataplane.hpp"

#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>


/// \brief In-memory data plane for testing and dry runs.
///
/// Tables and counters must be declared before they can be used. Tables store
/// the raw key and parameter arrays without any formatting.
class MockDataplane : public Dataplane
{
public:
    struct Entry
    {
        std::string action;
        std::vector<std::uint64_t> params;
        bool operator==(const Entry&) const = default;
    };
    using Key = std::vector<std::uint64_t>;

    struct Table
    {
        std::uint32_t size = 0;
        std::map<Key, Entry> entries;
    };

    struct Counter
    {
        std::uint32_t width = 64;
        std::vector<std::uint64_t> values;
    };

private:
    mutable std::mutex m_mutex;
    bool m_open = false;
    std::map<std::string, Table> m_tables[P4_PROG_COUNT];
    std::map<std::string, Counter> m_counters[P4_PROG_COUNT];
    std::uint64_t m_writeOps = 0;

public:
    /// \brief Create a mock data plane with all tables and counters of the
    /// Scitra-Alveo P4 programs.
    static std::unique_ptr<MockDataplane> createScitraPipeline();

    void declareTable(P4Program prog, const std::string& name, std::uint32_t size);
    void declareCounter(P4Program prog, const std::string& name,
        std::uint32_t count, std::uint32_t width);

    /// \brief Get a copy of a table's contents.
    std::map<Key, Entry> getEntries(P4Program prog, const std::string& name) const;
    /// \brief Look up a single table entry.
    std::optional<Entry> getEntry(P4Program prog, const std::string& name, const Key& key) const;
    /// \brief Set a counter's value.
    void setCounter(P4Program prog, const std::string& name, std::uint32_t index, std::uint64_t value);
    /// \brief Add to a counter's value.
    void incCounter(P4Program prog, const std::string& name, std::uint32_t index, std::uint64_t inc = 1);
    /// \brief Number of table modifications performed so far.
    std::uint64_t writeOps() const;

    std::error_code initialize(const std::string& sysfile) override;
    void close() override;
    scion::Maybe<std::uint32_t> readRegister(std::uint32_t address) override;
    scion::Maybe<std::uint32_t> tableSize(P4Program prog, const char* name) override;
    std::error_code tableInsert(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys,
        const char* action,
        std::span<const std::uint64_t> params) override;
    std::error_code tableUpdate(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys,
        const char* action,
        std::span<const std::uint64_t> params) override;
    std::error_code tableDelete(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys) override;
    std::error_code tableReset(P4Program prog, const char* name) override;
    std::vector<CounterInfo> listCounters(P4Program prog) override;
    std::error_code counterReset(P4Program prog, const char* name) override;
    scion::Maybe<std::uint64_t> counterRead(
        P4Program prog, const char* name, std::uint32_t index) override;
    std::error_code counterReadRange(
        P4Program prog, const char* name, std::uint32_t first,
        std::span<std::uint64_t> out) override;
};
