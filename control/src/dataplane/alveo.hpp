// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "dataplane/dataplane.hpp"

#include <memory>


class AlveoImp;

/// \brief Connection to the SCION-IP translator pipeline on the Alveo device
/// through the Vitis Networking P4 driver.
class Alveo : public Dataplane
{
private:
    std::unique_ptr<AlveoImp> imp;

public:
    Alveo();
    ~Alveo() override;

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
