// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/alveo.hpp"
#include "dataplane/vitis_format.hpp"

extern "C" {
#include "dataplane/device.h"
#include "dataplane/p4_target.h"
#include "vitis_net_p4/vitis_net_p4_0_defs.h"
#include "vitis_net_p4/vitis_net_p4_1_defs.h"
#include "vitis_net_p4/vitis_net_p4_2_defs.h"
#include "vitis_net_p4/vitisnetp4_common.h"
}

#include <spdlog/spdlog.h>

#include <array>
#include <cstring>
#include <vector>

using scion::Error;
using scion::Maybe;
using scion::propagateError;

// Base addresses of the Vitis P4 cores in the OpenNIC shell's address map.
static constexpr XilVitisNetP4AddressType BASE_ADDR_IG_CLASSIFIER = 0x180000;
static constexpr XilVitisNetP4AddressType BASE_ADDR_IG_TRANSLATOR = 0x1C0000;
static constexpr XilVitisNetP4AddressType BASE_ADDR_EG_TRANSLATOR = 0x100000;

////////////
// Errors //
////////////

namespace {

struct VitisNetErrorCategory : public std::error_category
{
    const char* name() const noexcept override
    {
        return "vitis_net_p4";
    }

    std::string message(int code) const override
    {
        return XilVitisNetP4ReturnTypeToString(static_cast<XilVitisNetP4ReturnType>(code));
    }

    std::error_condition default_error_condition(int code) const noexcept override
    {
        switch (static_cast<XilVitisNetP4ReturnType>(code)) {
        case XIL_VITIS_NET_P4_SUCCESS:
            return std::error_condition();
        default:
            return std::error_condition(code, *this);
        }
    }
};

const VitisNetErrorCategory vitisNetErrorCategory;

// Map driver errors with special meaning to DriverError.
std::error_code mapError(XilVitisNetP4ReturnType code)
{
    switch (code) {
    case XIL_VITIS_NET_P4_SUCCESS:
        return DriverError::Ok;
    case XIL_VITIS_NET_P4_CAM_ERR_DUPLICATE_FOUND:
        return DriverError::DuplicateKey;
    case XIL_VITIS_NET_P4_CAM_ERR_KEY_NOT_FOUND:
        return DriverError::KeyNotFound;
    case XIL_VITIS_NET_P4_CAM_ERR_FULL:
        return DriverError::TableFull;
    default:
        return {static_cast<int>(code), vitisNetErrorCategory};
    }
}

} // namespace

const std::error_category& vitis_net_error_category()
{
    return vitisNetErrorCategory;
}

//////////////
// AlveoImp //
//////////////

class AlveoImp
{
private:
    bool m_open = false;
    Device m_device = {};
    std::array<P4Target, P4_PROG_COUNT> m_targets = {};

    struct TableRef
    {
        XilVitisNetP4TableCtx* ctx;
        const XilVitisNetP4TableConfig* cfg;
    };

public:
    ~AlveoImp()
    {
        close();
    }

    std::error_code initialize(const std::string& sysfile)
    {
        if (m_open) return DriverError::AlreadyOpen;
        std::memset(m_targets.data(), 0, sizeof(m_targets));
        std::memset(&m_device, 0, sizeof(m_device));
        m_device.sysfile = -1;

        spdlog::info("Open device {}", sysfile);
        if (device_open(&m_device, sysfile.c_str())) {
            return DriverError::SysfileAccess;
        }
        spdlog::debug("Mapped {} bytes of device memory", m_device.size);

        struct TargetDesc {
            P4Program prog;
            XilVitisNetP4AddressType base;
            XilVitisNetP4TargetConfig* config;
        };
        const TargetDesc targets[] = {
            {P4_PROG_IG_CLASSIFIER, BASE_ADDR_IG_CLASSIFIER,
                &XilVitisNetP4TargetConfig_vitis_net_p4_0},
            {P4_PROG_IG_TRANSLATOR, BASE_ADDR_IG_TRANSLATOR,
                &XilVitisNetP4TargetConfig_vitis_net_p4_1},
            {P4_PROG_EG_TRANSLATOR, BASE_ADDR_EG_TRANSLATOR,
                &XilVitisNetP4TargetConfig_vitis_net_p4_2},
        };
        for (const auto& t : targets) {
            spdlog::info("Initialize {}", toString(t.prog));
            auto res = init_target(&m_targets[t.prog], &m_device, t.base, t.config);
            if (res != XIL_VITIS_NET_P4_SUCCESS) {
                spdlog::error("Initializing {} failed: {}",
                    toString(t.prog), XilVitisNetP4ReturnTypeToString(res));
                for (auto& target : m_targets) exit_target(&target);
                device_close(&m_device);
                return DriverError::TargetInitFailed;
            }
            m_targets[t.prog].prog_name = toString(t.prog);
        }

        m_open = true;
        return DriverError::Ok;
    }

    void close()
    {
        if (m_open) {
            for (auto& target : m_targets) exit_target(&target);
            device_close(&m_device);
            m_open = false;
        }
    }

    Maybe<std::uint32_t> readRegister(std::uint32_t address)
    {
        if (!m_open) return Error(DriverError::NotInitialized);
        if (address & 0x3 || address + 4 > m_device.size) return Error(DriverError::OutOfRange);
        return device_read32(&m_device, address);
    }

    Maybe<std::uint32_t> tableSize(P4Program prog, const char* name)
    {
        auto tab = getTable(prog, name);
        if (!tab) return propagateError(tab);
        return tab->cfg->CamConfig.NumEntries;
    }

    std::error_code tableInsert(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys,
        const char* action,
        std::span<const std::uint64_t> params)
    {
        auto tab = getTable(prog, name);
        if (!tab) return tab.error();
        std::uint32_t actionId = 0;
        auto key = formatKeyForTable(*tab, keys);
        if (!key) return key.error();
        auto resp = formatParamsForAction(*tab, action, params, actionId);
        if (!resp) return resp.error();
        return mapError(XilVitisNetP4TableInsert(tab->ctx,
            reinterpret_cast<std::uint8_t*>(key->data()), nullptr, 0, actionId,
            reinterpret_cast<std::uint8_t*>(resp->data())));
    }

    std::error_code tableUpdate(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys,
        const char* action,
        std::span<const std::uint64_t> params)
    {
        auto tab = getTable(prog, name);
        if (!tab) return tab.error();
        std::uint32_t actionId = 0;
        auto key = formatKeyForTable(*tab, keys);
        if (!key) return key.error();
        auto resp = formatParamsForAction(*tab, action, params, actionId);
        if (!resp) return resp.error();
        return mapError(XilVitisNetP4TableUpdate(tab->ctx,
            reinterpret_cast<std::uint8_t*>(key->data()), nullptr, actionId,
            reinterpret_cast<std::uint8_t*>(resp->data())));
    }

    std::error_code tableDelete(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys)
    {
        auto tab = getTable(prog, name);
        if (!tab) return tab.error();
        auto key = formatKeyForTable(*tab, keys);
        if (!key) return key.error();
        return mapError(XilVitisNetP4TableDelete(tab->ctx,
            reinterpret_cast<std::uint8_t*>(key->data()), nullptr));
    }

    std::error_code tableReset(P4Program prog, const char* name)
    {
        auto tab = getTable(prog, name);
        if (!tab) return tab.error();
        return mapError(XilVitisNetP4TableReset(tab->ctx));
    }

    std::vector<CounterInfo> listCounters(P4Program prog)
    {
        std::vector<CounterInfo> list;
        if (!m_open) return list;
        const auto& target = m_targets[prog];
        list.reserve(target.counters_initialized);
        for (std::uint32_t i = 0; i < target.counters_initialized; ++i) {
            const auto& cfg = *target.config->CounterListPtr[i];
            list.emplace_back(cfg.NameStringPtr, cfg.Config.NumCounters, cfg.Config.Width);
        }
        return list;
    }

    std::error_code counterReset(P4Program prog, const char* name)
    {
        auto ctr = getCounter(prog, name);
        if (!ctr) return ctr.error();
        return mapError(XilVitisNetP4CounterReset(*ctr));
    }

    Maybe<std::uint64_t> counterRead(P4Program prog, const char* name, std::uint32_t index)
    {
        auto ctr = getCounter(prog, name);
        if (!ctr) return propagateError(ctr);
        if (index >= (*ctr)->Config.NumCounters) return Error(DriverError::OutOfRange);
        if ((*ctr)->Config.CounterType == XIL_VITIS_NET_P4_COUNTER_FLAG) {
            std::uint8_t flag = 0;
            if (auto ec = mapError(XilVitisNetP4CounterFlagRead(*ctr, index, &flag)); ec)
                return Error(ec);
            return flag;
        }
        std::uint64_t value = 0;
        if (auto ec = mapError(XilVitisNetP4CounterSimpleRead(*ctr, index, &value)); ec)
            return Error(ec);
        return value;
    }

    std::error_code counterReadRange(
        P4Program prog, const char* name, std::uint32_t first, std::span<std::uint64_t> out)
    {
        auto ctr = getCounter(prog, name);
        if (!ctr) return ctr.error();
        const auto& cfg = (*ctr)->Config;
        if (out.empty()) return DriverError::Ok;
        if (first >= cfg.NumCounters || out.size() > cfg.NumCounters - first)
            return DriverError::OutOfRange;
        const auto n = (std::uint32_t)out.size();
        if (cfg.Width == 1) {
            // 1-bit counters are packed 64 per word (assuming LSB first).
            std::vector<std::uint64_t> packed((n + 63) / 64);
            if (auto ec = mapError(XilVitisNetP4CounterCollectRead(*ctr, first, n, packed.data())); ec)
                return ec;
            for (std::uint32_t i = 0; i < n; ++i)
                out[i] = (packed[i / 64] >> (i % 64)) & 1;
            return DriverError::Ok;
        } else {
            return mapError(XilVitisNetP4CounterCollectRead(*ctr, first, n, out.data()));
        }
    }

private:
    Maybe<TableRef> getTable(P4Program prog, const char* name)
    {
        if (!m_open) return Error(DriverError::NotInitialized);
        if (prog >= P4_PROG_COUNT) return Error(DriverError::NotFound);
        auto& target = m_targets[prog];
        int i = find_table(&target, name);
        if (i < 0) return Error(DriverError::NotFound);
        return TableRef{target.tables[i], &target.config->TableListPtr[i]->Config};
    }

    Maybe<XilVitisNetP4CounterCtx*> getCounter(P4Program prog, const char* name)
    {
        if (!m_open) return Error(DriverError::NotInitialized);
        if (prog >= P4_PROG_COUNT) return Error(DriverError::NotFound);
        auto& target = m_targets[prog];
        int i = find_counter(&target, name);
        if (i < 0) return Error(DriverError::NotFound);
        return &target.counters[i];
    }

    static Maybe<std::vector<std::byte>> formatKeyForTable(
        const TableRef& tab, std::span<const std::uint64_t> keys)
    {
        if (tab.cfg->Endian != XIL_VITIS_NET_P4_BIG_ENDIAN)
            return Error(DriverError::NotImplemented);
        return formatKey(tab.cfg->CamConfig.FormatStringPtr, tab.cfg->KeySizeBits, keys);
    }

    static Maybe<std::vector<std::byte>> formatParamsForAction(
        const TableRef& tab, const char* action, std::span<const std::uint64_t> params,
        std::uint32_t& actionId)
    {
        auto res = XilVitisNetP4TableGetActionId(tab.ctx, const_cast<char*>(action), &actionId);
        if (res != XIL_VITIS_NET_P4_SUCCESS) return Error(mapError(res));
        if (actionId >= tab.cfg->ActionListSize) return Error(DriverError::InternalError);
        const auto& act = *tab.cfg->ActionListPtr[actionId];
        std::vector<std::uint32_t> widths(act.ParamListSize);
        for (std::uint32_t i = 0; i < act.ParamListSize; ++i)
            widths[i] = act.ParamListPtr[i].Value;
        return formatActionParams(widths, params);
    }
};

/////////////////////
// Alveo Dataplane //
/////////////////////

Alveo::Alveo()
    : imp(std::make_unique<AlveoImp>())
{}

Alveo::~Alveo() = default;

std::error_code Alveo::initialize(const std::string& sysfile)
{
    return imp->initialize(sysfile);
}

void Alveo::close()
{
    imp->close();
}

Maybe<std::uint32_t> Alveo::readRegister(std::uint32_t address)
{
    return imp->readRegister(address);
}

Maybe<std::uint32_t> Alveo::tableSize(P4Program prog, const char* name)
{
    return imp->tableSize(prog, name);
}

std::error_code Alveo::tableInsert(
    P4Program prog, const char* name,
    std::span<const std::uint64_t> keys,
    const char* action,
    std::span<const std::uint64_t> params)
{
    return imp->tableInsert(prog, name, keys, action, params);
}

std::error_code Alveo::tableUpdate(
    P4Program prog, const char* name,
    std::span<const std::uint64_t> keys,
    const char* action,
    std::span<const std::uint64_t> params)
{
    return imp->tableUpdate(prog, name, keys, action, params);
}

std::error_code Alveo::tableDelete(
    P4Program prog, const char* name, std::span<const std::uint64_t> keys)
{
    return imp->tableDelete(prog, name, keys);
}

std::error_code Alveo::tableReset(P4Program prog, const char* name)
{
    return imp->tableReset(prog, name);
}

std::vector<CounterInfo> Alveo::listCounters(P4Program prog)
{
    return imp->listCounters(prog);
}

std::error_code Alveo::counterReset(P4Program prog, const char* name)
{
    return imp->counterReset(prog, name);
}

Maybe<std::uint64_t> Alveo::counterRead(P4Program prog, const char* name, std::uint32_t index)
{
    return imp->counterRead(prog, name, index);
}

std::error_code Alveo::counterReadRange(
    P4Program prog, const char* name, std::uint32_t first, std::span<std::uint64_t> out)
{
    return imp->counterReadRange(prog, name, first, out);
}
