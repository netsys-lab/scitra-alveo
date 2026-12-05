// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "scion/error_codes.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <system_error>
#include <vector>


enum class DriverError : int
{
    Ok = 0,
    AlreadyOpen,
    SysfileAccess,
    NotInitialized,
    TargetInitFailed,
    NotFound,
    TooFewArguments,
    TooManyArguments,
    NotImplemented,
    InternalError,
    DuplicateKey,
    KeyNotFound,
    TableFull,
    OutOfRange,
};

const std::error_category& driver_error_category();
std::error_code make_error_code(DriverError code);

namespace std {
template <> struct is_error_code_enum<DriverError> : true_type {};
}

/// \brief Error category of error codes returned by the Vitis Networking P4
/// driver.
const std::error_category& vitis_net_error_category();

/// \brief P4 programs (Vitis Net P4 instances) of Scitra-Alveo with tables or
/// counters accessible from the control plane. The egress checksum
/// post-processor has neither and is not listed.
enum P4Program
{
    P4_PROG_IG_CLASSIFIER = 0,
    P4_PROG_IG_TRANSLATOR = 1,
    P4_PROG_EG_TRANSLATOR = 2,
    P4_PROG_COUNT
};

const char* toString(P4Program prog);

/// \brief Description of a counter extern instance.
struct CounterInfo
{
    std::string name;
    std::uint32_t count; ///< Number of counters in the array
    std::uint32_t width; ///< Width of a counter in bits
};

/// \brief Abstract interface to the P4 data plane.
///
/// Table keys and action parameters are passed as arrays of 64-bit integers.
/// The number of integers and their meaning depends on the table and action.
/// Each key field/action parameter is represented by one integer if it is at
/// most 64 bits wide. Wider fields are split into chunks starting with the
/// most significant bits. All chunks except the first are 64 bits wide, the
/// first chunk holds the remaining (width % 64) bits, e.g., a 96-bit field is
/// passed as the upper 32 bits followed by the lower 64 bits.
class Dataplane
{
public:
    virtual ~Dataplane() = default;

    /// \brief Connect to the device and initialize the dataplane.
    /// \param sysfile Path to the device's PCIe BAR in /sys.
    virtual std::error_code initialize(const std::string& sysfile) = 0;

    /// \brief Release resources and close the device.
    virtual void close() = 0;

    /// \brief Read a 32-bit register of the device. Used for diagnostics.
    virtual scion::Maybe<std::uint32_t> readRegister(std::uint32_t address) = 0;

    /// \brief Returns the maximum number of entries in a table.
    virtual scion::Maybe<std::uint32_t> tableSize(P4Program prog, const char* name) = 0;

    /// \brief Insert an entry into an exact match table. Fails if an entry
    /// with the same key exists already.
    virtual std::error_code tableInsert(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys,
        const char* action,
        std::span<const std::uint64_t> params) = 0;

    /// \brief Update an existing entry in an exact match table.
    virtual std::error_code tableUpdate(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys,
        const char* action,
        std::span<const std::uint64_t> params) = 0;

    /// \brief Delete an entry from an exact match table.
    virtual std::error_code tableDelete(
        P4Program prog, const char* name,
        std::span<const std::uint64_t> keys) = 0;

    /// \brief Delete all entries from a table.
    virtual std::error_code tableReset(P4Program prog, const char* name) = 0;

    /// \brief List all counter externs of a program.
    virtual std::vector<CounterInfo> listCounters(P4Program prog) = 0;

    /// \brief Reset all counters of a counter extern to zero.
    virtual std::error_code counterReset(P4Program prog, const char* name) = 0;

    /// \brief Read a single packet or byte counter.
    virtual scion::Maybe<std::uint64_t> counterRead(
        P4Program prog, const char* name, std::uint32_t index) = 0;

    /// \brief Read `out.size()` consecutive counters starting at `first`.
    /// Unlike the bulk read of the Vitis driver, 1-bit counters are returned
    /// unpacked, one counter per element of `out`.
    virtual std::error_code counterReadRange(
        P4Program prog, const char* name, std::uint32_t first, std::span<std::uint64_t> out) = 0;
};
