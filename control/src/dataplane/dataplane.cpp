// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/dataplane.hpp"


namespace {

struct DriverErrorCategory : public std::error_category
{
    const char* name() const noexcept override
    {
        return "driver";
    }

    std::string message(int code) const override
    {
        switch (static_cast<DriverError>(code)) {
            case DriverError::Ok:
                return "ok";
            case DriverError::AlreadyOpen:
                return "device already open";
            case DriverError::SysfileAccess:
                return "sysfile access error";
            case DriverError::NotInitialized:
                return "not initialized";
            case DriverError::TargetInitFailed:
                return "target IP initialization failed";
            case DriverError::NotFound:
                return "named entity not found";
            case DriverError::TooFewArguments:
                return "too few arguments";
            case DriverError::TooManyArguments:
                return "too many arguments";
            case DriverError::NotImplemented:
                return "not implemented";
            case DriverError::InternalError:
                return "internal error";
            case DriverError::DuplicateKey:
                return "duplicate key";
            case DriverError::KeyNotFound:
                return "key not found";
            case DriverError::TableFull:
                return "table full";
            case DriverError::OutOfRange:
                return "index out of range";
            default:
                return "unexpected error code";
        }
    }
};

const DriverErrorCategory driverErrorCategory;

} // namespace

const std::error_category& driver_error_category()
{
    return driverErrorCategory;
}

std::error_code make_error_code(DriverError code)
{
    return {static_cast<int>(code), driverErrorCategory};
}

const char* toString(P4Program prog)
{
    switch (prog) {
    case P4_PROG_IG_CLASSIFIER:
        return "Ingress Classifier";
    case P4_PROG_IG_TRANSLATOR:
        return "Ingress Translator";
    case P4_PROG_EG_TRANSLATOR:
        return "Egress Translator";
    default:
        return "invalid";
    }
}
