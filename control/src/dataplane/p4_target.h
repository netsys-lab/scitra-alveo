// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "dataplane/device.h"
#include "vitis_net_p4/vitisnetp4_common.h"
#include "vitis_net_p4/vitisnetp4_target.h"

#ifdef __cplusplus
extern "C" {
#endif

/// One Vitis Net P4 instance in the FPGA.
struct P4Target
{
    const char* prog_name;
    struct Device* device;
    XilVitisNetP4AddressType base_addr;
    XilVitisNetP4TargetConfig* config;
    XilVitisNetP4TargetCtx context;
    // Table contexts owned by the target driver
    XilVitisNetP4TableCtx** tables;
    uint32_t num_tables;
    XilVitisNetP4CounterCtx* counters;
    uint32_t counters_initialized;
    // The driver stores a pointer to env, so it must live as long as the
    // target itself.
    XilVitisNetP4EnvIf env;
};

/// Initialize the target driver and all its table and counter drivers. On
/// failure, all partially initialized resources are released again.
XilVitisNetP4ReturnType init_target(
    struct P4Target* target, struct Device* device,
    XilVitisNetP4AddressType base_addr,
    XilVitisNetP4TargetConfig* config);

/// Release all resources of a target. Safe to call on a zero-initialized or
/// already released target.
void exit_target(struct P4Target* target);

/// Find a table by its control plane name. Returns the index of the table or
/// -1 if the table does not exist.
int find_table(const struct P4Target* target, const char* name);

/// Find a counter by its control plane name. Returns the index of the counter
/// or -1 if the counter does not exist.
int find_counter(const struct P4Target* target, const char* name);

#ifdef __cplusplus
}
#endif
