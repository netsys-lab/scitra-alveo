// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/p4_target.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


static XilVitisNetP4ReturnType env_read32(
    XilVitisNetP4EnvIf* EnvIfPtr, XilVitisNetP4AddressType Address, uint32_t* ReadValuePtr)
{
    if (EnvIfPtr == NULL || ReadValuePtr == NULL)
        return XIL_VITIS_NET_P4_GENERAL_ERR_NULL_PARAM;
    if (EnvIfPtr->UserCtx == NULL)
        return XIL_VITIS_NET_P4_GENERAL_ERR_INTERNAL_ASSERTION;
    struct P4Target* target = (struct P4Target*)EnvIfPtr->UserCtx;
    *ReadValuePtr = device_read32(target->device, (uint32_t)(target->base_addr + Address));
    return XIL_VITIS_NET_P4_SUCCESS;
}

static XilVitisNetP4ReturnType env_write32(
    XilVitisNetP4EnvIf* EnvIfPtr, XilVitisNetP4AddressType Address, uint32_t WriteValue)
{
    if (EnvIfPtr == NULL)
        return XIL_VITIS_NET_P4_GENERAL_ERR_NULL_PARAM;
    if (EnvIfPtr->UserCtx == NULL)
        return XIL_VITIS_NET_P4_GENERAL_ERR_INTERNAL_ASSERTION;
    struct P4Target* target = (struct P4Target*)EnvIfPtr->UserCtx;
    device_write32(target->device, (uint32_t)(target->base_addr + Address), WriteValue);
    return XIL_VITIS_NET_P4_SUCCESS;
}

static XilVitisNetP4ReturnType env_log(XilVitisNetP4EnvIf* EnvIfPtr, const char* MessagePtr)
{
    if (EnvIfPtr == NULL || MessagePtr == NULL)
        return XIL_VITIS_NET_P4_GENERAL_ERR_NULL_PARAM;
    fprintf(stderr, "%s", MessagePtr);
    return XIL_VITIS_NET_P4_SUCCESS;
}

static void print_version(XilVitisNetP4TargetCtx* CtxPtr)
{
    XilVitisNetP4Version SwVersion;
    XilVitisNetP4Version IpVersion;
    XilVitisNetP4TargetBuildInfoCtx* BuildInfoCtxPtr;

    if (XilVitisNetP4TargetGetSwVersion(CtxPtr, &SwVersion) != XIL_VITIS_NET_P4_SUCCESS)
        return;
    if (XilVitisNetP4TargetGetBuildInfoDrv(CtxPtr, &BuildInfoCtxPtr) != XIL_VITIS_NET_P4_SUCCESS)
        return;
    if (XilVitisNetP4TargetBuildInfoGetIpVersion(BuildInfoCtxPtr, &IpVersion)
        != XIL_VITIS_NET_P4_SUCCESS)
        return;
    fprintf(stderr, "VitisNetP4 software version %d.%d, IP version %d.%d\n",
        SwVersion.Major, SwVersion.Minor, IpVersion.Major, IpVersion.Minor);
}

XilVitisNetP4ReturnType init_target(
    struct P4Target* target, struct Device* device,
    XilVitisNetP4AddressType base_addr,
    XilVitisNetP4TargetConfig* config)
{
    XilVitisNetP4ReturnType result;
    memset(target, 0, sizeof(struct P4Target));
    target->device = device;
    target->base_addr = base_addr;
    target->config = config;

    target->env.LogError = &env_log;
    target->env.LogInfo = &env_log;
    target->env.WordRead32 = &env_read32;
    target->env.WordWrite32 = &env_write32;
    target->env.UserCtx = target;

    result = XilVitisNetP4TargetInit(&target->context, &target->env, config);
    if (result != XIL_VITIS_NET_P4_SUCCESS) {
        fprintf(stderr, "Target initialization failed: %s\n",
            XilVitisNetP4ReturnTypeToString(result));
        if (result == XIL_VITIS_NET_P4_TARGET_ERR_INCOMPATIBLE_SW_HW)
            print_version(&target->context);
        memset(&target->context, 0, sizeof(target->context));
        exit_target(target);
        return result;
    }

    // Tables are initialized by the target driver
    target->tables = calloc(config->TableListSize, sizeof(target->tables[0]));
    if (!target->tables && config->TableListSize > 0) {
        exit_target(target);
        return XIL_VITIS_NET_P4_GENERAL_ERR_INTERNAL_ASSERTION;
    }
    for (uint32_t i = 0; i < config->TableListSize; ++i) {
        result = XilVitisNetP4TargetGetTableByName(&target->context,
            (char*)config->TableListPtr[i]->NameStringPtr, &target->tables[i]);
        if (result != XIL_VITIS_NET_P4_SUCCESS) {
            fprintf(stderr, "Table %s not found: %s\n",
                config->TableListPtr[i]->NameStringPtr, XilVitisNetP4ReturnTypeToString(result));
            exit_target(target);
            return result;
        }
        target->num_tables = i + 1;
    }

    target->counters = calloc(config->CounterListSize, sizeof(target->counters[0]));
    if (!target->counters && config->CounterListSize > 0) {
        exit_target(target);
        return XIL_VITIS_NET_P4_GENERAL_ERR_INTERNAL_ASSERTION;
    }
    for (uint32_t i = 0; i < config->CounterListSize; ++i) {
        result = XilVitisNetP4CounterInit(&target->counters[i], &target->env,
            &config->CounterListPtr[i]->Config);
        if (result != XIL_VITIS_NET_P4_SUCCESS) {
            fprintf(stderr, "Error initializing counter %s: %s\n",
                config->CounterListPtr[i]->NameStringPtr, XilVitisNetP4ReturnTypeToString(result));
            exit_target(target);
            return result;
        }
        target->counters_initialized = i + 1;
    }
    return XIL_VITIS_NET_P4_SUCCESS;
}

void exit_target(struct P4Target* target)
{
    if (target->counters) {
        for (uint32_t i = 0; i < target->counters_initialized; ++i)
            XilVitisNetP4CounterExit(&target->counters[i]);
        free(target->counters);
    }
    if (target->tables) free(target->tables);
    if (target->context.PrivateCtxPtr) {
        XilVitisNetP4ReturnType result = XilVitisNetP4TargetExit(&target->context);
        if (result != XIL_VITIS_NET_P4_SUCCESS)
            fprintf(stderr, "Target exit failed: %s\n", XilVitisNetP4ReturnTypeToString(result));
    }
    memset(target, 0, sizeof(struct P4Target));
}

int find_table(const struct P4Target* target, const char* name)
{
    if (!target->config) return -1;
    for (uint32_t i = 0; i < target->num_tables; ++i) {
        if (strcmp(target->config->TableListPtr[i]->NameStringPtr, name) == 0)
            return (int)i;
    }
    return -1;
}

int find_counter(const struct P4Target* target, const char* name)
{
    if (!target->config) return -1;
    for (uint32_t i = 0; i < target->counters_initialized; ++i) {
        if (strcmp(target->config->CounterListPtr[i]->NameStringPtr, name) == 0)
            return (int)i;
    }
    return -1;
}
