// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Memory-mapped PCIe BAR of the OpenNIC device.
struct Device
{
    int sysfile;
    volatile uint8_t* base;
    size_t size;
};

/// Open the BAR resource file (e.g. /sys/bus/pci/devices/<dev>/resource2) and
/// map it into memory. Returns 0 on success, otherwise a negative errno value.
int device_open(struct Device* dev, const char* sys_file);

void device_close(struct Device* dev);

/// Read a 32-bit register. Returns 0xffffffff if the address is out of range.
uint32_t device_read32(struct Device* dev, uint32_t address);

/// Write a 32-bit register. Writes to out of range addresses are ignored.
void device_write32(struct Device* dev, uint32_t address, uint32_t data);

#ifdef __cplusplus
}
#endif
