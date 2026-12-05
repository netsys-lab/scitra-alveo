// SPDX-License-Identifier: AGPL-3.0-or-later

#include "dataplane/device.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>


int device_open(struct Device* dev, const char* sys_file)
{
    memset(dev, 0, sizeof(*dev));
    dev->sysfile = open(sys_file, O_RDWR | O_SYNC);
    if (dev->sysfile < 0) {
        int err = errno;
        fprintf(stderr, "Error opening %s: %s\n", sys_file, strerror(err));
        return -err;
    }

    // The size of a PCI resource file is the size of the BAR.
    struct stat st;
    if (fstat(dev->sysfile, &st) < 0 || st.st_size <= 0) {
        int err = errno ? errno : EINVAL;
        fprintf(stderr, "Can't determine size of %s\n", sys_file);
        close(dev->sysfile);
        dev->sysfile = -1;
        return -err;
    }
    dev->size = (size_t)st.st_size;

    void* map = mmap(NULL, dev->size, PROT_READ | PROT_WRITE, MAP_SHARED, dev->sysfile, 0);
    if (map == MAP_FAILED) {
        int err = errno;
        fprintf(stderr, "Error mapping %s: %s\n", sys_file, strerror(err));
        close(dev->sysfile);
        dev->sysfile = -1;
        return -err;
    }
    dev->base = (volatile uint8_t*)map;
    return 0;
}

void device_close(struct Device* dev)
{
    if (dev->base) {
        munmap((void*)dev->base, dev->size);
        dev->base = NULL;
        dev->size = 0;
    }
    if (dev->sysfile >= 0) {
        close(dev->sysfile);
        dev->sysfile = -1;
    }
}

uint32_t device_read32(struct Device* dev, uint32_t address)
{
    if (!dev->base || (address & 0x3) || (size_t)address + 4 > dev->size) {
        fprintf(stderr, "Invalid register read at 0x%08x\n", address);
        return 0xffffffff;
    }
    return *(volatile uint32_t*)(dev->base + address);
}

void device_write32(struct Device* dev, uint32_t address, uint32_t data)
{
    if (!dev->base || (address & 0x3) || (size_t)address + 4 > dev->size) {
        fprintf(stderr, "Invalid register write at 0x%08x\n", address);
        return;
    }
    *(volatile uint32_t*)(dev->base + address) = data;
}
