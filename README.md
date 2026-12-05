SCION-IP Translation in OpenNIC Shell with Vitis P4
===================================================

This repository contains the P4 code and Vivado design files for an instance of [Open NIC shell](1)
that offloads SCION-IP translation and checksum calculation from [Scitra-TUN](4), and the control
program (`control/`) that configures the P4 tables, translates the first packet of each flow in
software, and installs flows and SCION paths in the NIC.

Dependencies for building;
* Vivado 2023.1
* Vitis Networking P4 (SDNet P4)
* Ultrascale+ CMAC license (free)
* `hcam_base` and `hcam_advanced` licenses

Evaluation licenses for the AMD/Xilinx IP cores are sufficient.

Dependencies of the behavioral tests:
* [SCION Layers for Scapy](5) (License: GPL-2.0) (included as submodule)
  * [Scapy](6) (License: GPL-2.0)

Required Ubuntu packages:
* python3.12 -- install from deadsnakes PPA on Ubuntu 22.04
* python3.12-venv
* m4 -- macro processing language
* Building the control program has additional dependencies, see below.

Tested on Ubuntu 22.04, may work on Ubuntu 24.04, but the drivers do not build on Ubuntu 26.04.

### Repo Structure ###

* `control` Control program (scitra-alveo) for the P4 data plane
* `open-nic-driver` Modified OpenNIC driver that advertises checksum offload capability to the kernel
* `open-nic-shell` OpenNIC shell with the Scitra plugin (`plugin/scion_p4`) for the Alveo U55C
* `p4` P4 code and behavioral model tests
* `python` Supporting Python modules
* `scripts` Helper scripts for hardware testing

### Building ###

The Makefile in the repository root drives all build steps:

| Target              | Description |
|---------------------|-------------|
| `make p4-sources`   | Generate the P4 amalgamation files in `p4/build` and copy them to `open-nic-shell/plugin/scion_p4` (needs only m4) |
| `make p4`           | Compile the P4 programs for the behavioral model (includes `p4-sources`) |
| `make sim`          | Run the behavioral model tests (includes `p4-sources`) |
| `make bitstream`    | Build the FPGA bitstream; also generates the Vitis Networking P4 driver sources (takes hours) |
| `make vitis-driver` | Build the Vitis Networking P4 driver from the Vivado build and install it in `control/vitis-p4-driver` |
| `make control`      | Build the control program in `control/build` |
| `make control-test` | Run the unit tests of the control program |
| `make onic-driver`  | Build the OpenNIC kernel module `open-nic-driver/onic.ko` |
| `make`              | `p4-sources`, `control` and `onic-driver` |
| `make clean`        | Remove the build outputs of `p4`, `vitis-driver`, `control` and `onic-driver` (keeps the Vivado build, see `clean-bitstream`) |

A complete build from scratch is
```bash
make sim                 # optional
make bitstream
make vitis-driver
make control onic-driver
```

Targets that need the Xilinx tools source `${XILINX_HOME}/Vitis/2023.1/settings64.sh`
automatically, unless the Vitis environment has been sourced already. `XILINX_HOME` defaults to
`/opt/xilinx`, e.g., `make sim XILINX_HOME=/tools/Xilinx`. See `make help` for all targets and
variables.

### Behavioral P4 Tests with BMv2 for Vitis ###

The simulation tests use Python and Scapy. It's recommended to install everything in a virtual
environment.
```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install -e ./python/scapy-scion-int[extras] # make sure the submodule has been cloned
pip install psutil
```

The Xilinx P4 compiler and behavioral model are closed-source and require a license check.

Build the P4 amalgamation files and compile them for the behavioral model with `make p4`. Run the
behavioral model tests with `make sim`. `make sim` uses the virtual environment in `.venv` if it
exists and adds the `python` directory to PYTHONPATH.

To run the tests without the top-level Makefile, source the Vitis environment and set PYTHONPATH
manually:
```bash
source ${XILINX_HOME}/Vitis/2023.1/settings64.sh
export PYTHONPATH=$(pwd)/python
make -C p4 sim
```

### FPGA Bitstream ###

The design targets the Alveo U55C with one CMAC port and one physical function. The P4 programs
run in the 250 MHz user box of OpenNIC Shell as the plugin `open-nic-shell/plugin/scion_p4`.
Requirements are Vivado 2023.1 with Vitis Networking P4 and the licenses listed above.

The plugin contains copies of the P4 amalgamation files generated in `p4/build`. Only the copies
in the plugin are tracked in git. Commit them together with changes to `p4/scitra`. `make bitstream`
updates them (`make p4-sources`) and runs the OpenNIC Shell build script:
```bash
cd open-nic-shell/script
vivado -mode batch -source build.tcl -tclargs -board au55c \
       -num_cmac_port 1 -num_phys_func 1 \
       -user_plugin $(realpath ../plugin/scion_p4) \
       -impl 1 -post_impl 1 \
       -impl_strategy Performance_BalanceSLRs -rebuild 1
```
A full build takes 4-5 hours. `make bitstream` does not rerun the build if the plugin sources
have not changed; use `make -B bitstream` to force a rebuild and `make clean-bitstream` to delete
the Vivado build directory. The results end up in
`open-nic-shell/build/au55c/open_nic_shell/open_nic_shell.runs/impl_1/`:

* `open_nic_shell.bit`: bitstream for JTAG programming
* `open_nic_shell.mcs`: image for the configuration flash
* `open_nic_shell_timing_summary_routed.rpt`: check that WNS and WHS are >= 0

`-impl_strategy Performance_BalanceSLRs` is required. With the default strategy the design misses
timing: all four P4 blocks and the CMAC end up in SLR1, and the parser of the ingress translator
fails by about 70 ps. The `-impl_strategy` option is an addition to `build.tcl` in this repository.

#### Programming the Card ####

Program `open_nic_shell.mcs` into the configuration flash, then cold reboot the host (power off,
not just a warm reboot). A cold reboot is required because the PCIe BAR2 size differs from the
stock shell (8 MB instead of 4 MB), and the host only picks up the new BAR size on enumeration.
Use the modified driver in `open-nic-driver` (see below).

#### Design Overview ####

```
RX:  CMAC -> ingress classifier (P4) -> ingress checksum calculator
          -> ingress translator (P4) -> FIFO 0 -> arbiter -> QDMA C2H

TX:  QDMA H2C -> egress translator (P4) -> AXI-Stream switch
        M0 (forward):  -> egress checksum calculator -> egress checksum (P4) -> CMAC
        M1 (route back to host): -> FIFO 1 -> arbiter -> QDMA C2H
```

The checksum calculators compute the one's-complement sum of the payload, and the P4 blocks add the
pseudo header. Packets the P4 programs cannot translate are encapsulated in UDP (port 13666) and
returned to the host, where the control program handles them.

The control program accesses the P4 tables through PCIe BAR2. Box 0 (250 MHz) spans
`0x100000`-`0x4FFFFF`; the P4 blocks are at the following offsets relative to `0x100000`:

| Offset | Size | Block |
|---|---|---|
| `0x000000` | 512 KB | Egress translator (`vitis_net_p4_2`) |
| `0x080000` | 256 KB | Ingress classifier (`vitis_net_p4_0`) |
| `0x0C0000` | 128 KB | Ingress translator (`vitis_net_p4_1`) |
| `0x0E0000` | 4 KB | Unused (dummy slave) |

The egress checksum block (`vitis_net_p4_3`) has no tables. See
[open-nic-shell/plugin/scion_p4/README.md](./open-nic-shell/plugin/scion_p4/README.md) for the
plugin's files, the metadata layout of the P4 blocks and the changes to the stock shell.

#### Updating the P4 Code ####

1. Change the P4 code in `p4/scitra` and run `make sim`. This also updates the copies in
   `open-nic-shell/plugin/scion_p4` (`make p4-sources`).
2. If a metadata struct changed, update the slices in `open-nic-shell/plugin/scion_p4/p2p_250mhz.sv`
   (see the metadata layout in the plugin's README).
3. Rebuild with `make bitstream` and `make vitis-driver`, then rebuild the control program. If
   tables or counters changed, update `control/src/pipeline.hpp` and `control/src/pipeline.cpp`.

### Vitis Networking P4 Driver ###

Vitis Networking P4 generates a driver for each P4 block during the Vivado build. `make
vitis-driver` merges the drivers, compiles them, and installs the result in
`control/vitis-p4-driver`. The driver is proprietary and excluded from git. See
[control/vitis-p4-driver/README.md](./control/vitis-p4-driver/README.md) for the manual steps.

### Building the Kernel Module (Driver) for OpenNIC Shell ###

Build the kernel module with `make onic-driver` and load it with
`sudo insmod open-nic-driver/onic.ko`. See [open-nic-driver/README.md](./open-nic-driver/README.md)
for details.

### Control Program ###

The control program `scitra-alveo` in `control/` is a standalone CMake project. It uses
[SCION-CPP](3), which CMake downloads and builds along with the control program. SCION-CPP's
dependencies (Boost, gRPC, Protobuf, c-ares) and libcap and libsystemd are too old or missing on
Ubuntu 22.04. Install them with [vcpkg](https://vcpkg.io) through the manifest in
`control/vcpkg.json`: set `VCPKG_ROOT` to the vcpkg installation and use vcpkg's CMake toolchain
file, as shown below. The remaining dependencies come from Ubuntu packages:
`libmnl-dev libbsd-dev libncurses-dev pkg-config`. A recent compiler (GCC 14) and CMake (>= 3.28)
are required as well.

The generated Vitis Networking P4 driver must be built and placed in `control/vitis-p4-driver`
first (`make vitis-driver`, see above). Without the driver (`-DSCITRA_ALVEO_VITIS_DRIVER=OFF`), only
a mock data plane for testing is available. `make control` enables the driver if it has been
installed and disables it otherwise.

```bash
export VCPKG_ROOT=<vcpkg>
make control control-test
```
or, without the top-level Makefile,
```bash
cmake -S control -B control/build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build control/build
ctest --test-dir control/build
```
The Makefile passes the vcpkg toolchain file only when it first configures `control/build`. To
switch an existing build directory to vcpkg, delete it first.

The dependencies SCION-CPP, CLI11, spdlog, imtui and googletest are downloaded by CMake. To use
local copies, e.g., a SCION-CPP checkout with initialized submodules and the submodules in
`scion-cpp/deps`, set `FETCHCONTENT_SOURCE_DIR_<NAME>` (`SCION_CPP`, `CLI11`, `SPDLOG`, `IMTUI`,
`GOOGLETEST`). With the Makefile, pass them in `CMAKE_ARGS`, e.g.,
`CMAKE_ARGS="-DFETCHCONTENT_SOURCE_DIR_SCION_CPP=<scion-cpp>"`. The CMake cache keeps
`CMAKE_PREFIX_PATH` and `CMAKE_ARGS` for later builds.

Run the control program as root on the host with the Alveo card:
```bash
sudo ./control/build/scitra-alveo -a <public IPv4> \
    --sysfile /sys/bus/pci/devices/<BDF>/resource2 --tui
```
- `-a,--address` The IPv4 address of the OpenNIC interface in the AS-internal network.
- `--sysfile` The PCIe BAR of the OpenNIC shell.
- `-p,--ports` Comma-separated list of UDP ports at which incoming SCION packets are always
  accepted (for servers). Use `-s,--scmp` to accept SCMP at the end host port 30041.
- `--flow-timeout` Seconds without traffic after which a flow is removed from the NIC (default 120).
- `--no-host-config` By default, the control program assigns the SCION-mapped IPv6 address to the
  OpenNIC interface and adds a route for `fc00::/8` and neighbor entries so that the kernel sends
  packets for SCION hosts to the NIC. All changes are reverted on exit. With this option, this
  configuration has to be done manually.

See `scitra-alveo --help` for all options and `control/install/scitra-alveo.conf` for an example
configuration file. All capabilities except `CAP_NET_ADMIN` and `CAP_NET_RAW` are dropped after
startup.

`scitra-alveo-diag <sysfile>` prints the packet counters of the P4 programs (`-w N` to repeat every
N seconds, `-t` for table sizes, `-f` for path slot counters) without modifying the tables.

Limitations:
- Only IPv4 underlays are supported.
- Paths with more than 3 segments or 16 hop fields, and flows whose destination collides with
  another flow on the lower 32 bits of the host address, are translated in software.
- Flow activity is derived from per-path counters and ingress hit flags. Flows sharing a path whose
  return traffic is not observable, and flows with an empty path at static ports, may expire while
  active; they are reinstalled by the next packet.

## Acknowledgments and Disclaimer ##

This repository includes third-party code from the following sources:
* [AMD OpenNIC Shell](1) (License: Apache-2.0)
* [AMD OpenNIC Driver](2) (License: GPL-2.0)
* Barefoot Networks (License: Apache-2.0)
* [SCION-CPP](3) (License: MIT)

The P4 code, BMv2 tests, and Vitis P4 driver integration were contributed by Lars-Christian Schulz.

The System Verilog cores for checksum calculation, the AXI stream arbiter, OpenNIC shell
integration, and simulation results were contributed by Aneesh Pindalavalappil Sathyan.

Generative AI (Claude Opus 5.5) was used to assist with modifying the open-nic-shell driver and
control program which is based on original work by Lars-Christian Schulz on Scitra-TUN.

[1]: https://github.com/Xilinx/open-nic-shell
[2]: https://github.com/Xilinx/open-nic-driver
[3]: https://github.com/lschulz/scion-cpp/
[4]: https://github.com/lschulz/scion-cpp/tree/main/scitra
[5]: https://github.com/lschulz/scapy-scion-int
[6]: https://github.com/secdev/scapy
