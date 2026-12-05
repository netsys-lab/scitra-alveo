// SPDX-License-Identifier: AGPL-3.0-or-later

// Diagnostic tool for the Scitra-Alveo data plane. Reads the counters and
// table sizes of the P4 programs without modifying any table entries, so it
// can be used while the control program is running.

#include "dataplane/dataplane.hpp"
#include "dataplane/mock_dataplane.hpp"
#include "pipeline.hpp"
#if SCITRA_ALVEO_VITIS_DRIVER
#include "dataplane/alveo.hpp"
#endif

#include "scion/error_codes.hpp"

#include <CLI/CLI.hpp>
#include <spdlog/spdlog.h>
#include <spdlog/sinks/stdout_color_sinks.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <format>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>


extern const char* VERSION;

namespace {

struct Options
{
    std::string sysfile;
    bool mock = false;
    bool tables = false;
    bool flowHits = false;
    bool reset = false;
    unsigned watch = 0;
};

struct NamedCounters
{
    P4Program prog;
    const char* counter;
    std::vector<const char*> names;
};

const std::array<NamedCounters, 5> GLOBAL_COUNTERS = {
    NamedCounters{P4_PROG_IG_CLASSIFIER, p4::CNT_PACKETS, {
        "dropped", "other", "total IPv4", "total IPv6", "SCION/IPv4", "SCION/IPv6"}},
    NamedCounters{P4_PROG_IG_TRANSLATOR, p4::CNT_IG_TRANSLATED, {
        "not translated", "to CPU", "SCMP", "UDP", "TCP"}},
    NamedCounters{P4_PROG_IG_TRANSLATOR, p4::CNT_IG_DROPPED, {
        "drop parser", "drop checksum", "drop src addr", "drop dst addr"}},
    NamedCounters{P4_PROG_EG_TRANSLATOR, p4::CNT_TDEST, {
        "to network", "to CPU"}},
    NamedCounters{P4_PROG_EG_TRANSLATOR, p4::CNT_EG_DROPPED, {
        "drop parser", "drop MTU exceeded"}},
};

struct TableRef
{
    P4Program prog;
    const char* name;
};

const std::array TABLES = {
    TableRef{P4_PROG_IG_CLASSIFIER, p4::TAB_LOCAL_ADDR_IPV4},
    TableRef{P4_PROG_IG_CLASSIFIER, p4::TAB_LOCAL_ADDR_IPV6},
    TableRef{P4_PROG_IG_CLASSIFIER, p4::TAB_STATIC_PORTS_IPV4},
    TableRef{P4_PROG_IG_CLASSIFIER, p4::TAB_STATIC_PORTS_IPV6},
    TableRef{P4_PROG_IG_CLASSIFIER, p4::TAB_DYNAMIC_PORTS_IPV4},
    TableRef{P4_PROG_IG_CLASSIFIER, p4::TAB_DYNAMIC_PORTS_IPV6},
    TableRef{P4_PROG_IG_TRANSLATOR, p4::TAB_DEST_IA},
    TableRef{P4_PROG_IG_TRANSLATOR, p4::TAB_SOURCE_TRANSLATION_46},
    TableRef{P4_PROG_IG_TRANSLATOR, p4::TAB_DEST_TRANSLATION_46},
    TableRef{P4_PROG_IG_TRANSLATOR, p4::TAB_SCMP},
    TableRef{P4_PROG_EG_TRANSLATOR, p4::TAB_SRC_ADDR},
    TableRef{P4_PROG_EG_TRANSLATOR, p4::TAB_DST_HOST},
    TableRef{P4_PROG_EG_TRANSLATOR, p4::TAB_ICMP},
    TableRef{P4_PROG_EG_TRANSLATOR, p4::TAB_FLOW},
    TableRef{P4_PROG_EG_TRANSLATOR, p4::TAB_NEXT_HOP},
    TableRef{P4_PROG_EG_TRANSLATOR, p4::TAB_PATH_META},
    TableRef{P4_PROG_EG_TRANSLATOR, "tab_inf_0"},
    TableRef{P4_PROG_EG_TRANSLATOR, "tab_hf_0"},
};

Options parseArgs(int argc, char* argv[])
{
    Options opts;
    CLI::App app{"Scitra-Alveo data plane diagnostics", "scitra-alveo-diag"};
    app.add_option("sysfile", opts.sysfile,
        "PCIe BAR of the Alveo card in sysfs, e.g., /sys/bus/pci/devices/0000:01:00.0/resource2");
    app.add_flag("--mock", opts.mock, "Use the mock data plane (for testing)");
    app.add_flag("-t,--tables", opts.tables, "Print table sizes");
    app.add_flag("-f,--flow-hits", opts.flowHits, "Print non-zero path slot counters");
    app.add_flag("--reset", opts.reset,
        "Reset all global counters after printing them. Does not reset the counters used"
        " for flow expiry.");
    app.add_option("-w,--watch", opts.watch,
        "Repeat every N seconds and print packet rates");
    app.set_version_flag("-v,--version", std::format("Scitra-Alveo {}", VERSION));
    try {
        app.parse(argc, argv);
        if (!opts.mock && opts.sysfile.empty())
            throw CLI::RequiredError("sysfile");
    }
    catch (const CLI::ParseError& e) {
        std::exit(app.exit(e));
    }
    return opts;
}

using Snapshot = std::vector<std::vector<std::uint64_t>>;

Snapshot readGlobal(Dataplane& dp)
{
    Snapshot snap;
    for (const auto& c : GLOBAL_COUNTERS) {
        std::vector<std::uint64_t> values(c.names.size());
        if (auto ec = dp.counterReadRange(c.prog, c.counter, 0, values); ec) {
            std::cerr << std::format("Reading {}.{} failed: {}\n",
                toString(c.prog), c.counter, scion::fmtError(ec));
        }
        snap.push_back(std::move(values));
    }
    return snap;
}

void printGlobal(const Snapshot& now, const Snapshot* before, float dt)
{
    for (std::size_t i = 0; i < GLOBAL_COUNTERS.size(); ++i) {
        const auto& c = GLOBAL_COUNTERS[i];
        std::cout << std::format("=== {} / {} ===\n", toString(c.prog), c.counter);
        for (std::size_t j = 0; j < c.names.size(); ++j) {
            std::cout << std::format("  {:<18} {:>16}", c.names[j], now[i][j]);
            if (before && dt > 0.0f) {
                auto delta = now[i][j] >= (*before)[i][j] ? now[i][j] - (*before)[i][j] : 0;
                std::cout << std::format("  {:>12.1f} pkt/s", (float)delta / dt);
            }
            std::cout << '\n';
        }
    }
}

void printTables(Dataplane& dp)
{
    std::cout << "=== Tables ===\n";
    for (const auto& t : TABLES) {
        auto size = dp.tableSize(t.prog, t.name);
        if (size)
            std::cout << std::format("  {:<16} {:<26} {:>6}\n", toString(t.prog), t.name, *size);
        else
            std::cout << std::format("  {:<16} {:<26} {}\n",
                toString(t.prog), t.name, scion::fmtError(size.error()));
    }
    std::cout << "=== Counters ===\n";
    for (auto prog : {P4_PROG_IG_CLASSIFIER, P4_PROG_IG_TRANSLATOR, P4_PROG_EG_TRANSLATOR}) {
        for (const auto& c : dp.listCounters(prog)) {
            std::cout << std::format("  {:<16} {:<26} {:>6} x {:>2} bit\n",
                toString(prog), c.name, c.count, c.width);
        }
    }
}

void printFlowHits(Dataplane& dp)
{
    std::vector<std::uint64_t> hits(p4::PATH_SLOTS);
    if (auto ec = dp.counterReadRange(P4_PROG_EG_TRANSLATOR, p4::CNT_FLOW_HIT, 0, hits); ec) {
        std::cerr << std::format("Reading {} failed: {}\n", p4::CNT_FLOW_HIT, scion::fmtError(ec));
        return;
    }
    std::cout << "=== Path slot counters (non-zero) ===\n";
    for (std::size_t i = 0; i < hits.size(); ++i) {
        if (hits[i]) std::cout << std::format("  slot {:>4} {:>12}\n", i, hits[i]);
    }
}

} // namespace

int main(int argc, char* argv[])
{
    auto opts = parseArgs(argc, argv);
    spdlog::set_default_logger(spdlog::stderr_color_mt("log"));
    spdlog::set_level(spdlog::level::warn);

    std::unique_ptr<Dataplane> dp;
    if (opts.mock) {
        dp = MockDataplane::createScitraPipeline();
    } else {
#if SCITRA_ALVEO_VITIS_DRIVER
        dp = std::make_unique<Alveo>();
#else
        std::cerr << "Built without the Vitis Networking P4 driver, only --mock is available\n";
        return EXIT_FAILURE;
#endif
    }
    if (auto ec = dp->initialize(opts.sysfile); ec) {
        std::cerr << std::format("Can't initialize data plane: {}\n", scion::fmtError(ec));
        return EXIT_FAILURE;
    }

    if (opts.tables) printTables(*dp);

    using namespace std::chrono;
    auto t0 = steady_clock::now();
    auto prev = readGlobal(*dp);
    printGlobal(prev, nullptr, 0.0f);
    if (opts.flowHits) printFlowHits(*dp);

    while (opts.watch > 0) {
        std::this_thread::sleep_for(seconds(opts.watch));
        auto t1 = steady_clock::now();
        auto now = readGlobal(*dp);
        std::cout << '\n';
        printGlobal(now, &prev, duration<float>(t1 - t0).count());
        if (opts.flowHits) printFlowHits(*dp);
        prev = std::move(now);
        t0 = t1;
    }

    if (opts.reset) {
        for (const auto& c : GLOBAL_COUNTERS) {
            if (auto ec = dp->counterReset(c.prog, c.counter); ec) {
                std::cerr << std::format("Resetting {} failed: {}\n", c.counter, scion::fmtError(ec));
            }
        }
    }

    dp->close();
    return EXIT_SUCCESS;
}
