// Copyright (c) 2024-2026 Lars-Christian Schulz
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#include "cli_args.hpp"
#include "control_plane.hpp"
#include "dataplane/mock_dataplane.hpp"
#include "service.hpp"
#if SCITRA_ALVEO_VITIS_DRIVER
#include "dataplane/alveo.hpp"
#endif

#include "scion/error_codes.hpp"

#include <CLI/CLI.hpp>
#include <spdlog/spdlog.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/stdout_sinks.h>

#include <bsd/libutil.h>
#include <sys/capability.h>

#include <iostream>
#include <memory>
#include <signal.h>
#include <system_error>
#include <vector>


extern const char* VERSION;

static std::unique_ptr<Arguments> parseCommandLine(int argc, char* argv[])
{
    static const std::array dataplaneMap = {
        std::make_pair("alveo", DataplaneType::Alveo),
        std::make_pair("mock", DataplaneType::Mock),
    };

    using LogLevel = std::pair<const char*, spdlog::level::level_enum>;
    static const std::array logLevelMap = {
        LogLevel{"trace", spdlog::level::trace},
        LogLevel{"debug", spdlog::level::debug},
        LogLevel{"info", spdlog::level::info},
        LogLevel{"warning", spdlog::level::warn},
        LogLevel{"error", spdlog::level::err},
        LogLevel{"critical", spdlog::level::critical}
    };

    auto args = std::make_unique<Arguments>();
    CLI::App app{"Control program of the Scitra-Alveo SCION-IP translator", "scitra-alveo"};

    app.add_option("-a,--address", args->publicAddress,
        "Public IPv4 address of the translator in the SCION-AS-internal network.")
        ->required();
    app.add_flag("--tui", args->tui, "Start with TUI");
    app.add_option("--policy", args->policy,
        "Path to a JSON file containing path policies");
    app.set_config("--config", "",
        "Configuration file containing command line options in ini or TOML syntax.");
    app.set_version_flag("-v,--version", std::format("Scitra-Alveo {}", VERSION));

    auto dp = app.add_option_group("Data Plane");
    dp->add_option("--sysfile", args->sysfile,
        "PCIe BAR of the Alveo card in sysfs, e.g., /sys/bus/pci/devices/0000:01:00.0/resource2");
    dp->add_option("--dataplane", args->dataplane,
        "Data plane implementation, either alveo or mock (default alveo). The mock data plane"
        " does not forward any packets and exists for testing only.")
        ->transform(CLI::CheckedTransformer(dataplaneMap));
    dp->add_option("-i,--interface", args->publicInterface,
        "Network interface of the Alveo card (OpenNIC). If not given, the interface is"
        " determined from the public IP address (-a,--address).");
    dp->add_option("--flow-timeout", args->flowTimeout,
        "Seconds without packets after which a flow is removed from the data plane"
        " (default 120)")
        ->check(CLI::Range(1u, 86400u));
    dp->add_option("--poll-interval", args->pollInterval,
        "Seconds between reading the activity counters of the data plane (default 5)")
        ->check(CLI::Range(1u, 3600u));
    dp->add_flag("--no-host-config", args->noHostConfig,
        "Do not add the SCION-mapped address, routes and neighbor entries to the host's network"
        " configuration.");

    auto tra = app.add_option_group("Translation");
    tra->add_flag("-s,--scmp", args->enableScmpDispatch,
        "Accept SCMP packets at the endhost/dispatcher port (30041/UDP)");
    tra->add_option("-p,--ports", args->ports,
        "UDP ports at which SCION packets are always accepted as comma-separated list."
        " Use for servers.")
        ->delimiter(',')->allow_extra_args(false);
    tra->add_option("-u,--underlay-mtu", args->underlayMtu,
        "The minimum link-layer underlay PMTU to any SCION router or host in the"
        " local AS. Setting this value causes scitra-alveo to ignore the AS-internal"
        " MTU learned from the SCION daemon.");

    auto sci = app.add_option_group("SCION");
    sci->add_option("-d,--sciond", args->sciond,
        "SCION daemon address (default \"127.0.0.1:30255\")")
        ->envname("SCION_DAEMON_ADDRESS");
    sci->add_option("--sciond-retry", args->sciondRetries,
        "Retry connecting to the SCION daemon up to N times if the initial connection attempt"
        " fails. (default 0)");
    sci->add_option("--sciond-delay", args->sciondDelay,
        "Milliseconds to wait between connection attempts to the SCION daemon. The default of zero"
        " sets a 200ms delay with exponential backoff. (default 0)");

    auto sys = app.add_option_group("System");
    sys->add_flag_function("--daemon", [](std::int64_t count) {
        if (count > 0) service::setRunningAsService();
    }, "Run as a systemd daemon.");
    sys->add_option("--pid", args->pidfile,
        "File to which scitra-alveo will write its PID. The file will be locked as long as"
        " scitra-alveo is running. Attempting to start a second instance of scitra-alveo with"
        " the same PID file will cause the second instance to exit immediately.");

    auto log = app.add_option_group("Log");
    log->add_option("-l,--log-level", args->logLevel,
        "Log level (default: warning)")->transform(CLI::CheckedTransformer(logLevelMap));
    log->add_option("--log-file", args->logFile,
        "Path to log file. Log is written to stderr if this option is not given.");

    try {
        app.parse(argc, argv);
        if (args->dataplane == DataplaneType::Alveo && args->sysfile.empty()) {
            throw CLI::RequiredError("--sysfile (needed for --dataplane alveo)");
        }
        return args;
    }
    catch (const CLI::ParseError& e) {
        std::exit(app.exit(e));
    }
}

class PidFile
{
private:
    struct PidFileDeleter {
        void operator()(pidfh* pfh) const {
            if (pfh) pidfile_remove(pfh);
        }
    };
    std::unique_ptr<pidfh, PidFileDeleter> pfh;

public:
    PidFile() : pfh(nullptr, PidFileDeleter()) {}

    PidFile(std::filesystem::path path)
        : pfh(nullptr, PidFileDeleter())
    {
        pid_t other = 0;
        pfh.reset(pidfile_open(path.c_str(), 0644, &other));
        if (!pfh) {
            if (errno == EEXIST) {
                throw std::runtime_error(std::format(
                    "already running with PID {}", other));
            }
            throw std::system_error(std::error_code(errno, std::system_category()));
        }
        if (pidfile_write(pfh.get())) {
            throw std::system_error(std::error_code(errno, std::system_category()));
        }
    }
};

static void blockSignals()
{
    sigset_t sigset;
    sigfillset(&sigset);
    sigdelset(&sigset, SIGWINCH);
    if (pthread_sigmask(SIG_BLOCK, &sigset, nullptr))
        throw std::system_error(errno, std::generic_category());
}

// Drop all effective, permitted and inheritable capabilites except for
// CAP_NET_ADMIN and CAP_NET_RAW.
//
// CAP_NET_ADMIN is required for maintaining host routes and neighbor entries
// and for restoring the network configuration on exit.
// CAP_NET_RAW is kept so the raw sockets can be reopened.
static int dropCapabilities() noexcept
{
    auto caps = cap_get_proc();
    if (caps == NULL) return -1;

    int nCaps = 0;
    cap_value_t setCaps[2] = {};
    for (auto c : {CAP_NET_ADMIN, CAP_NET_RAW}) {
        cap_flag_value_t cap = CAP_CLEAR;
        if (cap_get_flag(caps, c, CAP_PERMITTED, &cap) == -1) {
            cap_free(caps);
            return -1;
        }
        if (cap == CAP_SET) setCaps[nCaps++] = c;
    }

    if (cap_clear(caps) == -1) {
        cap_free(caps);
        return -1;
    }
    if (nCaps > 0) {
        if (cap_set_flag(caps, CAP_PERMITTED, nCaps, setCaps, CAP_SET) == -1) {
            cap_free(caps);
            return -1;
        }
        if (cap_set_flag(caps, CAP_EFFECTIVE, nCaps, setCaps, CAP_SET) == -1) {
            cap_free(caps);
            return -1;
        }
    }

    int res = cap_set_proc(caps);
    cap_free(caps);
    return res;
}

static std::unique_ptr<Dataplane> openDataplane(const Arguments& args)
{
    std::unique_ptr<Dataplane> dp;
    if (args.dataplane == DataplaneType::Mock) {
        spdlog::warn("Using mock data plane, no packets will be forwarded");
        dp = MockDataplane::createScitraPipeline();
    } else {
#if SCITRA_ALVEO_VITIS_DRIVER
        dp = std::make_unique<Alveo>();
#else
        throw std::runtime_error(
            "scitra-alveo was built without the Vitis Networking P4 driver."
            " Only --dataplane mock is available.");
#endif
    }
    if (auto ec = dp->initialize(args.sysfile); ec) {
        throw std::runtime_error(std::format(
            "Can't initialize data plane: {}", scion::fmtError(ec)));
    }
    return dp;
}

void uiLoop(ScitraAlveo& app);

int main(int argc, char* argv[])
{
    auto args = parseCommandLine(argc, argv);
    try {
        if (args->logFile.empty()) {
            if (args->tui)
                spdlog::set_default_logger(spdlog::stderr_logger_mt("log"));
            else
                spdlog::set_default_logger(spdlog::stderr_color_mt("log"));
        } else {
            spdlog::set_default_logger(spdlog::basic_logger_mt("log", args->logFile));
        }
        spdlog::set_pattern("[%Y-%m-%d %T.%e] [%t] [%^%l%$] %v");
        spdlog::set_level(args->logLevel);
        spdlog::flush_on(spdlog::level::debug);
    }
    catch (const spdlog::spdlog_ex& e) {
        std::cerr << "Log init failed: " << e.what() << std::endl;
    }

    PidFile pid;
    if (!args->pidfile.empty()) {
        try {
            pid = PidFile(args->pidfile);
        }
        catch (const std::exception& e) {
            spdlog::critical(std::format("Error creating/opening PID file: {}", e.what()));
            return EXIT_FAILURE;
        }
    }

    try {
        blockSignals();

        ScitraAlveo app(*args, openDataplane(*args));
        bool tui = args->tui;
        if (dropCapabilities())
            spdlog::error("Dropping capabilities failed");
        args.reset();

        app.run();
        service::setServiceStatus(service::Status::Running);
        if (tui) uiLoop(app);
        app.join();
        service::setServiceStatus(service::Status::Stopped);
    }
    catch (const std::exception& e) {
        spdlog::critical(e.what());
        std::cerr << e.what() << std::endl;
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
