// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include "cli_args.hpp"
#include "cpu_port.hpp"
#include "dataplane/dataplane.hpp"
#include "flow.hpp"
#include "host_net.hpp"
#include "netlink.hpp"
#include "pipeline.hpp"
#include "raw_socket.hpp"
#include "scitra/packet.hpp"

#include "scion/daemon/co_client.hpp"
#include "scion/path/policy.hpp"
#include "scion/path/shared_cache.hpp"
#include "scion/scmp/path_mtu.hpp"

#include <boost/asio.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace asio = boost::asio;


/// \brief Snapshot of a flow for display purposes.
struct FlowInfo
{
    FlowID id;
    std::uint8_t tc = 0;
    HwState hwState = HwState::Pending;
    scion::PathPtr path;
    std::uint16_t mtu = 0;
    std::uint16_t mps = 0;
    std::uint32_t slot = 0;
    std::uint32_t slotRefs = 0;
    std::optional<std::uint32_t> nextHopIndex;
    std::optional<NextHopInfo> nextHop;
    scion::generic::IPEndpoint underlayNextHop;
    std::int32_t dynIndex = -1;
    bool ingressActive = false;
    std::uint64_t swPkts = 0;
    std::uint64_t swBytes = 0;
    std::uint64_t hwPkts = 0;
    std::chrono::steady_clock::time_point created;
    std::chrono::steady_clock::time_point lastActive;
};

/// \brief Packet counters of the control plane.
struct ControlCounters
{
    std::uint64_t cpuPackets = 0;   ///< Packets received from the data plane
    std::uint64_t newFlow = 0;      ///< Packets with reason EgressNewFlow
    std::uint64_t egressIcmp = 0;   ///< Packets with reason EgressIcmp
    std::uint64_t ingressScmp = 0;  ///< Packets with reason IngressScmp
    std::uint64_t invalid = 0;      ///< Packets that could not be parsed
    std::uint64_t sentNetwork = 0;  ///< Packets sent to the network
    std::uint64_t sentHost = 0;     ///< Packets returned to the host
    std::uint64_t dropped = 0;      ///< Packets dropped in the slow path
};

/// \brief Status of the data plane and control plane.
struct DataplaneStats
{
    std::chrono::steady_clock::time_point timestamp;
    GlobalCounters counters;
    Occupancy occupancy;
    ControlCounters control;
};

/// \brief Control program of the Scitra-Alveo SCION-IP translator.
class ScitraAlveo
{
public:
    ScitraAlveo(const Arguments& args, std::unique_ptr<Dataplane> dataplane);
    ScitraAlveo(const ScitraAlveo&) = delete;
    ScitraAlveo& operator=(const ScitraAlveo&) = delete;
    ~ScitraAlveo();

    /// \brief Start the worker threads.
    void run();

    /// \brief Signal all threads to stop.
    void stop();

    /// \brief Poll whether the translator is still running.
    bool running() const { return !shouldExit; }

    /// \brief Block and join with worker threads when done.
    void join();

    scion::ScIPAddress getHostAddress() const
    {
        return scion::ScIPAddress(localAS.isdAsn, publicIP);
    }
    scion::generic::IPAddress getMappedAddress() const { return mappedIP; }
    std::string_view getPublicIfaceName() const { return netDevice; }
    std::string_view getDataplaneName() const { return dataplaneName; }
    std::span<const std::uint16_t> getStaticPorts() const { return staticPorts; }
    std::chrono::seconds getFlowTimeout() const { return flowTimeout; }

    /// \brief Start refreshing paths to `dst` now. Returns immediately without
    /// blocking.
    void refreshPaths(scion::IsdAsn dst);

    /// \brief Returns all paths available to a flow taking the path policy into
    /// account.
    std::vector<scion::PathPtr> getPaths(const FlowID& flowid, std::uint8_t tc) const;

    /// \brief Override the path of a flow. The flow is reinstalled in the data
    /// plane asynchronously.
    void overrideFlowPath(const FlowID& flowid, scion::PathPtr path);

    /// \brief Remove a flow from the data plane. Asynchronous.
    void removeFlow(const FlowID& flowid);

    /// \brief Get a snapshot of all flows. Updated once per second.
    std::vector<FlowInfo> exportFlows() const;

    /// \brief Get the most recent data plane counters. Updated once per second.
    DataplaneStats getStats() const;

    /// \brief Load a path policy.
    std::error_code loadPathPolicy(const std::filesystem::path& path);

    /// \brief Reload the most recently loaded policy file.
    std::error_code reloadPathPolicy();

private:
    asio::awaitable<void> signalHandler();
    asio::awaitable<void> tick();
    asio::awaitable<void> receiveFromDataplane();

    void handleEgress(const CpuPacketInfo& info, std::span<const std::byte> l4);
    void handleIngressScmp(const CpuPacketInfo& info, std::span<const std::byte> data);

    // Flow management (worker thread only)
    void pollActivity(std::chrono::steady_clock::time_point now);
    void maintainFlows(std::chrono::steady_clock::time_point now);
    void refreshNextHops();
    std::error_code installFlow(Flow& flow);
    void uninstallFlow(Flow& flow);
    void eraseFlow(const FlowID& id);
    std::uint16_t computeMps(const Flow& flow) const;
    std::optional<MacAddress> resolveMac(const scion::generic::IPAddress& ip);
    void publishSnapshot();

    // Paths
    std::error_code beginPathQuery(scion::SharedPathCache& cache, scion::IsdAsn src, scion::IsdAsn dst);
    scion::Maybe<std::vector<scion::PathPtr>> getPathsForFlow(const FlowID& flowid, std::uint8_t tc);
    scion::Maybe<scion::PathPtr> selectPath(const FlowID& flowid, std::uint8_t tc);
    bool pathNeedsReplacement(const scion::PathPtr& path) const;
    void printStatus();

private:
    // IO context run by the worker thread. All data plane access and flow
    // management happens on this thread.
    asio::io_context ioCtx;
    std::vector<std::thread> threads;
    std::atomic<bool> shouldExit = true;
    asio::signal_set signals;
    asio::steady_timer eventTimer;

    // gRPC context for the connection to the SCION daemon
    agrpc::GrpcContext grpcIoCtx;
    asio::executor_work_guard<typename agrpc::GrpcContext::executor_type> grpcWorkGuard;
    scion::daemon::CoGrpcDaemonClient daemon;
    scion::daemon::AsInfo localAS;

    // Configuration
    const bool enableScmpDispatch;
    const bool hostConfig;
    const bool mockDataplane;
    const std::chrono::seconds flowTimeout;
    const std::chrono::seconds pollInterval;
    std::string dataplaneName;
    scion::generic::IPAddress publicIP;
    scion::generic::IPAddress mappedIP;
    std::string netDevice;
    unsigned int netDeviceIndex = 0;
    std::vector<std::uint16_t> staticPorts;
    // Largest SCION packet the data plane can handle
    std::uint16_t maxScionPacket = 0;

    // Data plane
    std::unique_ptr<Dataplane> dataplane;
    Pipeline pipeline;
    NetlinkRoute netlink;
    std::unique_ptr<HostNetwork> hostNet;
    CpuPort cpuPort;
    RawSocket raw4;
    RawSocket raw6;

    // Flows (worker thread only)
    std::unordered_map<FlowID, Flow> flows;
    std::map<scion::generic::IPAddress, std::uint32_t> hostRouteRefs;
    std::chrono::steady_clock::time_point lastPoll;
    std::chrono::steady_clock::time_point lastNextHopRefresh;
    ControlCounters ctrs;
    std::uint64_t appliedPolicyGeneration = 0;

    // Snapshots for the TUI
    mutable std::mutex snapshotMutex;
    std::vector<FlowInfo> flowSnapshot;
    DataplaneStats statsSnapshot;

    // Paths
    std::filesystem::path policyFile;
    std::atomic<std::shared_ptr<scion::path_policy::PolicySet>> pathPolicy;
    std::atomic<std::uint64_t> policyVersion = 0;
    std::unique_ptr<scion::SharedPathCache> pathCache;
    std::unique_ptr<scion::PathMtuDiscoverer<>> pmtu;
};
