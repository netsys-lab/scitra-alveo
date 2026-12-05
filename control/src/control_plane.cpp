// Copyright (c) 2024-2025 Lars-Christian Schulz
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

#include "control_plane.hpp"
#include "error_codes.hpp"
#include "service.hpp"
#include "scitra/translator.hpp"

#include "scion/addr/mapping.hpp"

#include <spdlog/spdlog.h>

#include <net/if.h>
#include <signal.h>

#include <algorithm>
#include <iostream>
#include <thread>

using namespace std::chrono_literals;
using namespace scion;
using namespace scion::scitra;
using scion::generic::IPAddress;
using scion::generic::IPEndpoint;
using Clock = std::chrono::steady_clock;


// Size of the buffer for packets from the data plane.
static constexpr std::size_t PACKET_BUFFER_SIZE = 9000;
// Space in front of reconstructed packets for header growth during translation.
static constexpr std::size_t PACKET_HEADROOM = 512;
// Minimum safe MTU for SCION with an IPv4 underlay.
static constexpr std::uint16_t SAFE_MTU_IPV4 = 576 - 28;
// Size of the UDP/IPv4 underlay in bytes.
static constexpr int IPv4_UNDERLAY_SIZE = 28;
// Size of the Ethernet header.
static constexpr int ETHERNET_HEADER = 14;
// Minimum time a path must be valid in order to be used.
static const auto MIN_PATH_LIFE = 60s;
// How often to verify next hop MAC addresses.
static const auto NEXT_HOP_REFRESH_INTERVAL = 30s;
// Remove path MTU records that have not been accessed for this long.
static const auto PMTU_TIMEOUT = 1h;
// Number of failed installation attempts after which a flow is no longer
// retried every tick.
static constexpr std::uint32_t MAX_INSTALL_ATTEMPTS = 30;
// MAC address used for next hops in the mock data plane.
static const MacAddress MOCK_MAC = MacAddress::FromUint64(0x02'00'00'00'00'01ull);

static const PathCacheOptions PATH_CACHE_OPTS = {
    .minAcceptedLifetime = 5min,
    .refreshAtRemaining = 10min,
    .refreshInterval = 30min,
};

// Calls function `f`. If `retry(f())` is true, retries calling the function up
// to `retries` times with `delay` milliseconds between attempts. The delay is
// increased by the `backoff` factor after every failed retry.
template <typename F, typename G>
static auto retry(
    unsigned int retries, std::chrono::milliseconds delay, unsigned int backoff,
    F f, G retry)
{
    auto res = f();
    auto wait = delay;
    for (unsigned int i = 0; i < retries; ++i) {
        if (!retry(res)) return res;
        std::this_thread::sleep_for(wait);
        res = f();
        wait *= backoff;
    }
    return res;
}

static bool isPortProtocol(hdr::ScionProto proto)
{
    return proto == hdr::ScionProto::TCP || proto == hdr::ScionProto::UDP;
}

// Underlay endpoint the first hop of a flow's packets is sent to.
static IPEndpoint underlayNextHop(const Flow& flow)
{
    const auto port = isPortProtocol(flow.id.proto) ? flow.id.dst.port()
        : (std::uint16_t)DISPATCHER_PORT;
    return flow.path->nextHop(IPEndpoint(flow.id.dst.host(), port));
}

/////////////////
// ScitraAlveo //
/////////////////

ScitraAlveo::ScitraAlveo(const Arguments& args, std::unique_ptr<Dataplane> dp)
    : ioCtx(1)
    , signals(ioCtx)
    , eventTimer(ioCtx)
    , grpcIoCtx()
    , grpcWorkGuard(grpcIoCtx.get_executor())
    , daemon(grpcIoCtx, args.sciond)
    , enableScmpDispatch(args.enableScmpDispatch)
    , hostConfig(!args.noHostConfig)
    , mockDataplane(args.dataplane == DataplaneType::Mock)
    , flowTimeout(std::max(args.flowTimeout, 1u))
    , pollInterval(std::max(args.pollInterval, 1u))
    , dataplaneName(args.dataplane == DataplaneType::Mock ? "mock" : args.sysfile)
    , netDevice(args.publicInterface)
    , dataplane(std::move(dp))
    , pipeline(*dataplane)
    , cpuPort(ioCtx)
    , policyFile(args.policy)
    , pathCache(std::make_unique<SharedPathCache>(PATH_CACHE_OPTS))
{
    // Signals handled by signalHandler()
    signals.add(SIGINT);
    signals.add(SIGTERM);
    signals.add(SIGHUP);
    signals.add(SIGUSR1);

    // Get local AS info from daemon
    {
        auto delay = 200ms;
        unsigned int backoff = 2;
        if (args.sciondDelay > 0) {
            delay = std::chrono::milliseconds(args.sciondDelay);
            backoff = 1;
        }
        auto maybe = retry(args.sciondRetries, delay, backoff, [this]() {
            return daemon.rpcAsInfo(IsdAsn());
        }, [&](const auto& maybe) {
            if (isError(maybe)) {
                spdlog::warn("Retry connecting to SCION daemon at '{}': {}",
                    args.sciond, fmtError(maybe.error()));
                return true;
            }
            return false;
        });
        if (isError(maybe)) {
            throw std::runtime_error(std::format(
                "Error connecting to SCION daemon at '{}': {}",
                args.sciond, fmtError(maybe.error())));
        }
        localAS = *maybe;
    }

    // Parse public address
    unsigned int prefixLen = 0;
    if (auto ec = parseInterface(args.publicAddress, publicIP, prefixLen); ec)
        throw std::runtime_error("Public IP address is invalid");
    if (!publicIP.is4())
        throw std::runtime_error("The public IP address must be an IPv4 address");
    if (prefixLen != 32)
        throw std::runtime_error("The public IP address must not have a prefix length");

    // Generate SCION-mapped IPv6
    if (auto maybe = mapToIPv6(ScIPAddress(localAS.isdAsn, publicIP)); maybe.has_value()) {
        mappedIP = std::move(*maybe);
    } else {
        throw std::runtime_error(std::format("Local SCION address {} cannot be mapped to IPv6",
            ScIPAddress(localAS.isdAsn, publicIP)));
    }

    // Ports on which SCION packets are always accepted
    staticPorts = args.ports;
    if (enableScmpDispatch) staticPorts.push_back((std::uint16_t)DISPATCHER_PORT);
    std::ranges::sort(staticPorts);
    auto [first, last] = std::ranges::unique(staticPorts);
    staticPorts.erase(first, last);

    // Load path policy
    if (!args.policy.empty()) {
        if (auto ec = loadPathPolicy(policyFile); ec) {
            throw std::runtime_error(std::format("Loading policy from '{}' failed: {}",
                policyFile.string(), fmtError(ec)));
        }
    }

    // Find the network interface of the NIC
    if (auto ec = netlink.open(); ec) {
        throw std::runtime_error(std::format("Can't open netlink socket: {}", ec.message()));
    }
    if (netDevice.empty()) {
        if (auto maybe = netlink.findInterfaceByAddr(publicIP); maybe.has_value()) {
            netDevice = std::move(*maybe);
            spdlog::info("Found public SCION interface: {}", netDevice);
        } else if (!mockDataplane) {
            throw std::runtime_error(std::format("No interface with IP {} found", publicIP));
        }
    }
    if (!netDevice.empty()) {
        netDeviceIndex = if_nametoindex(netDevice.c_str());
        if (netDeviceIndex == 0) {
            throw std::runtime_error(std::format("Interface {} not found", netDevice));
        }
    }

    // MTU
    if (args.underlayMtu) {
        const auto scionMtu = std::max(0, args.underlayMtu - IPv4_UNDERLAY_SIZE);
        spdlog::info("Replacing SCION MTU {} from daemon with {}", localAS.mtu, scionMtu);
        localAS.mtu = scionMtu;
    }
    if (!netDevice.empty()) {
        if (auto publicMtu = netlink.getInterfaceMTU(netDevice); publicMtu.has_value()) {
            localAS.mtu = std::min(localAS.mtu, *publicMtu - IPv4_UNDERLAY_SIZE);
        }
    }
    maxScionPacket = (std::uint16_t)(p4::MAX_PACKET_SIZE - ETHERNET_HEADER - IPv4_UNDERLAY_SIZE);
    spdlog::info("SCION MTU = {}, max. SCION packet supported by data plane = {}",
        localAS.mtu, maxScionPacket);

    // Initialize the data plane
    StaticConfig cfg = {
        .publicIP = publicIP,
        .staticPorts = staticPorts,
    };
    if (auto ec = pipeline.initStatic(cfg); ec) {
        throw std::runtime_error(std::format(
            "Initializing data plane tables failed: {}", fmtError(ec)));
    }

    // Configure host networking
    if (hostConfig) {
        if (netDevice.empty())
            throw std::runtime_error("Host configuration requires a network interface");
        hostNet = std::make_unique<HostNetwork>(netlink, netDevice, mappedIP);
        if (auto ec = hostNet->setup(); ec) {
            throw std::runtime_error(std::format(
                "Configuring interface {} failed: {}", netDevice, fmtError(ec)));
        }
    }

    // Sockets
    if (auto ec = cpuPort.open(p4::CPU_PORT); ec) {
        throw std::runtime_error(std::format(
            "Can't open UDP port {} for packets from the data plane: {}", p4::CPU_PORT, ec.message()));
    }
    if (auto ec = raw4.open(AF_INET); ec) {
        throw std::runtime_error(std::format("Can't open raw IPv4 socket: {}", ec.message()));
    }
    if (auto ec = raw6.open(AF_INET6); ec) {
        throw std::runtime_error(std::format("Can't open raw IPv6 socket: {}", ec.message()));
    }

    // Link SCMP handlers
    pmtu = std::make_unique<PathMtuDiscoverer<>>((std::uint16_t)localAS.mtu);
    pathCache->setNextScmpHandler(pmtu.get());

    statsSnapshot.timestamp = Clock::now();
    statsSnapshot.occupancy = pipeline.occupancy();
}

ScitraAlveo::~ScitraAlveo()
{
    stop();
    join();
    // Worker threads are gone, so it is safe to access the data plane here.
    if (auto ec = pipeline.clearDynamic(); ec) {
        spdlog::warn("Clearing data plane tables failed: {}", fmtError(ec));
    }
    flows.clear();
    hostRouteRefs.clear();
    hostNet.reset();
}

void ScitraAlveo::run()
{
    shouldExit = false;
    lastPoll = lastNextHopRefresh = Clock::now();

    asio::co_spawn(ioCtx, signalHandler(), asio::detached);
    asio::co_spawn(ioCtx, tick(), asio::detached);
    asio::co_spawn(ioCtx, receiveFromDataplane(), asio::detached);

    threads.emplace_back([this] {
        sigset_t sigset;
        sigfillset(&sigset);
        if (pthread_sigmask(SIG_UNBLOCK, &sigset, nullptr))
            throw std::system_error(errno, std::generic_category());
        ioCtx.run();
    });
    pthread_setname_np(threads.back().native_handle(), "worker");

    threads.emplace_back([this] {
        grpcIoCtx.run();
    });
    pthread_setname_np(threads.back().native_handle(), "grpcIoCtx");
}

void ScitraAlveo::stop()
{
    if (shouldExit.exchange(true)) return;
    service::setServiceStatus(service::Status::StopPending);
    grpcWorkGuard.reset();
    grpcIoCtx.stop();
    asio::post(ioCtx, [this] {
        cpuPort.close();
        eventTimer.cancel();
        signals.cancel();
    });
}

void ScitraAlveo::join()
{
    for (auto& thread : threads)
        thread.join();
    threads.clear();
}

std::vector<PathPtr> ScitraAlveo::getPaths(const FlowID& flowid, std::uint8_t tc) const
{
    auto paths = pathCache->lookupCached(flowid.src.isdAsn(), flowid.dst.isdAsn());
    if (auto policy = pathPolicy.load()) {
        auto filtered = policy->apply(flowid.src, flowid.dst, flowid.proto, tc, paths);
        paths.resize(filtered.size());
    }
    return paths;
}

void ScitraAlveo::overrideFlowPath(const FlowID& flowid, PathPtr path)
{
    asio::post(ioCtx, [this, flowid, path] {
        if (auto i = flows.find(flowid); i != flows.end() && path) {
            auto& flow = i->second;
            spdlog::info("Path of {} set to {}", flowid, *path);
            flow.path = path;
            flow.mtu = pmtu->getMtu(flowid.dst.host(), *path);
            if (flow.hwState != HwState::SlowPath) installFlow(flow);
            publishSnapshot();
        }
    });
}

void ScitraAlveo::removeFlow(const FlowID& flowid)
{
    asio::post(ioCtx, [this, flowid] {
        eraseFlow(flowid);
        publishSnapshot();
    });
}

void ScitraAlveo::refreshPaths(IsdAsn dst)
{
    pathCache->prefetch(localAS.isdAsn, dst,
    [this] (SharedPathCache& cache, IsdAsn src, IsdAsn dst) {
        return beginPathQuery(cache, src, dst);
    }, true);
}

std::vector<FlowInfo> ScitraAlveo::exportFlows() const
{
    std::lock_guard lock(snapshotMutex);
    return flowSnapshot;
}

DataplaneStats ScitraAlveo::getStats() const
{
    std::lock_guard lock(snapshotMutex);
    return statsSnapshot;
}

std::error_code ScitraAlveo::loadPathPolicy(const std::filesystem::path& path)
{
    if (path.empty()) return ErrorCode::FileNotFound;
    auto policy = std::make_shared<path_policy::PolicySet>();
    auto [ec, msg] = policy->loadJsonFile(path);
    if (ec) {
        spdlog::error("Error loading policy from '{}': {}", path.string(), msg);
        return ec;
    }
    pathPolicy.store(policy);
    policyFile = path;
    ++policyVersion;
    return ErrorCode::Ok;
}

std::error_code ScitraAlveo::reloadPathPolicy()
{
    auto ec = loadPathPolicy(policyFile);
    if (!ec) spdlog::info("Path policy reloaded");
    return ec;
}

///////////////////////
// Worker Coroutines //
///////////////////////

asio::awaitable<void> ScitraAlveo::signalHandler()
{
    constexpr auto token = asio::as_tuple(asio::use_awaitable);
    while (!shouldExit) {
        auto [ec, signal] = co_await signals.async_wait(token);
        if (ec) {
            if (ec == asio::error::operation_aborted) {
                co_return;
            } else {
                spdlog::critical("Signal handler error: {}\n", fmtError(ec));
                std::exit(EXIT_FAILURE);
            }
        }
        if (signal == SIGINT || signal == SIGTERM) {
            if (signal == SIGINT)
                spdlog::critical("Got SIGINT, stopping...");
            else
                spdlog::critical("Got SIGTERM, stopping...");
            stop();
            co_return;
        } else if (signal == SIGHUP) {
            if (!policyFile.empty())
                reloadPathPolicy();
        } else if (signal == SIGUSR1) {
            printStatus();
        }
    }
}

asio::awaitable<void> ScitraAlveo::tick()
{
    constexpr auto token = asio::as_tuple(asio::use_awaitable);
    while (!shouldExit) {
        eventTimer.expires_after(1s);
        auto [ec] = co_await eventTimer.async_wait(token);
        if (ec || shouldExit) co_return;

        const auto now = Clock::now();
        if (now - lastPoll >= pollInterval) {
            pollActivity(now);
            lastPoll = now;
        }
        maintainFlows(now);
        if (now - lastNextHopRefresh >= NEXT_HOP_REFRESH_INTERVAL) {
            refreshNextHops();
            lastNextHopRefresh = now;
        }
        pmtu->clear(now - PMTU_TIMEOUT);
        publishSnapshot();
    }
}

asio::awaitable<void> ScitraAlveo::receiveFromDataplane()
{
    std::vector<std::byte> buffer(PACKET_BUFFER_SIZE);
    CpuPacketInfo info;
    while (!shouldExit) {
        auto n = co_await cpuPort.recv(buffer, info);
        if (isError(n)) {
            if (n.error() == ScitraError::Cancelled || shouldExit) co_return;
            spdlog::error("Error receiving from data plane: {}", fmtError(n.error()));
            continue;
        }
        ++ctrs.cpuPackets;

        // Only accept packets from the data plane's interface. The ingress
        // classifier drops packets to the CPU port arriving from the network.
        if (!mockDataplane && info.ifindex != netDeviceIndex) {
            spdlog::debug("Ignoring packet from {} on interface {}", info.remote, info.ifindex);
            ++ctrs.invalid;
            continue;
        }

        auto data = parseCpuHeader(std::span<const std::byte>(buffer.data(), *n), info);
        if (isError(data)) {
            spdlog::debug("Invalid CPU header from {}", info.remote);
            ++ctrs.invalid;
            continue;
        }

        switch (info.reason) {
        case CpuReason::EgressNewFlow:
            ++ctrs.newFlow;
            handleEgress(info, *data);
            break;
        case CpuReason::EgressIcmp:
            ++ctrs.egressIcmp;
            handleEgress(info, *data);
            break;
        case CpuReason::IngressScmp:
            ++ctrs.ingressScmp;
            handleIngressScmp(info, *data);
            break;
        default:
            ++ctrs.invalid;
            break;
        }
    }
}

///////////////
// Slow Path //
///////////////

void ScitraAlveo::handleEgress(const CpuPacketInfo& info, std::span<const std::byte> l4)
{
    static thread_local PacketBuffer pkt{std::pmr::vector<std::byte>(PACKET_BUFFER_SIZE)};

    if (auto ec = reconstructEgressPacket(info, l4, pkt, PACKET_HEADROOM); ec) {
        spdlog::debug("IP->SCION Invalid packet from data plane: {}", fmtError(ec));
        ++ctrs.invalid;
        return;
    }
    if (pkt.ipv6.src != mappedIP) {
        spdlog::debug("IP->SCION Packet dropped (unexpected source address {})", pkt.ipv6.src);
        ++ctrs.dropped;
        return;
    }

    const auto now = Clock::now();
    const bool createFlow = info.reason == CpuReason::EgressNewFlow;
    Flow* flow = nullptr;

    auto [verdict, port, nextHop] = translateEgress(pkt, publicIP, REPLACE_ADDRESS,
        [&] (const ScIPAddress& src, const ScIPAddress& dst,
            std::uint16_t sport, std::uint16_t dport, hdr::ScionProto proto, std::uint8_t tc)
    {
        FlowID id(ScIPAddress(localAS.isdAsn, src.host()), dst, sport, dport, proto);
        PathPtr path;
        if (createFlow) {
            auto [i, inserted] = flows.try_emplace(id);
            flow = &i->second;
            if (inserted) {
                flow->id = id;
                flow->hwKey = HwFlowKey::FromFlow(id);
                flow->tc = tc;
                flow->created = now;
                flow->lastActive = now;
                spdlog::debug("New flow {}", id);
            }
            path = flow->path;
        } else if (auto i = flows.find(id); i != flows.end()) {
            path = i->second.path;
        }

        if (!path || pathNeedsReplacement(path)) {
            auto p = selectPath(id, tc);
            if (isError(p)) {
                if (p.error() != ErrorCondition::Pending)
                    spdlog::error("Error in path selector for {}: {}", id, fmtError(p.error()));
                return std::make_pair(p, (std::uint16_t)0);
            } else if (*p == nullptr) {
                spdlog::info("No paths for {}", id);
                return std::make_pair(p, (std::uint16_t)0);
            }
            path = *p;
            if (flow && flow->path != path) {
                spdlog::debug("Selected path for {}: {}", id, *path);
                flow->path = path;
            }
        }
        auto mtu = pmtu->getMtu(dst.host(), *path);
        if (flow) flow->mtu = mtu;
        return std::make_pair(Maybe<PathPtr>(std::move(path)), mtu);
    });

    switch (verdict) {
    case Verdict::Pass:
    {
        if (flow) {
            flow->lastActive = now;
            ++flow->swPkts;
            flow->swBytes += pkt.payload().size();
        }
        if (pkt.ipValid != PacketBuffer::IPValidity::IPv4) {
            spdlog::debug("IP->SCION IPv6 underlay is not supported");
            ++ctrs.dropped;
            return;
        }
        auto ec = raw4.sendPacket(pkt);
        if (ec) {
            if (ec == std::errc::message_size) {
                spdlog::warn("IP->SCION Translated packet too big to send to next hop {}."
                    " Falling back to minimum safe MTU. Consider setting --underlay-mtu.",
                    nextHop);
                pmtu->updateMtu(pkt.sci.dst.host(), pkt.path, SAFE_MTU_IPV4);
            } else {
                spdlog::error("IP->SCION Error sending packet to next hop {}: {}",
                    nextHop, fmtError(ec));
            }
            ++ctrs.dropped;
        } else {
            ++ctrs.sentNetwork;
        }
        if (flow && flow->hwState == HwState::Pending) {
            installFlow(*flow);
        }
        break;
    }
    case Verdict::Return:
        spdlog::debug("IP->SCION Return packet to local host");
        if (auto ec = raw6.sendPacket(pkt); ec) {
            spdlog::error("IP->SCION Error returning packet to host: {}", fmtError(ec));
            ++ctrs.dropped;
        } else {
            ++ctrs.sentHost;
        }
        break;
    default:
        spdlog::debug("IP->SCION Packet dropped");
        ++ctrs.dropped;
        break;
    }
}

void ScitraAlveo::handleIngressScmp(const CpuPacketInfo& info, std::span<const std::byte> data)
{
    hdr::SCMP scmp;
    ReadStream rs(data);
    if (!scmp.serialize(rs, NullStreamError)) {
        spdlog::debug("SCION->IP Invalid SCMP message from {}", info.remote);
        ++ctrs.invalid;
        return;
    }
    auto payload = data.subspan(std::min(scmp.size(), data.size()));

    ScIPAddress from;
    if (auto addr = unmapFromIPv6(info.remote); addr.has_value())
        from = *addr;
    spdlog::debug("SCION->IP SCMP type {} from {}", (unsigned)scmp.getType(), from);
    pathCache->handleScmp(from, RawPath(), scmp.msg, payload);
    // Flows are updated by the next tick
}

/////////////////////
// Flow Management //
/////////////////////

void ScitraAlveo::pollActivity(Clock::time_point now)
{
    Activity activity;
    if (auto ec = pipeline.pollActivity(activity); ec) {
        spdlog::error("Reading activity counters failed: {}", fmtError(ec));
        return;
    }
    for (auto& [id, flow] : flows) {
        bool active = false;
        flow.ingressActive = false;
        if (flow.dynIndex >= 0 && (std::size_t)flow.dynIndex < activity.dynamicHit.size()
            && activity.dynamicHit[flow.dynIndex]) {
            flow.ingressActive = true;
            active = true;
        }
        if (flow.slot > 0 && flow.slot < activity.slotDelta.size()) {
            auto delta = activity.slotDelta[flow.slot];
            flow.hwPkts += delta;
            // If the slot is shared, the counter does not tell which flow was
            // active. Fall back to it only if there is no ingress information.
            if (delta > 0 && (pipeline.slotRefs(flow.slot) == 1 || flow.dynIndex < 0))
                active = true;
        }
        if (active) flow.lastActive = now;
    }
}

void ScitraAlveo::maintainFlows(Clock::time_point now)
{
    // Remove expired flows
    std::vector<FlowID> expired;
    for (auto& [id, flow] : flows) {
        if (now - flow.lastActive > flowTimeout) expired.push_back(id);
    }
    for (auto& id : expired) {
        spdlog::debug("Flow {} expired", id);
        eraseFlow(id);
    }

    // Reselect paths after a policy change
    const auto version = policyVersion.load();
    const bool policyChanged = version != appliedPolicyGeneration;
    appliedPolicyGeneration = version;

    for (auto& [id, flow] : flows) {
        if (policyChanged) flow.reselect = true;
        if (!flow.path) continue;

        // Keep paths up to date
        pathCache->prefetch(id.src.isdAsn(), id.dst.isdAsn(),
            [this] (SharedPathCache& cache, IsdAsn src, IsdAsn dst) {
                return beginPathQuery(cache, src, dst);
            });

        if (flow.reselect || pathNeedsReplacement(flow.path)) {
            auto p = selectPath(id, flow.tc);
            if (p.has_value()) {
                flow.reselect = false;
                if (*p == nullptr) {
                    // No path available anymore. Remove the flow from the data
                    // plane, so new packets reach the slow path and the host
                    // gets an error.
                    spdlog::info("No paths for {}", id);
                    uninstallFlow(flow);
                    flow.path.reset();
                    continue;
                } else if (*p != flow.path) {
                    spdlog::debug("Selected path for {}: {}", id, **p);
                    flow.path = *p;
                }
            }
        }
        flow.mtu = pmtu->getMtu(id.dst.host(), *flow.path);

        switch (flow.hwState) {
        case HwState::Pending:
            if (flow.installAttempts < MAX_INSTALL_ATTEMPTS)
                installFlow(flow);
            break;
        case HwState::Installed:
            if (flow.path != flow.hwPath || computeMps(flow) != flow.hwMps)
                installFlow(flow);
            break;
        default:
            break;
        }
    }
}

void ScitraAlveo::refreshNextHops()
{
    if (mockDataplane) return;
    for (const auto& [index, nh] : pipeline.nextHops()) {
        if (auto mac = resolveMac(nh.br.host()); mac && *mac != nh.mac) {
            pipeline.updateNextHopMac(index, *mac);
        }
    }
}

std::optional<MacAddress> ScitraAlveo::resolveMac(const IPAddress& ip)
{
    if (mockDataplane) return MOCK_MAC;
    auto route = netlink.getRoute(ip);
    if (!route) {
        spdlog::debug("No route to {}: {}", ip, fmtError(route.error()));
        return std::nullopt;
    }
    if (route->oif != netDeviceIndex) {
        spdlog::warn("Next hop {} is not reachable via {}", ip, netDevice);
        return std::nullopt;
    }
    auto neighbor = route->gateway.value_or(ip);
    auto mac = netlink.getNeighbor(neighbor, route->oif);
    if (!mac) {
        spdlog::debug("Link-layer address of {} unknown", neighbor);
        return std::nullopt;
    }
    return *mac;
}

std::uint16_t ScitraAlveo::computeMps(const Flow& flow) const
{
    if (!flow.path) return 0;
    // SCION common header and address header
    std::size_t hdrSize = 12 + 16 + (publicIP.is4() ? 4 : 16)
        + (flow.id.dst.host().is4() ? 4 : 16);
    std::size_t overhead = hdrSize + flow.path->encoded().size();
    std::size_t limit = std::min<std::size_t>(flow.mtu, maxScionPacket);
    if (limit <= overhead) return 0;
    return (std::uint16_t)std::min<std::size_t>(limit - overhead, 0xffff);
}

std::error_code ScitraAlveo::installFlow(Flow& flow)
{
    if (!flow.path) return ErrorCode::Pending;
    if (!isPortProtocol(flow.id.proto) && flow.id.proto != hdr::ScionProto::SCMP) {
        flow.hwState = HwState::SlowPath;
        return ScitraError::ProtocolNotSupported;
    }

    const bool emptyPath = flow.path->empty();
    const auto nextHop = underlayNextHop(flow);
    if (!nextHop.host().is4()) {
        spdlog::info("Flow {} uses IPv6 underlay, translating in software", flow.id);
        flow.hwState = HwState::SlowPath;
        return ScitraError::ProtocolNotSupported;
    }

    // Link-layer address of the next hop
    auto mac = resolveMac(nextHop.host());
    if (!mac) return ErrorCode::Pending; // retry later

    auto fail = [&] (std::error_code ec, bool permanent) {
        ++flow.installAttempts;
        if (permanent) {
            spdlog::info("Flow {} can't be installed in the data plane ({}),"
                " translating in software", flow.id, fmtError(ec));
            flow.hwState = HwState::SlowPath;
        } else if (flow.installAttempts == 1 || flow.installAttempts == MAX_INSTALL_ATTEMPTS) {
            spdlog::warn("Installing flow {} failed: {}", flow.id, fmtError(ec));
        }
        return ec;
    };

    // Acquire new resources
    std::uint32_t slot = 0;
    if (!emptyPath) {
        auto s = pipeline.acquirePath(*flow.path, *mac);
        if (!s) {
            auto ec = s.error();
            return fail(ec, ec != ScitraError::TableFull);
        }
        slot = *s;
    }
    std::int32_t dynIndex = -1;
    const auto localPort = flow.id.src.port();
    if (isPortProtocol(flow.id.proto) && !std::ranges::binary_search(staticPorts, localPort)) {
        auto d = pipeline.acquireDynamicPort(nextHop, localPort);
        if (!d) {
            pipeline.releasePath(slot);
            return fail(d.error(), false);
        }
        dynIndex = (std::int32_t)*d;
    }
    std::optional<IPAddress> hostRoute;
    if (emptyPath && hostNet && !flow.hostRoute) {
        auto dst = mapToIPv6(flow.id.dst.address());
        if (dst.has_value()) {
            if (hostRouteRefs[*dst]++ == 0) {
                if (auto ec = hostNet->addHostRoute(*dst, *mac); ec) {
                    hostRouteRefs.erase(*dst);
                    pipeline.releasePath(slot);
                    if (dynIndex >= 0) pipeline.releaseDynamicPort(dynIndex);
                    return fail(ec, false);
                }
            }
            hostRoute = *dst;
        }
    }

    // Install or update flow table entry
    const auto pathBytes = emptyPath ? 0 : flow.path->encoded().size();
    const auto mps = computeMps(flow);
    std::error_code ec;
    if (flow.hwState == HwState::Installed)
        ec = pipeline.updateFlow(flow.hwKey, slot, pathBytes, mps);
    else
        ec = pipeline.insertFlow(flow.hwKey, slot, pathBytes, mps);
    if (ec) {
        pipeline.releasePath(slot);
        if (dynIndex >= 0) pipeline.releaseDynamicPort(dynIndex);
        if (hostRoute) {
            if (--hostRouteRefs[*hostRoute] == 0) {
                hostRouteRefs.erase(*hostRoute);
                hostNet->delHostRoute(*hostRoute);
            }
        }
        if (ec == ScitraError::KeyCollision) {
            // Another flow uses the same data plane key (the data plane only
            // matches the lower 32 bits of the destination host).
            return fail(ec, true);
        }
        return fail(ec, false);
    }

    // Release old resources
    if (flow.hwState == HwState::Installed) {
        pipeline.releasePath(flow.slot);
        if (flow.dynIndex >= 0) pipeline.releaseDynamicPort(flow.dynIndex);
    }
    if (flow.hostRoute && !emptyPath && hostNet) {
        if (auto dst = mapToIPv6(flow.id.dst.address()); dst.has_value()) {
            if (--hostRouteRefs[*dst] == 0) {
                hostRouteRefs.erase(*dst);
                hostNet->delHostRoute(*dst);
            }
        }
        flow.hostRoute = false;
    }
    if (hostRoute) flow.hostRoute = true;

    if (flow.hwState != HwState::Installed) {
        spdlog::info("Installed flow {} (slot {}, mps {})", flow.id, slot, mps);
    } else {
        spdlog::debug("Updated flow {} (slot {}, mps {})", flow.id, slot, mps);
    }
    flow.slot = slot;
    flow.dynIndex = dynIndex;
    flow.hwState = HwState::Installed;
    flow.hwPath = flow.path;
    flow.hwMps = mps;
    flow.installAttempts = 0;
    return ScitraError::Ok;
}

void ScitraAlveo::uninstallFlow(Flow& flow)
{
    if (flow.hwState == HwState::Installed) {
        if (auto ec = pipeline.deleteFlow(flow.hwKey); ec) {
            spdlog::warn("Removing flow {} from the data plane failed: {}", flow.id, fmtError(ec));
        }
        pipeline.releasePath(flow.slot);
        if (flow.dynIndex >= 0) pipeline.releaseDynamicPort(flow.dynIndex);
        spdlog::debug("Uninstalled flow {}", flow.id);
    }
    if (flow.hostRoute && hostNet) {
        if (auto dst = mapToIPv6(flow.id.dst.address()); dst.has_value()) {
            if (--hostRouteRefs[*dst] == 0) {
                hostRouteRefs.erase(*dst);
                hostNet->delHostRoute(*dst);
            }
        }
    }
    flow.hostRoute = false;
    flow.slot = 0;
    flow.dynIndex = -1;
    flow.hwPath.reset();
    flow.hwMps = 0;
    flow.installAttempts = 0;
    flow.hwState = HwState::Pending;
}

void ScitraAlveo::eraseFlow(const FlowID& id)
{
    if (auto i = flows.find(id); i != flows.end()) {
        uninstallFlow(i->second);
        flows.erase(i);
        spdlog::debug("Removed flow {}", id);
    }
}

void ScitraAlveo::publishSnapshot()
{
    std::vector<FlowInfo> snapshot;
    snapshot.reserve(flows.size());
    for (const auto& [id, flow] : flows) {
        auto& info = snapshot.emplace_back();
        info.id = id;
        info.tc = flow.tc;
        info.hwState = flow.hwState;
        info.path = flow.path;
        info.mtu = flow.mtu;
        info.mps = flow.hwState == HwState::Installed ? flow.hwMps : computeMps(flow);
        info.slot = flow.slot;
        info.slotRefs = pipeline.slotRefs(flow.slot);
        info.nextHopIndex = pipeline.slotNextHop(flow.slot);
        if (info.nextHopIndex) info.nextHop = pipeline.nextHop(*info.nextHopIndex);
        if (flow.path) info.underlayNextHop = underlayNextHop(flow);
        info.dynIndex = flow.dynIndex;
        info.ingressActive = flow.ingressActive;
        info.swPkts = flow.swPkts;
        info.swBytes = flow.swBytes;
        info.hwPkts = flow.hwPkts;
        info.created = flow.created;
        info.lastActive = flow.lastActive;
    }

    DataplaneStats stats;
    stats.timestamp = Clock::now();
    stats.counters = pipeline.readGlobalCounters();
    stats.occupancy = pipeline.occupancy();
    stats.control = ctrs;

    std::lock_guard lock(snapshotMutex);
    flowSnapshot = std::move(snapshot);
    statsSnapshot = stats;
}

///////////
// Paths //
///////////

// Spawns a co-routine that queries paths to the given destination.
std::error_code ScitraAlveo::beginPathQuery(SharedPathCache& cache, IsdAsn src, IsdAsn dst)
{
    using namespace scion::daemon;
    asio::co_spawn(grpcIoCtx, [this, src, dst] () -> asio::awaitable<void> {
        std::vector<PathPtr> paths;
        auto flags = PathReqFlags::Refresh | PathReqFlags::AllMetadata;
        co_await daemon.rpcPathsAsync(src, dst, flags, std::back_inserter(paths));
        pathCache->store(src, dst, paths);
    }, asio::detached);
    return ErrorCode::Pending;
}

// Returns possible paths for the given flow. May initiate an asynchronous path
// query if there are no cached paths.
Maybe<std::vector<PathPtr>> ScitraAlveo::getPathsForFlow(const FlowID& flowid, std::uint8_t tc)
{
    auto paths = pathCache->lookup(localAS.isdAsn, flowid.dst.isdAsn(),
        [this] (SharedPathCache& cache, IsdAsn src, IsdAsn dst) {
            return beginPathQuery(cache, src, dst);
        }
    );
    if (paths) {
        if (auto policy = pathPolicy.load()) {
            auto filtered = policy->apply(flowid.src, flowid.dst, flowid.proto, tc, *paths);
            paths->resize(filtered.size());
        }
    }
    return paths;
}

// Select a path for a flow. Prefers paths that fit into the data plane's path
// tables.
Maybe<PathPtr> ScitraAlveo::selectPath(const FlowID& flowid, std::uint8_t tc)
{
    auto paths = getPathsForFlow(flowid, tc);
    if (!paths) return propagateError(paths);

    PathPtr fallback;
    for (auto& path : *paths) {
        if (path->broken()) continue;
        if (path->expiry() - std::chrono::system_clock::now() < MIN_PATH_LIFE) continue;
        if (pathFitsDataplane(*path)) return path;
        if (!fallback) fallback = path;
    }
    return fallback; // may be null if all paths have failed
}

bool ScitraAlveo::pathNeedsReplacement(const PathPtr& path) const
{
    if (!path) return true;
    if (path->broken()) return true;
    return path->expiry() - std::chrono::system_clock::now() < MIN_PATH_LIFE;
}

void ScitraAlveo::printStatus()
{
    const auto now = Clock::now();
    const auto date = std::chrono::system_clock::now();
    std::cout << std::format("### scitra-alveo Flows {:%F %T} ###\n", date);
    for (const auto& [id, flow] : flows) {
        std::cout << std::format("{} class {} state {} slot {} dyn {} idle {:%M:%S}",
            id, flow.tc, toString(flow.hwState), flow.slot, flow.dynIndex,
            std::chrono::floor<std::chrono::seconds>(now - flow.lastActive));
        if (flow.path)
            std::cout << std::format(" path {} mtu {} mps {}", *flow.path, flow.mtu, flow.hwMps);
        std::cout << std::format(" sw_pkts {} sw_bytes {} hw_pkts {}\n",
            flow.swPkts, flow.swBytes, flow.hwPkts);
    }
    std::cout << std::format("### scitra-alveo Flows End {:%F %T} ###\n", date);
    std::cout << std::flush;
}
