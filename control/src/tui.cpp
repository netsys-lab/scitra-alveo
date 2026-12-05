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

#include <imtui/imtui.h>
#include <imtui/imtui-impl-ncurses.h>

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstdint>
#include <format>
#include <limits>
#include <span>
#include <sstream>


extern const char* VERSION;

namespace {

static const char* HELP_TEXT =
    "Scitra-Alveo\n"
    "==============================================\n"
    "\n"
    "Scitra-Alveo translates between SCION and IPv6 on an Alveo FPGA NIC. This\n"
    "program is the control plane of the translator. Packets of flows that are\n"
    "unknown to the NIC are sent to the control plane, which translates them in\n"
    "software, selects a SCION path, and installs the flow and its path in the\n"
    "NIC so that all further packets are translated in hardware. Flows are\n"
    "removed from the NIC when its counters show no traffic for a while.\n"
    "\n"
    "Keys\n"
    "----\n"
    "F1  Shows this message\n"
    "F4  Brings up the path selection menu for the currently selected flow. The\n"
    "    menu shows the paths after applying path policies, so paths that are\n"
    "    filtered out will not be selectable. The new path is installed in the\n"
    "    NIC immediately.\n"
    "F5  Reloads the policy file if one was given with --policy when Scitra-Alveo\n"
    "    was started.\n"
    "F6  Fetches new paths for the destination of the currently selected flow.\n"
    "    Does not automatically select a new path or reevaluate the path policy.\n"
    "F9  Remove the currently selected flow from the NIC. The flow is added again\n"
    "    when the next packet arrives.\n"
    "F10 Close the UI and quit Scitra-Alveo.\n"
    "D   Collapse/expand data plane statistics\n"
    "F   Collapse/expand flows\n"
    "G   Collapse/expand graphs\n"
    "\n"
    "Header\n"
    "------\n"
    "The header shows the SCION host address of the system and the corresponding\n"
    "SCION-mapped IPv6 address that applications must use. Below that are the\n"
    "number of flows by protocol and by state, and the occupancy of the NIC's\n"
    "flow table, path table, next hop table and ingress port table.\n"
    "\n"
    "Data Plane\n"
    "----------\n"
    "Packet rates computed from the NIC's counters.\n"
    "Classifier : Packets received from the network. SCION packets are passed on\n"
    "             to the ingress translator.\n"
    "Ingress    : Packets translated from SCION to IPv6, packets sent to the\n"
    "             control plane (CPU), and dropped packets by reason.\n"
    "Egress     : Packets from the host translated from IPv6 to SCION or sent\n"
    "             to the CPU, and dropped packets by reason.\n"
    "Slow Path  : Packets processed by the control plane in software.\n"
    "\n"
    "Flows\n"
    "-----\n"
    "List of flows known to the control plane. Flows can be sorted by clicking\n"
    "on the table headers. When a flow is selected, additional details are shown\n"
    "in the property window. Select an already selected flow again to deselect.\n"
    "HW    : hw = installed in the NIC, sw = translated in software because the\n"
    "        flow can't be installed, pending = waiting for installation\n"
    "        (e.g. because the next hop's MAC address is not yet known).\n"
    "Slot  : Path slot in the NIC. A star indicates the slot is shared with\n"
    "        other flows using the same path.\n"
    "Egr/s : Packets per second leaving through the flow's path slot. If the\n"
    "        slot is shared, this includes packets of other flows. Includes\n"
    "        packets translated in software.\n"
    "In    : Whether the NIC has seen packets from the remote host recently.\n"
    "Idle  : Time since the flow was last seen active. Flows are removed after\n"
    "        the flow timeout.\n"
    "\n"
    "Flow Properties\n"
    "Path        : The active path.\n"
    "Hops        : Length of the active path in AS hops.\n"
    "Expiry      : Time until the path expires.\n"
    "Meta MTU    : Path MTU reported by the path server. Zero if not available.\n"
    "Path MTU    : Discovered Path MTU. May be smaller than the metadata MTU.\n"
    "Max Payload : Maximum SCION payload size installed in the NIC.\n"
    "MSS         : Maximum segment size derived from the max. payload.\n"
    "Next Hop    : Border router used as first hop and its MAC address.\n"
    "Ingress Idx : Index of the NIC's entry classifying incoming packets of the\n"
    "              flow as SCION.\n"
    "SW Pkts     : Packets of the flow translated in software.\n"
    "HW Pkts     : Packets counted on the flow's path slot in the NIC.\n"
    "\n"
    "Graphs\n"
    "------\n"
    "Total egress and ingress packet rate of the NIC, or the egress rate of the\n"
    "selected flow's path slot. Shows the last 60 samples.\n"
    "\n";

constexpr std::size_t RATE_HIST_LEN = 60;

enum TermKey
{
    F1 = 265,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
};

void ImGuiText(const std::string& str)
{
    ImGui::TextUnformatted(str.data(), str.data() + str.size());
}

void ImGuiSiQty(float value)
{
    if (value >= 1e9f) {
        ImGui::Text("%.2f G", 1e-9f * value);
    } else if (value >= 1e6f) {
        ImGui::Text("%.2f M", 1e-6f * value);
    } else if (value >= 1e3f) {
        ImGui::Text("%.2f K", 1e-3f * value);
    } else {
        ImGui::Text("%.2f  ", value);
    }
}

// Plot data over sample number as vertical bars.
void plotBars(const std::span<const float>& data, const char* title, int height)
{
    constexpr int MAX_LINE_LENGTH = 80;
    char line[MAX_LINE_LENGTH] = {};
    const char* eol = line + sizeof(line);

    const size_t dataSize = data.size();
    const int graphHeight = height - 2;
    if (graphHeight < 0) return;
    const int lineWidth = (int)dataSize + 8;
    if (lineWidth > MAX_LINE_LENGTH) return;

    auto max = std::ranges::max(data);
    char prefix = ' ';
    float multi = 1.0f;
    if (max > 0.0f) {
        if (max >= 1e9f) {
            prefix = 'G';
            multi = 1e-9f;
        } else if (max >= 1e6f) {
            prefix = 'M';
            multi = 1e-6f;
        } else if (max >= 1e3f) {
            prefix = 'K';
            multi = 1e-3f;
        } else if (max >= 1.0f) {
            prefix = ' ';
            multi = 1.0f;
        } else if (max >= 1e-3f) {
            prefix = 'm';
            multi = 1e3f;
        } else if (max >= 1e-3f) {
            prefix = 'u';
            multi = 1e6f;
        } else {
            prefix = 'n';
            multi = 1e9f;
        }
    }
    auto step = (multi * max) / (float)graphHeight;

    ImGui::BeginGroup();

    // Title
    auto t = ImGui::CalcTextSize(title).x;
    auto indent = 4 + (int)(0.5f * ((float)lineWidth - t));
    auto cur = std::format_to_n(line, sizeof(line), "{:>7} {:>{}}", prefix, title, indent).out;
    ImGui::TextUnformatted(line, cur);

    // Graph
    for (int y = graphHeight; y > 0; --y) {
        cur = std::format_to_n(line, sizeof(line), "{:7.2f} ", (float)y * step).out;
        for (size_t i = 0; i < dataSize && cur < eol; ++i) {
            if (multi * data[i] > (float)y * step)
                *cur++ = '|';
            else if (y == 1 && data[i] > 0)
                *cur++ = ':';
            else
                *cur++ = '.';
        }
        ImGui::TextUnformatted(line, cur);
    }

    // x-ticks
    cur = std::format_to_n(line, sizeof(line), "        1").out;
    if (dataSize >= 5)
        cur = std::format_to_n(cur, eol - cur, "{:>4}", 5).out;
    for (size_t i = 10; i <= dataSize; i += 5) {
        cur = std::format_to_n(cur, eol - cur, "{:>5}", i).out;
    }
    ImGui::TextUnformatted(line, eol);

    ImGui::EndGroup();
}

// Buffer holding the last N elements written to it.
template <typename T, std::size_t N>
class RollingBuffer
{
private:
    std::size_t pos = 0;
    std::array<T, N> buffer = {};

public:
    // Insert a new value at the end of the buffer.
    void push(const T& x)
    {
        if (++pos >= N) pos = 0;
        buffer[pos] = x;
    }

    // Get the last value written to the buffer.
    const T& last() const
    {
        return buffer[pos];
    }

    // Write the buffer contents in to output in newest to oldest order.
    template <typename U, typename Proj>
    void linearize(std::span<U, N> output, Proj proj)
    {
        std::size_t j = N - 1;
        for (std::size_t i = pos + 1; i < N; ++i)
            output[j--] = proj(buffer[i]);
        for (std::size_t i = 0; i <= pos; ++i)
            output[j--] = proj(buffer[i]);
    }
};

// Packet rate estimated from a counter that is updated at irregular
// intervals.
class CounterRate
{
public:
    using Clock = std::chrono::steady_clock;

    // Feed the latest counter value. Returns the current rate estimate.
    float update(std::uint64_t value, Clock::time_point now)
    {
        if (!init) {
            init = true;
            last = value;
            lastChange = now;
            return rate;
        }
        if (value != last) {
            auto dt = std::chrono::duration<float>(now - lastChange).count();
            if (dt > 0.0f) rate = (float)(value - last) / dt;
            last = value;
            lastChange = now;
        } else if (now - lastChange > std::chrono::seconds(10)) {
            rate = 0.0f;
        }
        return rate;
    }

    float value() const { return rate; }

private:
    bool init = false;
    std::uint64_t last = 0;
    Clock::time_point lastChange;
    float rate = 0.0f;
};

struct FlowListEntry
{
    explicit FlowListEntry(const FlowInfo& flow, std::chrono::steady_clock::time_point now)
        : info(flow)
    {
        update(flow, now);
    }

    void update(const FlowInfo& flow, std::chrono::steady_clock::time_point now)
    {
        info = flow;
        hwRate.update(flow.hwPkts, now);
        swRate.update(flow.swPkts, now);
        rate.push(egressRate());
    }

    float egressRate() const { return hwRate.value() + swRate.value(); }

    // TCP or UDP MSS derived from the max. payload size.
    std::uint16_t mss() const
    {
        int mss = info.mps;
        if (info.id.proto == scion::hdr::ScionProto::TCP)
            mss -= 20;
        else if (info.id.proto == scion::hdr::ScionProto::UDP)
            mss -= 8;
        return (std::uint16_t)std::max(0, mss);
    }

    FlowInfo info;
    CounterRate hwRate;
    CounterRate swRate;
    RollingBuffer<float, RATE_HIST_LEN> rate;
};

enum FlowColID
{
    FlowColID_Destination,
    FlowColID_Local,
    FlowColID_Remote,
    FlowColID_Proto,
    FlowColID_HwState,
    FlowColID_Slot,
    FlowColID_Rate,
    FlowColID_Ingress,
    FlowColID_Idle,
};

template <typename Proj>
void sortBy(std::vector<std::unique_ptr<FlowListEntry>>& flowData, bool ascending, Proj proj)
{
    if (ascending)
        std::ranges::stable_sort(flowData, std::less<>(), proj);
    else
        std::ranges::stable_sort(flowData, std::greater<>(), proj);
}

void sortWithSortSpec(
    std::vector<std::unique_ptr<FlowListEntry>>& flowData, const ImGuiTableSortSpecs* sortSpecs)
{
    for (int i = 0; i < sortSpecs->SpecsCount; ++i) {
        const bool asc = sortSpecs->Specs[i].SortDirection == ImGuiSortDirection_Ascending;
        switch (sortSpecs->Specs[i].ColumnUserID) {
        case FlowColID_Destination:
            sortBy(flowData, asc, [] (auto& x) { return x->info.id.dst.address(); });
            break;
        case FlowColID_Local:
            sortBy(flowData, asc, [] (auto& x) { return x->info.id.src.port(); });
            break;
        case FlowColID_Remote:
            sortBy(flowData, asc, [] (auto& x) { return x->info.id.dst.port(); });
            break;
        case FlowColID_Proto:
            sortBy(flowData, asc, [] (auto& x) { return (int)x->info.id.proto; });
            break;
        case FlowColID_HwState:
            sortBy(flowData, asc, [] (auto& x) { return (int)x->info.hwState; });
            break;
        case FlowColID_Slot:
            sortBy(flowData, asc, [] (auto& x) { return x->info.slot; });
            break;
        case FlowColID_Rate:
            sortBy(flowData, asc, [] (auto& x) { return x->egressRate(); });
            break;
        case FlowColID_Ingress:
            sortBy(flowData, asc, [] (auto& x) { return x->info.ingressActive; });
            break;
        case FlowColID_Idle:
            sortBy(flowData, asc, [] (auto& x) { return -x->info.lastActive.time_since_epoch().count(); });
            break;
        }
    }
}

// Packet rates derived from the global data plane counters.
struct GlobalRates
{
    GlobalCounters counters = {};
    ControlCounters control = {};

    static float rate(std::uint64_t now, std::uint64_t before, float dt)
    {
        return now >= before ? (float)(now - before) / dt : 0.0f;
    }

    static GlobalRates compute(const DataplaneStats& now, const DataplaneStats& before)
    {
        GlobalRates r;
        auto dt = std::chrono::duration<float>(now.timestamp - before.timestamp).count();
        if (dt <= 0.0f) return r;
        auto conv = [dt] (auto& out, const auto& a, const auto& b) {
            for (std::size_t i = 0; i < out.size(); ++i) out[i] = (std::uint64_t)(rate(a[i], b[i], dt) + 0.5f);
        };
        conv(r.counters.classifier, now.counters.classifier, before.counters.classifier);
        conv(r.counters.igDropped, now.counters.igDropped, before.counters.igDropped);
        conv(r.counters.igTranslated, now.counters.igTranslated, before.counters.igTranslated);
        conv(r.counters.egDropped, now.counters.egDropped, before.counters.egDropped);
        conv(r.counters.egDest, now.counters.egDest, before.counters.egDest);
        auto& c = r.control;
        const auto& a = now.control;
        const auto& b = before.control;
        c.cpuPackets = (std::uint64_t)rate(a.cpuPackets, b.cpuPackets, dt);
        c.newFlow = (std::uint64_t)rate(a.newFlow, b.newFlow, dt);
        c.egressIcmp = (std::uint64_t)rate(a.egressIcmp, b.egressIcmp, dt);
        c.ingressScmp = (std::uint64_t)rate(a.ingressScmp, b.ingressScmp, dt);
        c.invalid = (std::uint64_t)rate(a.invalid, b.invalid, dt);
        c.sentNetwork = (std::uint64_t)rate(a.sentNetwork, b.sentNetwork, dt);
        c.sentHost = (std::uint64_t)rate(a.sentHost, b.sentHost, dt);
        c.dropped = (std::uint64_t)rate(a.dropped, b.dropped, dt);
        return r;
    }
};

class ScitraTui
{
public:
    explicit ScitraTui(ScitraAlveo& scitra)
        : scitra(scitra)
    {
        IMGUI_CHECKVERSION();
        ImGui::CreateContext();

        auto& io = ImGui::GetIO();
        io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
        io.IniFilename = nullptr;
        io.LogFilename = nullptr;

        screen = ImTui_ImplNcurses_Init(true, 30);
        ImTui_ImplText_Init();

        auto& style = ImGui::GetStyle();
        style.Colors[ImGuiCol_Button] = ImVec4(0.25f, 0.25f, 0.25f, 1.0f);

        title = std::format("Scitra-Alveo {}", VERSION);

        auto i = std::back_inserter(staticPorts);
        std::format_to(i, "Static ports:");
        if (scitra.getStaticPorts().empty()) std::format_to(i, " none");
        for (auto port : scitra.getStaticPorts())
            std::format_to(i, " {}", port);

        lastStats = scitra.getStats();
    }

    ScitraTui(const ScitraTui&) = delete;
    ScitraTui(ScitraTui&&) = delete;
    ScitraTui operator=(const ScitraTui&) = delete;
    ScitraTui operator=(ScitraTui&&) = delete;

    ~ScitraTui()
    {
        ImTui_ImplText_Shutdown();
        ImTui_ImplNcurses_Shutdown();
    }

    void run()
    {
        while (scitra.running()) {
            auto stats = scitra.getStats();
            if (stats.timestamp != lastStats.timestamp) {
                update(stats);
            }

            ImTui_ImplNcurses_NewFrame();
            ImTui_ImplText_NewFrame();
            ImGui::NewFrame();

            auto window = ImGui::GetMainViewport()->Size;
            if (window.x < 100 || window.y < 24) {
                ImGui::SetNextWindowPos(ImVec2(0, 0));
                ImGui::SetNextWindowSize(window);
                ImGui::Begin("Scitra-Alveo", nullptr,
                    ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoBackground);
                ImGui::Text("Need at least 100x24 characters");
                ImGui::End();
            } else {
                drawFrame(window);
            }

            ImGui::Render();
            ImTui_ImplText_RenderDrawData(ImGui::GetDrawData(), screen);
            ImTui_ImplNcurses_DrawScreen();
        }
    }

private:
    void update(const DataplaneStats& stats);
    void drawFrame(const ImVec2& window);
    void dataplaneStats();
    void propertyWindow(const ImVec2& tabSize);

private:
    ScitraAlveo& scitra;
    ImTui::TScreen *screen = nullptr;

    // Static information
    std::string title;
    std::string staticPorts;

    // Global statistics
    DataplaneStats lastStats;
    GlobalRates rates;
    RollingBuffer<float, RATE_HIST_LEN> egressRate;
    RollingBuffer<float, RATE_HIST_LEN> ingressRate;

    // Flows
    unsigned tcpFlows = 0;
    unsigned udpFlows = 0;
    unsigned otherFlows = 0;
    unsigned hwFlows = 0;
    unsigned swFlows = 0;
    unsigned pendingFlows = 0;
    std::vector<std::unique_ptr<FlowListEntry>> flowData;

    // Layout
    static constexpr float minWidthSideBySideGraphs = 145.0f;
    static constexpr float staticHeight = 9.0f; // height of fixed elements
    static constexpr float statsHeight = 5.0f;
    static constexpr float propertiesWidth = 50.0f;
    static constexpr int graphHeight = 8;
    static constexpr int pathPageSize = 20;

    int selFlow = -1;
    bool sortFlows = false;
    bool statsOpen = true;
    bool flowsOpen = true;
    bool graphsOpen = true;
    bool showHelp = false;

    // Path pop-up
    bool pathSelector = false;
    struct PathSelWnd
    {
        enum {
            NO_FLOW_SELECTED,
            OPEN
        } state;
        FlowID flow;
        std::vector<PathPtr> paths;
        int selection = 0;
        int page = 0;
    } pathSel;
};

void ScitraTui::update(const DataplaneStats& stats)
{
    const auto now = stats.timestamp;
    rates = GlobalRates::compute(stats, lastStats);
    lastStats = stats;
    egressRate.push((float)rates.counters.egDest[p4::ET_TO_NET]);
    ingressRate.push((float)(rates.counters.classifier[p4::IC_SCION_IPV4]
        + rates.counters.classifier[p4::IC_SCION_IPV6]));

    auto flows = scitra.exportFlows();
    std::vector<std::unique_ptr<FlowListEntry>> updated;
    updated.reserve(flows.size());

    void* selected = nullptr;
    if (selFlow >= 0 && (std::size_t)selFlow < flowData.size())
        selected = flowData[selFlow].get();
    selFlow = -1;

    tcpFlows = udpFlows = otherFlows = 0;
    hwFlows = swFlows = pendingFlows = 0;
    for (auto& flow : flows) {
        if (flow.id.proto == hdr::ScionProto::TCP)
            ++tcpFlows;
        else if (flow.id.proto == hdr::ScionProto::UDP)
            ++udpFlows;
        else
            ++otherFlows;
        switch (flow.hwState) {
        case HwState::Installed: ++hwFlows; break;
        case HwState::SlowPath: ++swFlows; break;
        default: ++pendingFlows; break;
        }

        auto i = std::ranges::find_if(flowData, [&flow] (auto& ptr) {
            return ptr && ptr->info.id == flow.id;
        });
        if (i != flowData.end()) {
            (*i)->update(flow, now);
            if (i->get() == selected)
                selFlow = (int)updated.size();
            updated.push_back(std::move(*i));
        } else {
            updated.emplace_back(std::make_unique<FlowListEntry>(flow, now));
        }
    }
    flowData = std::move(updated);
    sortFlows = true;
}

void ScitraTui::dataplaneStats()
{
    const auto& c = rates.counters;
    const auto& s = rates.control;
    const auto col = 13.0f;
    auto label = [&] (const char* text) {
        ImGui::TextColored(ImVec4(0.6f, 0.8f, 1.0f, 1.0f), "%s", text);
        ImGui::SameLine();
        ImGui::SetCursorPosX(col);
    };

    label("Classifier");
    ImGui::Text("IPv4 %7" PRIu64 "  IPv6 %7" PRIu64 "  SCION/IPv4 %7" PRIu64
        "  SCION/IPv6 %7" PRIu64 "  other %6" PRIu64 "  drop %6" PRIu64 "  pkt/s",
        c.classifier[p4::IC_TOTAL_IPV4], c.classifier[p4::IC_TOTAL_IPV6],
        c.classifier[p4::IC_SCION_IPV4], c.classifier[p4::IC_SCION_IPV6],
        c.classifier[p4::IC_OTHER], c.classifier[p4::IC_DROPPED]);

    label("Ingress");
    ImGui::Text("UDP  %7" PRIu64 "  TCP  %7" PRIu64 "  SCMP %7" PRIu64 "  CPU %6" PRIu64
        "  not xlat %6" PRIu64 "  drop parser %" PRIu64 " chksum %" PRIu64
        " src %" PRIu64 " dst %" PRIu64,
        c.igTranslated[p4::IT_UDP], c.igTranslated[p4::IT_TCP], c.igTranslated[p4::IT_SCMP],
        c.igTranslated[p4::IT_TO_CPU], c.igTranslated[p4::IT_NOT_TRANSLATED],
        c.igDropped[p4::IT_DROP_PARSER], c.igDropped[p4::IT_DROP_CHKSUM],
        c.igDropped[p4::IT_DROP_SRC_ADDR], c.igDropped[p4::IT_DROP_DST_ADDR]);

    label("Egress");
    ImGui::Text("net  %7" PRIu64 "  CPU  %7" PRIu64 "  drop parser %" PRIu64 " MTU %" PRIu64,
        c.egDest[p4::ET_TO_NET], c.egDest[p4::ET_TO_CPU],
        c.egDropped[p4::ET_DROP_PARSER], c.egDropped[p4::ET_DROP_MTU]);

    label("Slow Path");
    ImGui::Text("new flow %4" PRIu64 "  ICMP %4" PRIu64 "  SCMP %4" PRIu64
        "  sent %4" PRIu64 "  returned %4" PRIu64 "  dropped %4" PRIu64 "  invalid %4" PRIu64,
        s.newFlow, s.egressIcmp, s.ingressScmp, s.sentNetwork, s.sentHost, s.dropped, s.invalid);
}

void ScitraTui::drawFrame(const ImVec2& window)
{
    using namespace std::chrono;
    const auto now = steady_clock::now();
    int totalGraphHeight = window.x >= minWidthSideBySideGraphs ? graphHeight : 2 * graphHeight;
    totalGraphHeight = graphsOpen * totalGraphHeight;
    const float totalStatsHeight = statsOpen ? statsHeight : 1.0f;

    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(window);
    ImGui::Begin("Scitra-Alveo", nullptr, ImGuiWindowFlags_NoDecoration);

    // Title
    auto drawList = ImGui::GetWindowDrawList();
    drawList->AddRectFilled(ImVec2(0, 0), ImVec2(window.x + 1, 0), IM_COL32(66, 150, 250, 79));
    ImGui::SetCursorPosX(0.5f * (window.x - ImGui::CalcTextSize(title.c_str()).x));
    ImGui::TextColored(ImVec4(1.0f, 1.0f, 1.0f, 1.0f), "%s", title.c_str());
    ImGui::SameLine();
    ImGui::SetCursorPosX(window.x - 10);
    ImGui::TextColored(ImVec4(1.0f, 1.0f, 1.0f, 1.0f), "%4.1f fps", ImGui::GetIO().Framerate);

    // Status line 1
    auto addr = std::format("Host address: {}%{}",
        scitra.getHostAddress(), scitra.getPublicIfaceName());
    ImGuiText(addr);
    ImGui::SameLine();
    const float col2 = (float)std::max<std::size_t>(addr.size() + 1, 50);
    ImGui::SetCursorPosX(col2);
    ImGuiText(std::format("Mapped: {}", scitra.getMappedAddress()));

    // Status line 2
    ImGui::Text("Flows: %3u UDP %3u TCP %3u other", udpFlows, tcpFlows, otherFlows);
    ImGui::SameLine();
    ImGui::SetCursorPosX(col2);
    ImGui::Text("%3u in hardware %3u in software %3u pending", hwFlows, swFlows, pendingFlows);

    // Status line 3
    const auto& occ = lastStats.occupancy;
    ImGui::Text("Tables: flows %u/%u  paths %u/%u  next hops %u/%u  ingress %u/%u",
        occ.flows, occ.flowsMax, occ.slots, occ.slotsMax, occ.nextHops, occ.nextHopsMax,
        occ.dynamic, occ.dynamicMax);

    // Status line 4
    ImGuiText(staticPorts);
    ImGui::SameLine();
    ImGui::SetCursorPosX(col2);
    ImGuiText(std::format("Data plane: {}  Flow timeout: {}",
        scitra.getDataplaneName(), scitra.getFlowTimeout()));

    // Data plane statistics
    ImGui::SetNextItemOpen(statsOpen);
    if ((statsOpen = ImGui::CollapsingHeader("Data Plane"))) {
        dataplaneStats();
    }

    // Flows
    ImGui::SetNextItemOpen(flowsOpen);
    if ((flowsOpen = ImGui::CollapsingHeader("Flows"))) {
        auto tabFlags = ImGuiTableFlags_ScrollY
            | ImGuiTableFlags_SizingFixedFit
            | ImGuiTableFlags_Sortable;
        ImVec2 tabSize(
            std::min(std::max(0.0f, window.x - propertiesWidth), 120.0f),
            std::max(3.0f, window.y - staticHeight - totalStatsHeight - (float)totalGraphHeight));
        if (ImGui::BeginTable("flows", 9, tabFlags, tabSize)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Destination", 0, 30, FlowColID_Destination);
            ImGui::TableSetupColumn("Local", ImGuiTableColumnFlags_DefaultSort, 6, FlowColID_Local);
            ImGui::TableSetupColumn("Remote", 0, 6, FlowColID_Remote);
            ImGui::TableSetupColumn("Proto", 0, 5, FlowColID_Proto);
            ImGui::TableSetupColumn("HW", 0, 7, FlowColID_HwState);
            ImGui::TableSetupColumn("Slot", 0, 5, FlowColID_Slot);
            ImGui::TableSetupColumn("Egr/s", 0, 9, FlowColID_Rate);
            ImGui::TableSetupColumn("In", 0, 3, FlowColID_Ingress);
            ImGui::TableSetupColumn("Idle", 0, 6, FlowColID_Idle);
            ImGui::TableHeadersRow();

            if (ImGuiTableSortSpecs* sortSpecs = ImGui::TableGetSortSpecs()) {
                if (sortFlows || sortSpecs->SpecsDirty) {
                    void* selected = nullptr;
                    if (selFlow >= 0 && (std::size_t)selFlow < flowData.size())
                        selected = flowData[selFlow].get();
                    sortWithSortSpec(flowData, sortSpecs);
                    // restore previous selection
                    if (selected) {
                        selFlow = 0;
                        for (auto& flow : flowData) {
                            if (flow.get() == selected) break;
                            ++selFlow;
                        }
                    }
                    sortFlows = false;
                    sortSpecs->SpecsDirty = false;
                }
            }

            ImGuiListClipper clipper;
            clipper.Begin((int)flowData.size());
            while (clipper.Step()) {
                for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                    const auto& flow = flowData[row];
                    const auto& info = flow->info;
                    ImGui::PushID(row);
                    ImGui::TableNextRow(ImGuiTableRowFlags_None, 1.0f);

                    ImGui::TableNextColumn();
                    const int selFlags = ImGuiSelectableFlags_SpanAllColumns;
                    auto dst = std::format("{}", info.id.dst.address());
                    if (ImGui::Selectable(dst.c_str(), selFlow == row, selFlags, ImVec2(0, 1.0f))) {
                        if (selFlow == row)
                            selFlow = -1; // deselect on second click
                        else
                            selFlow = row;
                    }

                    ImGui::TableNextColumn();
                    ImGui::Text("%u", (unsigned)info.id.src.port());
                    ImGui::TableNextColumn();
                    ImGui::Text("%u", (unsigned)info.id.dst.port());

                    ImGui::TableNextColumn();
                    ImGui::Text("%s", protoToString((int)info.id.proto));

                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(toString(info.hwState));

                    ImGui::TableNextColumn();
                    if (info.slot > 0)
                        ImGui::Text("%u%s", info.slot, info.slotRefs > 1 ? "*" : "");
                    else
                        ImGui::TextUnformatted("-");

                    ImGui::TableNextColumn();
                    ImGuiSiQty(flow->egressRate());

                    ImGui::TableNextColumn();
                    if (info.dynIndex >= 0)
                        ImGui::TextUnformatted(info.ingressActive ? "yes" : "no");
                    else
                        ImGui::TextUnformatted("-");

                    ImGui::TableNextColumn();
                    ImGui::Text("%5.0fs", duration<float>(now - info.lastActive).count());
                    ImGui::PopID();
                }
            }
            ImGui::EndTable();
        }
        ImGui::SameLine();
        propertyWindow(tabSize);
    }

    // Graphs
    ImGui::SetNextItemOpen(graphsOpen);
    if ((graphsOpen = ImGui::CollapsingHeader("Graphs"))) {
        static std::array<float, RATE_HIST_LEN> egrAry, igrAry;
        std::span<float, RATE_HIST_LEN> egr(egrAry.data(), egrAry.size());
        std::span<float, RATE_HIST_LEN> igr(igrAry.data(), igrAry.size());
        auto id = [] (float x) { return x; };
        const char* egrLabel = "Egress pkt/s (NIC)";
        if (selFlow < 0 || (std::size_t)selFlow >= flowData.size()) {
            egressRate.linearize(egr, id);
        } else {
            flowData[selFlow]->rate.linearize(egr, id);
            egrLabel = "Egress pkt/s (flow)";
        }
        ingressRate.linearize(igr, id);
        plotBars(std::span<const float>(egr.data(), egr.size()), egrLabel, graphHeight);
        if (window.x >= minWidthSideBySideGraphs) {
            ImGui::SameLine();
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() - 8.0f);
        }
        plotBars(std::span<const float>(igr.data(), igr.size()), "Ingress pkt/s (NIC)", graphHeight);
    }

    // Buttons at the bottom of the screen
    ImVec2 bottom(0, window.y - 1);
    ImGui::SetCursorPos(bottom);
    drawList->AddRectFilled(bottom, ImVec2(window.x + 1, bottom.y), IM_COL32(66, 150, 250, 79));
    if (ImGui::Button("F1 Help", {10, 1}) || ImGui::IsKeyDown(TermKey::F1)) {
        showHelp = !showHelp;
    }
    ImGui::SameLine();
    if (ImGui::Button("F4 Paths", {12, 1}) || ImGui::IsKeyDown(TermKey::F4)) {
        pathSelector = !pathSelector;
        if (pathSelector && selFlow >= 0 && (std::size_t)selFlow < flowData.size()) {
            const auto& info = flowData[selFlow]->info;
            pathSel.flow = info.id;
            pathSel.paths = scitra.getPaths(pathSel.flow, info.tc);
            pathSel.selection = -1;
            pathSel.page = 0;
            if (info.path) {
                auto i = std::ranges::find(pathSel.paths, info.path->digest(), [] (auto& ptr) {
                    return ptr->digest();
                });
                if (i != pathSel.paths.end()) {
                    pathSel.selection = (int)std::distance(pathSel.paths.begin(), i);
                    pathSel.page = pathSel.selection / pathPageSize;
                }
            }
            pathSel.state = PathSelWnd::OPEN;
        } else {
            pathSel.state = PathSelWnd::NO_FLOW_SELECTED;
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("F5 Reload Policy", {19, 1}) || ImGui::IsKeyDown(TermKey::F5)) {
        ImGui::OpenPopup("Reload?");
    }
    ImGui::SameLine();
    if (ImGui::Button("F6 Refresh Paths", {19, 1}) || ImGui::IsKeyDown(TermKey::F6)) {
        if (selFlow >= 0 && (std::size_t)selFlow < flowData.size()) {
            scitra.refreshPaths(flowData[selFlow]->info.id.dst.isdAsn());
        } else {
            ImGui::OpenPopup("NoSelection");
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("F9 Remove", {12, 1}) || ImGui::IsKeyDown(TermKey::F9)) {
        if (selFlow >= 0 && (std::size_t)selFlow < flowData.size()) {
            scitra.removeFlow(flowData[selFlow]->info.id);
        } else {
            ImGui::OpenPopup("NoSelection");
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("F10 Quit", {12, 1}) || ImGui::IsKeyDown(TermKey::F10)) {
        scitra.stop();
    }

    if (ImGui::IsKeyDown('d')) {
        statsOpen = !statsOpen;
    } else if (ImGui::IsKeyDown('f')) {
        flowsOpen = !flowsOpen;
    } else if (ImGui::IsKeyDown('g')) {
        graphsOpen = !graphsOpen;
    }

    // Help pop-up
    if (showHelp) {
        ImVec2 size(82.0f, window.y - 10.0f);
        ImGui::SetNextWindowSize(size);
        ImGui::SetNextWindowPos(ImVec2(0.5f * (window.x - size.x), 0.5f * (window.y - size.y)));
        if (ImGui::Begin("Help", &showHelp, ImGuiWindowFlags_None | ImGuiWindowFlags_NoCollapse)) {
            ImGui::TextUnformatted(HELP_TEXT);
        }
        if (ImGui::IsKeyDown(ImGui::GetIO().KeyMap[ImGuiKey_Escape])) showHelp = false;
        if (ImGui::IsKeyDown(ImGui::GetIO().KeyMap[ImGuiKey_DownArrow])) {
            ImGui::SetScrollY(ImGui::GetScrollY() + 1.0f);
        } else if (ImGui::IsKeyDown(ImGui::GetIO().KeyMap[ImGuiKey_UpArrow])) {
            ImGui::SetScrollY(ImGui::GetScrollY() - 1.0f);
        }
        ImGui::End();
    }

    // Path selector pop-up
    if (pathSelector) {
        ImVec2 size(std::min(window.x - 20.0f, 160.0f), window.y - 10.0f);
        ImGui::SetNextWindowSize(size);
        ImGui::SetNextWindowPos(ImVec2(0.5f * (window.x - size.x), 0.5f * (window.y - size.y)));
        if (ImGui::Begin("Paths", &pathSelector, ImGuiWindowFlags_NoCollapse)) {
            if (pathSel.state == PathSelWnd::NO_FLOW_SELECTED) {
                ImGui::TextUnformatted("No flow selected.");
            } else {
                auto size = ImGui::GetContentRegionAvail();
                size.y -= 2;
                ImGui::BeginChild("ScrollablePaths", size);
                auto begin = (int)(pathSel.page * pathPageSize);
                auto end = std::min(begin + pathPageSize, (int)pathSel.paths.size());
                for (int i = begin; i < end; ++i) {
                    ImGui::RadioButton(std::format("Path {}: ", i).c_str(), &pathSel.selection, i);
                    if (pathSel.paths[i]->broken()) {
                        ImGui::SameLine();
                        ImGui::TextColored(ImVec4(1.f, 0.f, 0.f, 1.f), "broken");
                    }
                    if (!pathFitsDataplane(*pathSel.paths[i])) {
                        ImGui::SameLine();
                        ImGui::TextColored(ImVec4(1.f, 1.f, 0.f, 1.f), "sw only");
                    }
                    ImGui::SameLine();
                    ImGui::TextWrapped("%s", std::format("{}", *pathSel.paths[i]).c_str());
                }
                ImGui::EndChild();
            }
            ImGui::NewLine();
            if (ImGui::Button("(P)rev Page") || ImGui::IsKeyDown('p')) {
                pathSel.page = std::max(pathSel.page - 1, 0);
            }
            ImGui::SameLine();
            if (ImGui::Button("(N)ext Page") || ImGui::IsKeyDown('n')) {
                if (pathSel.paths.size() > 0) {
                    int pages = ((int)pathSel.paths.size() - 1) / pathPageSize;
                    pathSel.page = std::min(pathSel.page + 1, pages);
                }
            }
            ImGui::SameLine();
            if (ImGui::Button("Apply (Enter)") || ImGui::IsKeyDown(ImGui::GetIO().KeyMap[ImGuiKey_Enter])) {
                if (pathSel.selection >= 0 && (std::size_t)pathSel.selection < pathSel.paths.size()) {
                    pathSel.paths[pathSel.selection]->setBroken(0);
                    scitra.overrideFlowPath(pathSel.flow, pathSel.paths[pathSel.selection]);
                    // Update the displayed flow data immediately as otherwise the new path would
                    // only be reflected in the UI after the next flow data synchronization.
                    if (selFlow >= 0 && (std::size_t)selFlow < flowData.size())
                        flowData[selFlow]->info.path = pathSel.paths[pathSel.selection];
                }
                pathSel.paths.clear();
                pathSel.selection = -1;
                pathSelector = false;
            }
            if (ImGui::IsKeyDown(ImGui::GetIO().KeyMap[ImGuiKey_Escape])) pathSelector = false;
        } else {
            pathSel.paths.clear();
            pathSel.selection = -1;
            pathSel.page = 0;
        }
        ImGui::End();
    }

    // Policy reload confirmation
    if (ImGui::BeginPopup("Reload?")) {
        ImGui::Text("Reload path policy?");
        if (ImGui::Button("Yes")) {
            scitra.reloadPathPolicy();
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("No")) {
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    // No selected flow warning
    if (ImGui::BeginPopup("NoSelection")) {
        // string gets cut off early without the trailing space
        ImGui::TextColored(ImVec4(1.f, 0.f, 0.f, 1.f), "No flow selected ");
        ImGui::EndPopup();
    }

    ImGui::End();
}


// Line wrap a SCION address.
std::string wrapScAddress(const std::string_view& sv, std::size_t width)
{
    std::stringstream stream;
    std::size_t lineBegin = 0;
    std::size_t lineEnd = 0;
    std::size_t lineLength = 0;
    const std::size_t size = sv.size();

    for (std::size_t i = 0; i < size; ++i) {
        if (sv[i] == ':') lineEnd = i + 1;
        if (++lineLength > width) {
            if (lineBegin > 0) stream << '\n';
            stream << sv.substr(lineBegin, lineEnd - lineBegin);
            lineBegin = lineEnd;
            lineLength = 0;
        }
    }
    if (lineBegin < size) {
        if (lineBegin > 0) stream << '\n';
        stream << sv.substr(lineBegin, size - lineBegin);
    }
    return stream.str();
}

// Add a row to the property table.
template <typename F>
void propertyRow(const char* name, F value)
{
    ImGui::TableNextRow(ImGuiTableRowFlags_None, 1.0f);
    ImGui::TableNextColumn();
    ImGui::TextUnformatted(name);
    ImGui::TableNextColumn();
    value();
}

void ScitraTui::propertyWindow(const ImVec2& tabSize)
{
    using namespace std::chrono;
    const std::size_t propertyWidth = 33;
    auto wrapped = [&] (std::string str) {
        if (str.size() > propertyWidth) str = wrapScAddress(str, propertyWidth);
        ImGuiText(str);
    };

    if (ImGui::BeginChild("PropertyWnd", {propertiesWidth, tabSize.y}, true)) {
        if (selFlow < 0 || (std::size_t)selFlow >= flowData.size()) {
            ImGui::TextUnformatted("No flow selected");
        } else {
            int flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit;
            if (ImGui::BeginTable("Properties", 2, flags)) {
                const auto& flow = flowData[selFlow];
                const auto& info = flow->info;
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Property", ImGuiTableColumnFlags_None, 11);
                ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();

                propertyRow("Local Addr", [&] { wrapped(std::format("{}", info.id.src)); });
                propertyRow("Remote Addr", [&] { wrapped(std::format("{}", info.id.dst)); });
                propertyRow("HW State", [&] { ImGui::TextUnformatted(toString(info.hwState)); });
                propertyRow("TC", [&] { ImGui::Text("%u", (unsigned)info.tc); });

                if (info.path) {
                    propertyRow("Path", [&] {
                        ImGui::TextWrapped("%s", std::format("{}", *info.path).c_str());
                    });
                    propertyRow("Hops", [&] { ImGui::Text("%u", info.path->hopCount()); });
                    propertyRow("Expiry", [&] {
                        float expiry = std::numeric_limits<float>::infinity();
                        if (!info.path->empty()) {
                            expiry = 1e-3f * (float)duration_cast<milliseconds>(
                                info.path->expiry() - system_clock::now()).count();
                        }
                        ImGui::Text("%.1f s", expiry);
                    });
                    propertyRow("Meta MTU", [&] { ImGui::Text("%u", (unsigned)info.path->mtu()); });
                }
                propertyRow("Path MTU", [&] { ImGui::Text("%u", (unsigned)info.mtu); });
                propertyRow("Max Payload", [&] { ImGui::Text("%u", (unsigned)info.mps); });
                propertyRow("MSS", [&] { ImGui::Text("%u", (unsigned)flow->mss()); });

                propertyRow("Path Slot", [&] {
                    if (info.slot > 0)
                        ImGui::Text("%u (%u flows)", info.slot, info.slotRefs);
                    else
                        ImGui::TextUnformatted("-");
                });
                if (info.nextHopIndex && info.nextHop) {
                    propertyRow("Next Hop", [&] {
                        wrapped(std::format("{}: {}", *info.nextHopIndex, info.nextHop->br));
                    });
                    propertyRow("NH MAC", [&] { ImGuiText(std::format("{}", info.nextHop->mac)); });
                } else if (info.path) {
                    propertyRow("Next Hop", [&] { wrapped(std::format("{}", info.underlayNextHop)); });
                }
                propertyRow("Ingress Idx", [&] {
                    if (info.dynIndex >= 0)
                        ImGui::Text("%d (%s)", info.dynIndex, info.ingressActive ? "active" : "idle");
                    else
                        ImGui::TextUnformatted("- (static)");
                });
                propertyRow("SW Pkts", [&] { ImGui::Text("%" PRIu64, info.swPkts); });
                propertyRow("SW Bytes", [&] { ImGui::Text("%" PRIu64, info.swBytes); });
                propertyRow("HW Pkts", [&] { ImGui::Text("%" PRIu64, info.hwPkts); });
                propertyRow("Idle", [&] {
                    ImGui::Text("%.1f s", duration<float>(steady_clock::now() - info.lastActive).count());
                });
                propertyRow("Age", [&] {
                    ImGui::Text("%.0f s", duration<float>(steady_clock::now() - info.created).count());
                });

                ImGui::EndTable();
            }
        }
    }
    ImGui::EndChild();
}

} // anonymous namespace

void uiLoop(ScitraAlveo& app)
{
    ScitraTui{app}.run();
}
