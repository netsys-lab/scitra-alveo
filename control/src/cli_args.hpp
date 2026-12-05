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

#pragma once

#include <spdlog/spdlog.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>


enum class DataplaneType
{
    Alveo,
    Mock,
};

struct Arguments
{
    bool tui = false;

    std::string publicAddress;
    std::string publicInterface;

    DataplaneType dataplane = DataplaneType::Alveo;
    std::string sysfile;

    std::string sciond = "127.0.0.1:30255";
    unsigned int sciondRetries = 0;
    unsigned int sciondDelay = 0;

    bool enableScmpDispatch = false;
    std::vector<std::uint16_t> ports;

    int underlayMtu = 0;

    /// Seconds without packets after which a flow is removed.
    unsigned int flowTimeout = 120;
    /// Seconds between reading activity counters from the data plane.
    unsigned int pollInterval = 5;
    /// Do not modify the host's addresses, routes, and neighbor entries.
    bool noHostConfig = false;

    std::filesystem::path policy;
    std::filesystem::path pidfile;

    spdlog::level::level_enum logLevel = spdlog::level::warn;
    std::filesystem::path logFile;
};
