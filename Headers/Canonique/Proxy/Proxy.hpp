// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <optional>
#include <string>
#include <vector>

#include "Canonique/Config/Config.hpp"

namespace Canonique::Tazelish
{
    /// The only argument the proxy reads: a leading +<version>. Everything else
    /// goes to Tazel unchanged.
    struct ProxyInvocation
    {
        std::optional<std::string> versionOverride;
        std::vector<std::string> arguments;
    };

    ProxyInvocation
    SplitProxyArguments(std::vector<std::string> arguments);

    /// The `tazel` entry point (Architecture.md §6): selects a version,
    /// installs it on demand and launches it. All of Tazelish's own output goes
    /// to stderr. On Unix it returns only when Tazel was not launched.
    int
    RunProxy(const Config &config, std::vector<std::string> arguments);

} // namespace Canonique::Tazelish
