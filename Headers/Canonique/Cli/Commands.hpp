// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "Canonique/Cli/Help.hpp"
#include "Canonique/Config/Config.hpp"

namespace Canonique::Tazelish
{
    inline constexpr std::string_view kTazelishVersion = "0.1.0";

    /// The `tazelish` entry point: parses the arguments after the program name,
    /// runs the command and returns the exit code of Architecture.md §8.6 (130
    /// or 143 when a signal interrupted it).
    int
    RunManagement(const Config &config,
                  const std::vector<std::string> &arguments,
                  const SelfCommands &self);

    /// The whole program: `tazel` is the proxy, any other name is the
    /// management command line.
    int
    RunTazelish(const Config &config,
                int argc,
                char **argv,
                const SelfCommands &self);

} // namespace Canonique::Tazelish
