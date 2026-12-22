// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "Canonique/Cli/CommandLine.hpp"
#include "Canonique/Error/Error.hpp"

namespace Canonique::Tazelish
{
    /// The single source of truth for `help`, `doc cli` and shell completion.
    struct CommandHelp
    {
        /// The command words, such as "machine install".
        std::string_view path;
        /// What follows the words, such as "<version>"; may be empty.
        std::string_view arguments;
        std::string_view summary;
        /// Behavior, defaults, restrictions and examples, for --long.
        std::string_view details;
        /// The command's own options, one per line; the common output options
        /// are added to every command.
        std::string_view options = {};
    };

    /// What the `self` library registers with the command table; empty in a
    /// `--//:self=false` build.
    struct SelfCommands
    {
        std::vector<CommandHelp> help;
        std::function<Status(SelfAction)> run;
    };

    std::vector<CommandHelp>
    AllCommands(const SelfCommands &self);

    /// The help of a command, a group (machine, remote, self) or, with an empty
    /// topic, of Tazelish. E0010 otherwise.
    Result<std::string>
    RenderHelp(const std::vector<CommandHelp> &commands,
               const std::vector<std::string> &topic,
               Detail detail);

    /// The completion script of a shell for `tazelish` and the `+<version>`
    /// argument of `tazel`.
    std::string
    RenderCompletion(const std::vector<CommandHelp> &commands,
                     Shell shell,
                     const std::vector<std::string_view> &docSubjects);

} // namespace Canonique::Tazelish
