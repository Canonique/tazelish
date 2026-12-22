// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Output/Output.hpp"
#include "Canonique/Paths/Paths.hpp"
#include "Canonique/Version/Version.hpp"

namespace Canonique::Tazelish
{
    /// The length of a help or explanation: --short, the unflagged medium form,
    /// or --long.
    enum class Detail : std::uint8_t
    {
        kShort,
        kMedium,
        kLong,
    };

    enum class LicenseFormat : std::uint8_t
    {
        kText,
        kMarkdown,
        kReStructuredText,
    };

    enum class Shell : std::uint8_t
    {
        kBash,
        kZsh,
        kFish,
        kPowerShell,
    };

    enum class SelfAction : std::uint8_t
    {
        kUpdate,
        kRemove,
        kPurge,
    };

    struct InstallCommand
    {
        Scope scope;
        VersionRequest request;
    };

    struct UpdateCommand
    {
        Scope scope;
        std::optional<VersionRequest> request;
    };

    struct RemoveCommand
    {
        Scope scope;
        Version version;
    };

    struct ListCommand
    {
        Scope scope;
    };

    struct RemoteListCommand
    {};

    struct RemoteGetCommand
    {
        VersionRequest request;
    };

    /// `use` writes tazelish.txt, `default` the user's config.txt.
    struct SelectCommand
    {
        bool userDefault;
        VersionRequest request;
        bool force;
    };

    struct ValidateCommand
    {
        bool userOnly;
    };

    struct ShowCommand
    {};

    struct VersionCommand
    {};

    struct HelpCommand
    {
        /// The command words, such as {"machine", "install"}; empty for the
        /// general help.
        std::vector<std::string> topic;
        Detail detail;
    };

    struct DocCommand
    {
        std::vector<std::string> subject;
        Detail detail;
    };

    struct LicenseCommand
    {
        LicenseFormat format;
    };

    struct ExplainCommand
    {
        std::string code;
        Detail detail;
    };

    struct CompletionCommand
    {
        Shell shell;
    };

    struct SelfCommand
    {
        SelfAction action;
    };

    using Command = std::variant<InstallCommand,
                                 UpdateCommand,
                                 RemoveCommand,
                                 ListCommand,
                                 RemoteListCommand,
                                 RemoteGetCommand,
                                 SelectCommand,
                                 ValidateCommand,
                                 ShowCommand,
                                 VersionCommand,
                                 HelpCommand,
                                 DocCommand,
                                 LicenseCommand,
                                 ExplainCommand,
                                 CompletionCommand,
                                 SelfCommand>;

    /// A parsed `tazelish` command line. The output options are filled in even
    /// when the command is wrong, so that the usage error is reported in the
    /// requested format.
    struct CommandLine
    {
        OutputOptions output;
        Result<Command> command;
    };

    /// Parses the arguments after the program name. `selfCommands` says whether
    /// this build has the `self` group.
    CommandLine
    ParseCommandLine(const std::vector<std::string> &arguments,
                     bool selfCommands);

} // namespace Canonique::Tazelish
