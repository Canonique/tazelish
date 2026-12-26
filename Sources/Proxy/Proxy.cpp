// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>

#include "Canonique/Output/Output.hpp"
#include "Canonique/Paths/Paths.hpp"
#include "Canonique/Platform/Platform.hpp"
#include "Canonique/Proxy/Proxy.hpp"
#include "Canonique/Selection/Selection.hpp"
#include "Canonique/Store/Selectors.hpp"
#include "Canonique/Store/Store.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        /// The installation to run, installing it first when allowed and
        /// needed.
        Result<Installation>
        Locate(const Config &config,
               const std::optional<std::string> &versionOverride,
               Reporter &reporter)
        {
            // Read first, so that a wrong value is reported even while nothing
            // needs installing (Architecture.md §6.3).
            auto autoInstall
                = ParseAutoInstall(GetEnvironment("TAZELISH_AUTO_INSTALL"));
            if (!autoInstall)
            {
                return Fail(autoInstall.error());
            }
            auto user = GetScopePaths(Scope::kUser, config);
            if (!user)
            {
                return Fail(user.error());
            }
            // Without a machine scope there is the user's alone to read.
            auto machine = GetScopePaths(config.machineScope ? Scope::kMachine
                                                             : Scope::kUser,
                                         config);
            if (!machine)
            {
                return Fail(machine.error());
            }
            auto directory = CurrentDirectory();
            if (!directory)
            {
                return Fail(directory.error());
            }
            auto selection = FindSelection(versionOverride,
                                           GetEnvironment(kVersionEnvironment),
                                           *directory,
                                           *user);
            if (!selection)
            {
                return Fail(selection.error());
            }
            const std::optional<Selection> &selected = *selection;
            if (!selected)
            {
                return Fail(Diag::kNoSelection,
                            "no Tazel version is selected; run `tazelish use "
                            "<version>` in the project or "
                            "`tazelish default <version>`");
            }
            const VersionRequest request = selected->request;
            auto host = HostFor(config);
            if (!host)
            {
                return Fail(host.error());
            }

            std::optional<Version> version;
            if (const auto *fixed = request.AsVersion())
            {
                version = *fixed;
            }
            else
            {
                for (const ScopePaths *scope : { &*user, &*machine })
                {
                    auto selectors = ReadSelectors(*scope);
                    if (!selectors)
                    {
                        return Fail(selectors.error());
                    }
                    if (const auto found
                        = selectors->find(*request.AsSelector());
                        found != selectors->end())
                    {
                        version = found->second;
                        break;
                    }
                }
            }
            if (version)
            {
                for (const ScopePaths *scope : { &*user, &*machine })
                {
                    if (auto installation
                        = FindInstallation(*scope, host->platform, *version))
                    {
                        if (!installation->healthy)
                        {
                            return Fail(
                                CorruptInstallationError(*installation));
                        }
                        return std::move(*installation);
                    }
                }
            }

            const std::string wanted
                = version ? ToString(*version) : ToString(request);
            if (!*autoInstall)
            {
                return Fail(Error{
                    Diag::kAutoInstallDisabled,
                    fmt::format("Tazel {} is not installed and "
                                "TAZELISH_AUTO_INSTALL disables automatic "
                                "installation; run `tazelish install {}`",
                                wanted,
                                wanted),
                    { { "version", wanted } } });
            }
            InstallCancellationHandlers();
            reporter.Info(
                fmt::format("Tazel {} is not installed; installing it",
                            wanted));
            Store store(config, *user, *host, reporter);
            auto outcome = store.EnsureSelected(request, *machine);
            if (!outcome)
            {
                if (outcome.error().code == Diag::kInterrupted)
                {
                    return Fail(outcome.error());
                }
                reporter.Error(outcome.error());
                return Fail(Diag::kAutoInstallFailed,
                            fmt::format("could not install Tazel {} "
                                        "automatically; nothing was launched",
                                        wanted));
            }
            return std::move(outcome->installation);
        }
    } // namespace

    ProxyInvocation
    SplitProxyArguments(std::vector<std::string> arguments)
    {
        ProxyInvocation invocation;
        if (!arguments.empty() && !arguments.front().empty()
            && arguments.front().front() == '+')
        {
            invocation.versionOverride = arguments.front().substr(1);
            arguments.erase(arguments.begin());
        }
        invocation.arguments = std::move(arguments);
        return invocation;
    }

    int
    RunProxy(const Config &config, std::vector<std::string> arguments)
    {
        Reporter reporter(OutputOptions{}, true);
        const ProxyInvocation invocation
            = SplitProxyArguments(std::move(arguments));
        auto installation
            = Locate(config, invocation.versionOverride, reporter);
        if (CancellationRequested())
        {
            // Whatever was published stays; Tazel is not started
            // (Architecture.md §6.3).
            reporter.Error(Error{ Diag::kInterrupted,
                                  "interrupted; Tazel was not started",
                                  {} });
            return CancellationExitStatus();
        }
        if (!installation)
        {
            reporter.Error(installation.error());
            return static_cast<int>(IsUsageError(installation.error().code)
                                        ? ExitCode::kUsage
                                        : ExitCode::kFailure);
        }
        auto status
            = ExecuteProgram(installation->executable, invocation.arguments);
        if (!status)
        {
            reporter.Error(status.error());
            return static_cast<int>(ExitCode::kFailure);
        }
        return *status;
    }

} // namespace Canonique::Tazelish
