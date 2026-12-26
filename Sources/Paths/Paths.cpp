// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>

#include "Canonique/Paths/Paths.hpp"

namespace Canonique::Tazelish
{
    std::string_view
    ScopeName(Scope scope)
    {
        return scope == Scope::kUser ? "user" : "machine";
    }

    Result<ScopePaths>
    GetScopePaths(Scope scope, const Config &config)
    {
        ScopePaths paths;
        paths.scope = scope;
        if (scope == Scope::kUser)
        {
            auto home = HomeDirectory();
            if (!home)
            {
                return Fail(home.error());
            }
            paths.stateRoot = *home / ".tazelish";
#if defined(_WIN32)
            const auto appData = GetEnvironment("APPDATA");
            if (!appData || appData->empty())
            {
                return Fail(Diag::kFilesystemError, "APPDATA is not set");
            }
            paths.binDirectory
                = PathFromText(*appData) / "Progmasoft" / "Tazelish";
#else
            paths.binDirectory = *home / ".local" / "bin";
#endif
            return paths;
        }
        if (!config.machineScope)
        {
            return Fail(Diag::kMachineScopeUnsupported,
                        "there is no machine scope on this operating system "
                        "yet; leave out `machine` to use the user scope");
        }
#if defined(_WIN32)
        const auto programData = GetEnvironment("ProgramData");
        const auto programFiles = GetEnvironment("ProgramFiles");
        if (!programData || programData->empty() || !programFiles
            || programFiles->empty())
        {
            return Fail(Diag::kFilesystemError,
                        "ProgramData or ProgramFiles is not set");
        }
        paths.stateRoot
            = PathFromText(*programData) / "Progmasoft" / "Tazelish";
        paths.binDirectory
            = PathFromText(*programFiles) / "Progmasoft" / "Tazelish";
#else
        paths.stateRoot = "/opt/Progmasoft/tazelish";
        paths.binDirectory = "/usr/local/bin";
#endif
        if (config.machineStateRoot)
        {
            paths.stateRoot = *config.machineStateRoot;
        }
        if (config.machineBinDirectory)
        {
            paths.binDirectory = *config.machineBinDirectory;
        }
        return paths;
    }

    Status
    EnsureStateLayout(const ScopePaths &paths)
    {
        const bool privateMode = paths.IsPrivate();
        for (const auto &directory : { paths.stateRoot,
                                       paths.Downloads(),
                                       paths.Temporary(),
                                       paths.Versions(),
                                       paths.UpdateHash() })
        {
            if (auto created = CreateDirectories(directory, privateMode);
                !created)
            {
                return created;
            }
        }
        return {};
    }

    Status
    RequireMutationPrivileges(Scope scope, const Config &config)
    {
        if (scope == Scope::kUser || !config.requireAdministratorForMachine
            || IsAdministrator())
        {
            return {};
        }
        return Fail(Diag::kAdministratorRequired,
                    "machine-scope changes need administrative privileges; run "
                    "the command as an administrator");
    }

    std::string_view
    TazelExecutableName()
    {
#if defined(_WIN32)
        return "tazel.exe";
#else
        return "tazel";
#endif
    }

    std::string_view
    TazelishExecutableName()
    {
#if defined(_WIN32)
        return "tazelish.exe";
#else
        return "tazelish";
#endif
    }

} // namespace Canonique::Tazelish
