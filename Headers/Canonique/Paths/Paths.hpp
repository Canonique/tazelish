// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <string_view>

#include "Canonique/Config/Config.hpp"
#include "Canonique/Error/Error.hpp"
#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish
{
    enum class Scope : std::uint8_t
    {
        kUser,
        kMachine,
    };

    std::string_view
    ScopeName(Scope scope);

    /// The state root and executable directory of one scope (Architecture.md
    /// §5.1).
    struct ScopePaths
    {
        Scope scope = Scope::kUser;
        fs::path stateRoot;
        fs::path binDirectory;

        fs::path
        Downloads() const
        {
            return stateRoot / "downloads";
        }
        fs::path
        Temporary() const
        {
            return stateRoot / "tmp";
        }
        fs::path
        Versions() const
        {
            return stateRoot / "versions";
        }
        fs::path
        UpdateHash() const
        {
            return stateRoot / "update-hash";
        }
        fs::path
        SelectorsFile() const
        {
            return stateRoot / "selectors.json";
        }
        /// The user's config.txt; it exists only in the user scope.
        fs::path
        ConfigFile() const
        {
            return stateRoot / "config.txt";
        }
        /// The last accepted index sequence per product (rollback protection,
        /// Architecture.md §13.1).
        fs::path
        SequencesFile() const
        {
            return stateRoot / "sequences.json";
        }
        /// The interprocess lock of the scope.
        fs::path
        LockFile() const
        {
            return Temporary() / "tazelish.lock";
        }
        bool
        IsPrivate() const
        {
            return scope == Scope::kUser;
        }
    };

    Result<ScopePaths>
    GetScopePaths(Scope scope, const Config &config);

    /// Creates the state root and its directories with the scope's permissions.
    /// Machine scope requires an administrator.
    Status
    EnsureStateLayout(const ScopePaths &paths);

    /// Fails with E0103 when a machine-scope mutation runs without
    /// administrative privileges.
    Status
    RequireMutationPrivileges(Scope scope, const Config &config);

    /// The executable file names: tazel / tazelish, with .exe on Windows.
    std::string_view
    TazelExecutableName();
    std::string_view
    TazelishExecutableName();

} // namespace Canonique::Tazelish
