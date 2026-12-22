// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <optional>
#include <string>
#include <vector>

#include "Canonique/Config/Config.hpp"
#include "Canonique/Error/Error.hpp"
#include "Canonique/Host/Host.hpp"
#include "Canonique/Metadata/Metadata.hpp"
#include "Canonique/Output/Output.hpp"
#include "Canonique/Paths/Paths.hpp"
#include "Canonique/Version/Version.hpp"

namespace Canonique::Tazelish
{
    /// An installed Tazel: a version directory of the host's RID in one scope.
    struct Installation
    {
        Version version;
        Scope scope = Scope::kUser;
        fs::path directory;
        fs::path executable;
        /// False when the directory exists but bin/tazel cannot be run
        /// (Architecture.md §6.3, corrupt installation).
        bool healthy = false;
    };

    /// The installation of a version in a scope, healthy or not; std::nullopt
    /// when its directory is absent.
    std::optional<Installation>
    FindInstallation(const ScopePaths &paths,
                     const HostPlatform &platform,
                     const Version &version);

    /// The installed versions of a scope for the host, oldest first. A missing
    /// state root is an empty list.
    Result<std::vector<Installation>>
    ListInstallations(const ScopePaths &paths, const HostPlatform &platform);

    /// E5004 with the repair instructions for the scope.
    Error
    CorruptInstallationError(const Installation &installation);

    struct InstallOutcome
    {
        Installation installation;
        bool alreadyInstalled = false;
    };

    /// The installation, update and removal of Tazel versions in one scope.
    /// Every mutation holds the scope's interprocess lock.
    class Store
    {
    public:
        Store(const Config &config,
              ScopePaths paths,
              HostInfo host,
              Reporter &reporter);

        /// `tazelish install`: a selector is resolved with the verified index,
        /// a usable installation is not downloaded again, and the selector is
        /// recorded after success.
        Result<InstallOutcome>
        Install(const VersionRequest &request);

        /// The proxy's automatic installation into this (user) scope: under the
        /// lock, the recorded selector and the installations of both scopes are
        /// read again before anything is downloaded.
        Result<InstallOutcome>
        EnsureSelected(const VersionRequest &request,
                       const ScopePaths &machine);

        /// `tazelish update`: advances recorded selectors; a fixed version is
        /// never advanced.
        Status
        Update(const std::optional<VersionRequest> &request);

        /// `tazelish remove`: recorded selectors are kept, so that none is
        /// silently redirected.
        Status
        Remove(const Version &version);

    private:
        Result<FileLock>
        PrepareMutation();
        /// Downloads, verifies, extracts and publishes one version listed by
        /// the index. The lock is held.
        Result<InstallOutcome>
        InstallLocked(const Version &version, const TazelIndex &index);
        Status
        Record(Selector selector, const Version &version);
        Result<Version>
        ResolveOnline(const TazelIndex &index,
                      const VersionRequest &request) const;

        Config config_;
        ScopePaths paths_;
        HostInfo host_;
        Reporter &reporter_;
    };

} // namespace Canonique::Tazelish
