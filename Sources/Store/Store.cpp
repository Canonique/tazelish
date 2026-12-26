// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <fmt/format.h>

#include "Canonique/Archive/Archive.hpp"
#include "Canonique/Cache/Cache.hpp"
#include "Canonique/Remote/Remote.hpp"
#include "Canonique/Store/Selectors.hpp"
#include "Canonique/Store/Store.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        fs::path
        ExecutableIn(const fs::path &directory)
        {
            return directory / "bin" / PathFromText(TazelExecutableName());
        }

        Status
        CheckInterrupted()
        {
            if (CancellationRequested())
            {
                return Fail(
                    Diag::kInterrupted,
                    "interrupted before the installation was published");
            }
            return {};
        }

        /// Removes staging left by a process that was killed; only the lock
        /// holder stages, so nothing live is removed.
        void
        RemoveStaleStaging(const ScopePaths &paths)
        {
            std::error_code error;
            for (fs::directory_iterator it(paths.Temporary(), error), end;
                 !error && it != end;
                 it.increment(error))
            {
                if (StartsWith(PathText(it->path().filename()), "tazel-"))
                {
                    std::error_code ignored;
                    fs::remove_all(it->path(), ignored);
                }
            }
        }
    } // namespace

    std::optional<Installation>
    FindInstallation(const ScopePaths &paths,
                     const HostPlatform &platform,
                     const Version &version)
    {
        Installation installation;
        installation.version = version;
        installation.scope = paths.scope;
        installation.directory
            = paths.Versions()
              / PackageDirectoryName(Product::kTazel, version, Rid(platform));
        if (!PathExists(installation.directory))
        {
            return std::nullopt;
        }
        installation.executable = ExecutableIn(installation.directory);
        installation.healthy = IsExecutableFile(installation.executable);
        return installation;
    }

    Result<std::vector<Installation>>
    ListInstallations(const ScopePaths &paths, const HostPlatform &platform)
    {
        std::vector<Installation> installations;
        if (!PathExists(paths.Versions()))
        {
            return installations;
        }
        const std::string prefix = "tazel-";
        const std::string suffix = fmt::format("-{}", Rid(platform));
        std::error_code error;
        for (fs::directory_iterator it(paths.Versions(), error), end;
             !error && it != end;
             it.increment(error))
        {
            const std::string name = PathText(it->path().filename());
            if (!StartsWith(name, prefix) || !EndsWith(name, suffix)
                || name.size() <= prefix.size() + suffix.size())
            {
                continue;
            }
            // A musl RID also ends like nothing else does, because the version
            // in the middle must parse.
            const auto version = ParseVersion(std::string_view(name).substr(
                prefix.size(),
                name.size() - prefix.size() - suffix.size()));
            if (!version)
            {
                continue;
            }
            if (auto installation = FindInstallation(paths, platform, *version))
            {
                installations.push_back(std::move(*installation));
            }
        }
        if (error)
        {
            return Fail(
                FilesystemFailure("could not list", paths.Versions(), error));
        }
        std::sort(installations.begin(),
                  installations.end(),
                  [](const Installation &left, const Installation &right) {
                      return left.version < right.version;
                  });
        return installations;
    }

    Error
    CorruptInstallationError(const Installation &installation)
    {
        const std::string scope
            = installation.scope == Scope::kMachine ? "machine " : "";
        const std::string version = ToString(installation.version);
        return Error{
            Diag::kCorruptInstallation,
            fmt::format(
                "the installation of Tazel {} at {} is corrupt: {} is missing "
                "or not executable; repair "
                "it with `tazelish {}remove {}` and `tazelish {}install {}`",
                version,
                PathText(installation.directory),
                PathText(installation.executable),
                scope,
                version,
                scope,
                version),
            { { "version", version },
              { "path", PathText(installation.directory) } }
        };
    }

    Store::Store(const Config &config,
                 ScopePaths paths,
                 HostInfo host,
                 Reporter &reporter)
        : config_(config)
        , paths_(std::move(paths))
        , host_(host)
        , reporter_(reporter)
    {}

    Result<FileLock>
    Store::PrepareMutation()
    {
        if (auto allowed = RequireMutationPrivileges(paths_.scope, config_);
            !allowed)
        {
            return Fail(allowed.error());
        }
        if (auto layout = EnsureStateLayout(paths_); !layout)
        {
            return Fail(layout.error());
        }
        auto lock = FileLock::Acquire(paths_.LockFile());
        if (lock)
        {
            RemoveStaleStaging(paths_);
        }
        return lock;
    }

    Result<Version>
    Store::ResolveOnline(const TazelIndex &index,
                         const VersionRequest &request) const
    {
        if (const auto *selector = request.AsSelector())
        {
            const auto resolved = ResolveSelector(index, *selector);
            if (!resolved)
            {
                return Fail(
                    Diag::kSelectorUnresolved,
                    fmt::format(
                        "no published Tazel version is eligible for '{}'",
                        SelectorName(*selector)));
            }
            return *resolved;
        }
        return *request.AsVersion();
    }

    Result<InstallOutcome>
    Store::InstallLocked(const Version &version, const TazelIndex &index)
    {
        const std::string text = ToString(version);
        const TazelIndexEntry *entry = index.Find(version);
        if (auto existing = FindInstallation(paths_, host_.platform, version))
        {
            if (!existing->healthy)
            {
                return Fail(CorruptInstallationError(*existing));
            }
            return InstallOutcome{ std::move(*existing), true };
        }
        if (entry == nullptr)
        {
            return Fail(Diag::kVersionNotPublished,
                        fmt::format("Tazel {} is not published", text));
        }
        if (entry->IsEol())
        {
            reporter_.Warning(
                fmt::format("Tazel {} has reached end of life and receives "
                            "critical security fixes only",
                            text));
        }

        MetadataClient client(config_, paths_, reporter_);
        auto manifest = client.FetchManifest(Product::kTazel,
                                             version,
                                             entry->manifestSha256);
        if (!manifest)
        {
            return Fail(manifest.error());
        }
        if (manifest->releasedAt != entry->releasedAt)
        {
            return Fail(Diag::kManifestMismatch,
                        fmt::format("the manifest of Tazel {} and the index "
                                    "disagree on its release time",
                                    text));
        }
        const std::string_view rid = Rid(host_.platform);
        const Artifact *package
            = manifest->FindPackage(rid, ArtifactType::kArchive);
        if (package == nullptr)
        {
            return Fail(
                Diag::kPackageUnavailable,
                fmt::format("Tazel {} has no package for {}", text, rid));
        }

        CacheRequest request;
        request.url
            = client.PackageUrl(Product::kTazel, version, package->name);
        request.sha256 = package->sha256;
        request.size = package->size;
        request.label = package->name;
        auto cached = EnsureCached(paths_,
                                   request,
                                   client.BaseHttpOptions(),
                                   reporter_);
        if (!cached)
        {
            return Fail(cached.error());
        }

        const std::string name
            = PackageDirectoryName(Product::kTazel, version, rid);
        const fs::path staging
            = paths_.Temporary() / (name + "-" + UniqueSuffix());
        const auto discard = [&](Error error) {
            std::error_code ignored;
            fs::remove_all(staging, ignored);
            return Fail(std::move(error));
        };
        const PackageFormat format = host_.platform.os == OsKind::kWindows
                                         ? PackageFormat::kZip
                                         : PackageFormat::kTarXz;
        if (auto extracted = ExtractPackage(*cached, staging, name, format);
            !extracted)
        {
            return discard(extracted.error());
        }
        if (!IsExecutableFile(ExecutableIn(staging)))
        {
            return discard(Error{ Diag::kInvalidPackageLayout,
                                  fmt::format("{} has no executable bin/{}",
                                              package->name,
                                              TazelExecutableName()),
                                  {} });
        }
        if (auto alive = CheckInterrupted(); !alive)
        {
            return discard(alive.error());
        }
        // The commit point (Architecture.md §6.3): one rename publishes the
        // complete version directory.
        const fs::path destination = paths_.Versions() / name;
        if (auto published = RenameAtomic(staging, destination); !published)
        {
            return discard(
                Error{ Diag::kPublishFailed, published.error().message, {} });
        }
        auto installation = FindInstallation(paths_, host_.platform, version);
        if (!installation)
        {
            return Fail(Diag::kPublishFailed,
                        fmt::format("{} disappeared after it was published",
                                    PathText(destination)));
        }
        return InstallOutcome{ std::move(*installation), false };
    }

    Status
    Store::Record(Selector selector, const Version &version)
    {
        auto selectors = ReadSelectors(paths_);
        if (!selectors)
        {
            return Fail(selectors.error());
        }
        const auto found = selectors->find(selector);
        if (found != selectors->end() && found->second == version)
        {
            return {};
        }
        (*selectors)[selector] = version;
        return WriteSelectors(paths_, *selectors);
    }

    Result<InstallOutcome>
    Store::Install(const VersionRequest &request)
    {
        if (auto supported = CheckMinimum(host_); !supported)
        {
            return Fail(supported.error());
        }
        auto lock = PrepareMutation();
        if (!lock)
        {
            return Fail(lock.error());
        }
        // A fixed version that is already usable needs no network at all.
        if (const auto *version = request.AsVersion())
        {
            if (auto existing
                = FindInstallation(paths_, host_.platform, *version))
            {
                if (!existing->healthy)
                {
                    return Fail(CorruptInstallationError(*existing));
                }
                return InstallOutcome{ std::move(*existing), true };
            }
        }
        // Damaged selector state is reported before anything is downloaded, not
        // after.
        if (auto selectors = ReadSelectors(paths_); !selectors)
        {
            return Fail(selectors.error());
        }
        MetadataClient client(config_, paths_, reporter_);
        auto index = client.FetchTazelIndex();
        if (!index)
        {
            return Fail(index.error());
        }
        auto version = ResolveOnline(*index, request);
        if (!version)
        {
            return Fail(version.error());
        }
        auto outcome = InstallLocked(*version, *index);
        if (!outcome)
        {
            return outcome;
        }
        if (const auto *selector = request.AsSelector())
        {
            if (auto recorded = Record(*selector, *version); !recorded)
            {
                return Fail(recorded.error());
            }
        }
        return outcome;
    }

    Result<InstallOutcome>
    Store::EnsureSelected(const VersionRequest &request,
                          const ScopePaths &machine)
    {
        if (auto supported = CheckMinimum(host_); !supported)
        {
            return Fail(supported.error());
        }
        auto lock = PrepareMutation();
        if (!lock)
        {
            return Fail(lock.error());
        }
        std::optional<Version> version;
        bool recordNeeded = false;
        if (const auto *fixed = request.AsVersion())
        {
            version = *fixed;
        }
        else
        {
            for (const ScopePaths *scope :
                 { static_cast<const ScopePaths *>(&paths_), &machine })
            {
                auto selectors = ReadSelectors(*scope);
                if (!selectors)
                {
                    return Fail(selectors.error());
                }
                if (const auto found = selectors->find(*request.AsSelector());
                    found != selectors->end())
                {
                    version = found->second;
                    break;
                }
            }
            recordNeeded = !version;
        }

        std::optional<InstallOutcome> outcome;
        std::optional<TazelIndex> index;
        const auto fetch = [&]() {
            MetadataClient client(config_, paths_, reporter_);
            return client.FetchTazelIndex();
        };
        if (!version)
        {
            auto fetched = fetch();
            if (!fetched)
            {
                return Fail(fetched.error());
            }
            index = std::move(*fetched);
            auto resolved = ResolveOnline(*index, request);
            if (!resolved)
            {
                return Fail(resolved.error());
            }
            version = *resolved;
        }
        // Another process may have finished while this one waited for the lock.
        for (const ScopePaths *scope :
             { static_cast<const ScopePaths *>(&paths_), &machine })
        {
            if (auto existing
                = FindInstallation(*scope, host_.platform, *version))
            {
                if (!existing->healthy)
                {
                    return Fail(CorruptInstallationError(*existing));
                }
                outcome = InstallOutcome{ std::move(*existing), true };
                break;
            }
        }
        if (!outcome)
        {
            if (!index)
            {
                auto fetched = fetch();
                if (!fetched)
                {
                    return Fail(fetched.error());
                }
                index = std::move(*fetched);
            }
            auto installed = InstallLocked(*version, *index);
            if (!installed)
            {
                return installed;
            }
            outcome = std::move(*installed);
        }
        if (recordNeeded)
        {
            if (auto recorded = Record(*request.AsSelector(), *version);
                !recorded)
            {
                return Fail(recorded.error());
            }
        }
        return std::move(*outcome);
    }

    Status
    Store::Update(const std::optional<VersionRequest> &request)
    {
        if (auto supported = CheckMinimum(host_); !supported)
        {
            return supported;
        }
        auto lock = PrepareMutation();
        if (!lock)
        {
            return Fail(lock.error());
        }
        if (request && !request->IsSelector())
        {
            const Version &version = *request->AsVersion();
            const auto existing
                = FindInstallation(paths_, host_.platform, version);
            if (!existing)
            {
                return Fail(
                    Diag::kVersionNotInstalled,
                    fmt::format("Tazel {} is not installed in the {} scope",
                                ToString(version),
                                ScopeName(paths_.scope)));
            }
            if (!existing->healthy)
            {
                return Fail(CorruptInstallationError(*existing));
            }
            reporter_.Info(
                fmt::format("{} is a fixed version; there is nothing to update",
                            ToString(version)));
            return {};
        }

        auto selectors = ReadSelectors(paths_);
        if (!selectors)
        {
            return Fail(selectors.error());
        }
        std::vector<Selector> targets;
        if (request)
        {
            const Selector selector = *request->AsSelector();
            if (selectors->count(selector) == 0)
            {
                return Fail(Diag::kVersionNotInstalled,
                            fmt::format("'{}' is not recorded in the {} scope",
                                        SelectorName(selector),
                                        ScopeName(paths_.scope)));
            }
            targets.push_back(selector);
        }
        else
        {
            for (const auto &[selector, version] : *selectors)
            {
                targets.push_back(selector);
            }
        }
        if (targets.empty())
        {
            reporter_.Info(
                "no selector is recorded; there is nothing to update");
            return {};
        }

        MetadataClient client(config_, paths_, reporter_);
        auto index = client.FetchTazelIndex();
        if (!index)
        {
            return Fail(index.error());
        }
        for (const Selector selector : targets)
        {
            const auto newest = ResolveSelector(*index, selector);
            if (!newest)
            {
                reporter_.Warning(
                    fmt::format("no published version is eligible for '{}'; "
                                "the record is kept",
                                SelectorName(selector)),
                    Diag::kSelectorUnresolved);
                continue;
            }
            auto outcome = InstallLocked(*newest, *index);
            if (!outcome)
            {
                return Fail(outcome.error());
            }
            const Version previous = (*selectors)[selector];
            if (previous == *newest && outcome->alreadyInstalled)
            {
                reporter_.Info(fmt::format("{} is up to date at {}",
                                           SelectorName(selector),
                                           ToString(previous)));
                continue;
            }
            if (auto recorded = Record(selector, *newest); !recorded)
            {
                return recorded;
            }
            reporter_.Success(fmt::format("{}: {} -> {}",
                                          SelectorName(selector),
                                          ToString(previous),
                                          ToString(*newest)));
        }
        return {};
    }

    Status
    Store::Remove(const Version &version)
    {
        if (auto allowed = RequireMutationPrivileges(paths_.scope, config_);
            !allowed)
        {
            return allowed;
        }
        const auto notInstalled = [&] {
            return Fail(Diag::kVersionNotInstalled,
                        fmt::format("Tazel {} is not installed in the {} scope",
                                    ToString(version),
                                    ScopeName(paths_.scope)));
        };
        // Checked before the lock too, so that a wrong version does not create
        // the state root.
        if (!FindInstallation(paths_, host_.platform, version))
        {
            return notInstalled();
        }
        auto lock = PrepareMutation();
        if (!lock)
        {
            return Fail(lock.error());
        }
        const auto installation
            = FindInstallation(paths_, host_.platform, version);
        if (!installation)
        {
            return notInstalled();
        }
        // Renamed away first, so that an interrupted removal leaves no half
        // version behind.
        const fs::path discarded
            = paths_.Temporary()
              / (PathText(installation->directory.filename()) + "-removed-"
                 + UniqueSuffix());
        if (auto renamed = RenameAtomic(installation->directory, discarded);
            !renamed)
        {
            return renamed;
        }
        return RemoveAll(discarded);
    }

} // namespace Canonique::Tazelish
