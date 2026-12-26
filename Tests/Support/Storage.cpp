// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>
#include <fmt/ranges.h>
#include <optional>

#include "Canonique/Metadata/Metadata.hpp"
#include "Tests/Support/Archives.hpp"
#include "Tests/Support/Check.hpp"
#include "Tests/Support/Storage.hpp"

namespace Canonique::Tazelish::Testing
{
    namespace
    {
        std::string
        Digest(const std::string &bytes)
        {
            auto digest = Sha256Hex(bytes);
            Check(static_cast<bool>(digest), "sha256");
            return *digest;
        }
    } // namespace

    namespace
    {
        bool
        IsWindows(std::string_view rid)
        {
            return rid.substr(0, 4) == "win-";
        }
    } // namespace

    std::string
    PackageName(const std::string &version, std::string_view rid)
    {
        return fmt::format("tazel-{}-{}.{}",
                           version,
                           rid,
                           IsWindows(rid) ? "zip" : "tar.xz");
    }

    std::string
    ManifestJson(const std::string &version,
                 const std::string &package,
                 std::string_view rid)
    {
        return fmt::format(
            R"({{"$schema":"{}","schema_version":1,"version":"{}","released_at":"2026-01-01T00:00:00Z",)"
            R"("artifacts":[{{"name":"{}","type":"archive","platform":"{}","size":{},"sha256":"{}"}}]}})",
            kTazelManifestSchema,
            version,
            PackageName(version, rid),
            rid,
            package.size(),
            Digest(package));
    }

    std::string
    IndexJson(const std::vector<Release> &releases,
              const std::map<std::string, std::string> &manifests,
              unsigned long long sequence,
              const std::string &expiresAt)
    {
        TazelIndex index;
        std::vector<std::string> entries;
        for (const auto &release : releases)
        {
            auto version = ParseVersion(release.version);
            Check(static_cast<bool>(version),
                  "fixture version " + release.version);
            TazelIndexEntry entry;
            entry.version = *version;
            std::string lifecycle
                = R"("release_family":null,"channel":null,"status":null,"maintenance_since":null,"eol_at":null)";
            if (!version->IsPrerelease())
            {
                entry.channel = release.channel == "lts"    ? Channel::kLts
                                : release.channel == "elts" ? Channel::kElts
                                                            : Channel::kRolling;
                entry.status = release.status == "eol" ? SupportStatus::kEol
                               : release.status == "maintenance"
                                   ? SupportStatus::kMaintenance
                                   : SupportStatus::kActive;
                const std::string family
                    = release.family.empty()
                          ? fmt::format("{}.{}", version->major, version->minor)
                          : release.family;
                lifecycle = fmt::format(
                    R"("release_family":"{}","channel":"{}","status":"{}","maintenance_since":{},"eol_at":"{}")",
                    family,
                    release.channel,
                    release.status,
                    release.status == "maintenance"
                        ? R"("2026-01-02T00:00:00Z")"
                        : "null",
                    release.eolAt);
            }
            index.versions.push_back(entry);
            entries.push_back(fmt::format(
                R"({{"version":"{}","released_at":"2026-01-01T00:00:00Z","manifest_sha256":"{}",{}}})",
                release.version,
                Digest(manifests.at(release.version)),
                lifecycle));
        }
        std::vector<std::string> selectors;
        for (const auto selector : kAllSelectors)
        {
            const auto version = ResolveSelector(index, selector);
            selectors.push_back(fmt::format(
                R"("{}":{})",
                SelectorName(selector),
                version ? fmt::format("\"{}\"", ToString(*version)) : "null"));
        }
        return fmt::format(
            R"({{"$schema":"{}","schema_version":1,"sequence":{},"generated_at":"2026-01-01T00:00:00Z",)"
            R"("expires_at":"{}","selectors":{{{}}},"versions":[{}]}})",
            kTazelIndexSchema,
            sequence,
            expiresAt,
            fmt::join(selectors, ","),
            fmt::join(entries, ","));
    }

    void
    Storage::Add(Release release)
    {
        if (release.package.empty())
        {
            release.package = TazelPackage(
                fmt::format("tazel-{}-{}", release.version, rid),
                release.version,
                IsWindows(rid) ? PackageFormat::kZip : PackageFormat::kTarXz);
        }
        releases_.push_back(std::move(release));
    }

    void
    Storage::Sign(const std::string &path,
                  const std::string &content,
                  std::string_view keySet)
    {
        files[path] = content;
        files[path + ".sig"] = DualSign(keySet, content);
    }

    void
    Storage::Publish(unsigned long long sequence,
                     std::string_view keySet,
                     const std::string &expiresAt)
    {
        std::map<std::string, std::string> manifests;
        for (const auto &release : releases_)
        {
            const std::string root
                = fmt::format("tazel/versions/{}/", release.version);
            manifests[release.version]
                = ManifestJson(release.version, release.package, rid);
            Sign(root + "manifest.json", manifests[release.version], keySet);
            files[root + PackageName(release.version, rid)] = release.package;
        }
        Sign("tazel/index.json",
             IndexJson(releases_, manifests, sequence, expiresAt),
             keySet);
    }

    Reply
    Storage::Serve(const std::string &path) const
    {
        const auto found = files.find(path);
        return found == files.end() ? Respond("not found", "404 Not Found")
                                    : Respond(found->second);
    }

} // namespace Canonique::Tazelish::Testing
