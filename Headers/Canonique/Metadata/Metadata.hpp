// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Time/Time.hpp"
#include "Canonique/Version/Version.hpp"

namespace Canonique::Tazelish
{
    enum class Product : std::uint8_t
    {
        kTazel,
        kTazelish,
    };

    std::string_view
    ProductName(Product product);

    /// The schema URLs of Architecture.md §12.1.
    inline constexpr std::string_view kTazelIndexSchema
        = "https://schemastore.progmasoft.com/tazel-release-index.json";
    inline constexpr std::string_view kTazelManifestSchema
        = "https://schemastore.progmasoft.com/tazel-release-manifest.json";
    inline constexpr std::string_view kTazelishIndexSchema
        = "https://schemastore.progmasoft.com/tazelish-release-index.json";
    inline constexpr std::string_view kTazelishManifestSchema
        = "https://schemastore.progmasoft.com/tazelish-release-manifest.json";
    /// The only schema_version this release understands.
    inline constexpr std::uint64_t kSchemaVersion = 1;

    enum class Channel : std::uint8_t
    {
        kRolling,
        kLts,
        kElts,
    };

    enum class SupportStatus : std::uint8_t
    {
        kActive,
        kMaintenance,
        kEol,
    };

    std::string_view
    ChannelName(Channel channel);
    std::string_view
    StatusName(SupportStatus status);

    struct TazelIndexEntry
    {
        Version version;
        UnixTime releasedAt = 0;
        std::string manifestSha256;
        /// Stable releases only; null for prereleases.
        std::optional<std::string> releaseFamily;
        std::optional<Channel> channel;
        std::optional<SupportStatus> status;
        std::optional<UnixTime> maintenanceSince;
        std::optional<UnixTime> eolAt;

        bool
        IsEol() const
        {
            return status == SupportStatus::kEol;
        }
    };

    struct TazelIndex
    {
        std::uint64_t sequence = 0;
        UnixTime generatedAt = 0;
        UnixTime expiresAt = 0;
        std::map<Selector, std::optional<Version>> selectors;
        std::vector<TazelIndexEntry> versions;

        const TazelIndexEntry *
        Find(const Version &version) const;
    };

    struct TazelishIndexEntry
    {
        Version version;
        UnixTime releasedAt = 0;
        std::string manifestSha256;
    };

    struct TazelishIndex
    {
        std::uint64_t sequence = 0;
        UnixTime generatedAt = 0;
        UnixTime expiresAt = 0;
        Version latest;
        std::vector<TazelishIndexEntry> versions;

        const TazelishIndexEntry *
        Find(const Version &version) const;
    };

    enum class ArtifactType : std::uint8_t
    {
        kArchive,
        kSbom,
        kChecksums,
        kDocumentation,
    };

    std::string_view
    ArtifactTypeName(ArtifactType type);

    struct Artifact
    {
        std::string name;
        ArtifactType type = ArtifactType::kArchive;
        /// The RID (Tazel) or target triple (Tazelish); absent for
        /// platform-independent documentation.
        std::optional<std::string> platform;
        std::uint64_t size = 0;
        std::string sha256;
    };

    struct Manifest
    {
        Product product = Product::kTazel;
        Version version;
        UnixTime releasedAt = 0;
        std::vector<Artifact> artifacts;

        /// The package of a type for a platform, or nullptr.
        const Artifact *
        FindPackage(std::string_view platform, ArtifactType type) const;
    };

    /// Parse and validate the signed documents. Validation is strict: `$schema`
    /// and `schema_version` must match, unknown members are rejected, versions,
    /// timestamps, digests, file names and platform identifiers are checked,
    /// and the document must be consistent with itself (Architecture.md §12.2).
    Result<TazelIndex>
    ParseTazelIndex(std::string_view json);
    Result<TazelishIndex>
    ParseTazelishIndex(std::string_view json);
    Result<Manifest>
    ParseManifest(Product product, std::string_view json);

    /// Resolves a selector from the versions of a verified index
    /// (Architecture.md §4.1): the highest eligible version by SemVer
    /// precedence. Stable selectors never pick a prerelease or an EOL release;
    /// each prerelease selector picks only its own prerelease type.
    /// std::nullopt when nothing is eligible.
    std::optional<Version>
    ResolveSelector(const TazelIndex &index, Selector selector);

    /// The expected package file name, such as tazel-1.2.0-linux-x64.tar.xz.
    std::string
    PackageFileName(Product product,
                    const Version &version,
                    std::string_view platform,
                    ArtifactType type);
    /// The directory name of an installed version, such as
    /// tazel-1.2.0-linux-x64.
    std::string
    PackageDirectoryName(Product product,
                         const Version &version,
                         std::string_view platform);

} // namespace Canonique::Tazelish
