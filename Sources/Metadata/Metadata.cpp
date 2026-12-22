// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <fmt/format.h>
#include <set>

#include "Canonique/Host/Host.hpp"
#include "Canonique/Json/Json.hpp"
#include "Canonique/Metadata/Metadata.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        tl::unexpected<Error>
        Invalid(std::string message)
        {
            return Fail(Diag::kInvalidMetadataField, std::move(message));
        }

        tl::unexpected<Error>
        Inconsistent(std::string message)
        {
            return Fail(Diag::kInconsistentMetadata, std::move(message));
        }

        /// Rejects members outside `allowed` and requires every member of
        /// `required` (which may hold null).
        Status
        CheckMembers(const JsonValue &object,
                     std::string_view where,
                     std::initializer_list<std::string_view> allowed,
                     std::initializer_list<std::string_view> required)
        {
            if (!object.IsObject())
            {
                return Invalid(fmt::format("{} is not a JSON object", where));
            }
            for (const auto &[key, value] : object.Members())
            {
                (void)value;
                if (std::find(allowed.begin(), allowed.end(), key)
                    == allowed.end())
                {
                    return Invalid(fmt::format("{} has the unknown member '{}'",
                                               where,
                                               key));
                }
            }
            for (const auto key : required)
            {
                if (!object.Member(key).Exists())
                {
                    return Invalid(
                        fmt::format("{} lacks the member '{}'", where, key));
                }
            }
            return {};
        }

        Status
        CheckSchema(const JsonValue &root, std::string_view schema)
        {
            const auto declared = root.Member("$schema").String();
            if (!declared || *declared != schema)
            {
                return Fail(
                    Diag::kSchemaMismatch,
                    fmt::format("the document does not declare the schema {}",
                                schema));
            }
            const auto version = root.Member("schema_version").Unsigned();
            if (!version || *version != kSchemaVersion)
            {
                return Fail(
                    Diag::kSchemaMismatch,
                    fmt::format("the document's schema_version is not {} (this "
                                "Tazelish understands only {})",
                                kSchemaVersion,
                                kSchemaVersion));
            }
            return {};
        }

        Result<std::string_view>
        RequiredString(const JsonValue &object,
                       std::string_view key,
                       std::string_view where)
        {
            const auto value = object.Member(key).String();
            if (!value)
            {
                return Invalid(
                    fmt::format("{}.{} must be a string", where, key));
            }
            return *value;
        }

        Result<std::optional<std::string_view>>
        NullableString(const JsonValue &object,
                       std::string_view key,
                       std::string_view where)
        {
            const auto member = object.Member(key);
            if (member.IsNull())
            {
                return std::optional<std::string_view>{};
            }
            const auto value = member.String();
            if (!value)
            {
                return Invalid(
                    fmt::format("{}.{} must be a string or null", where, key));
            }
            return value;
        }

        Result<UnixTime>
        RequiredTime(const JsonValue &object,
                     std::string_view key,
                     std::string_view where)
        {
            auto text = RequiredString(object, key, where);
            if (!text)
            {
                return Fail(text.error());
            }
            const auto time = ParseRfc3339Utc(*text);
            if (!time)
            {
                return Invalid(
                    fmt::format("{}.{} is not an RFC 3339 UTC timestamp",
                                where,
                                key));
            }
            return *time;
        }

        Result<std::optional<UnixTime>>
        NullableTime(const JsonValue &object,
                     std::string_view key,
                     std::string_view where)
        {
            auto text = NullableString(object, key, where);
            if (!text)
            {
                return Fail(text.error());
            }
            const std::optional<std::string_view> &written = *text;
            if (!written)
            {
                return std::optional<UnixTime>{};
            }
            const auto time = ParseRfc3339Utc(*written);
            if (!time)
            {
                return Invalid(
                    fmt::format("{}.{} is not an RFC 3339 UTC timestamp",
                                where,
                                key));
            }
            return time;
        }

        Result<Version>
        RequiredVersion(const JsonValue &object,
                        std::string_view key,
                        std::string_view where)
        {
            auto text = RequiredString(object, key, where);
            if (!text)
            {
                return Fail(text.error());
            }
            auto version = ParseVersion(*text);
            if (!version)
            {
                return Invalid(
                    fmt::format("{}.{} is not a supported version: '{}'",
                                where,
                                key,
                                *text));
            }
            return *version;
        }

        Result<std::string>
        RequiredSha256(const JsonValue &object,
                       std::string_view key,
                       std::string_view where)
        {
            auto text = RequiredString(object, key, where);
            if (!text)
            {
                return Fail(text.error());
            }
            if (!IsSha256Hex(*text))
            {
                return Invalid(fmt::format(
                    "{}.{} is not 64 lowercase hexadecimal characters",
                    where,
                    key));
            }
            return std::string(*text);
        }

        struct IndexHeader
        {
            std::uint64_t sequence = 0;
            UnixTime generatedAt = 0;
            UnixTime expiresAt = 0;
        };

        Result<IndexHeader>
        ParseIndexHeader(const JsonValue &root)
        {
            IndexHeader header;
            const auto sequence = root.Member("sequence").Unsigned();
            if (!sequence)
            {
                return Invalid("index.sequence must be a non-negative integer");
            }
            header.sequence = *sequence;
            auto generated = RequiredTime(root, "generated_at", "index");
            if (!generated)
            {
                return Fail(generated.error());
            }
            auto expires = RequiredTime(root, "expires_at", "index");
            if (!expires)
            {
                return Fail(expires.error());
            }
            header.generatedAt = *generated;
            header.expiresAt = *expires;
            if (header.expiresAt <= header.generatedAt)
            {
                return Inconsistent(
                    "index.expires_at is not later than index.generated_at");
            }
            return header;
        }

        Result<Channel>
        ParseChannel(std::string_view text)
        {
            if (text == "rolling")
            {
                return Channel::kRolling;
            }
            if (text == "lts")
            {
                return Channel::kLts;
            }
            if (text == "elts")
            {
                return Channel::kElts;
            }
            return Invalid(fmt::format(
                "'{}' is not a release channel (rolling, lts, elts)",
                text));
        }

        Result<SupportStatus>
        ParseStatus(std::string_view text)
        {
            if (text == "active")
            {
                return SupportStatus::kActive;
            }
            if (text == "maintenance")
            {
                return SupportStatus::kMaintenance;
            }
            if (text == "eol")
            {
                return SupportStatus::kEol;
            }
            return Invalid(fmt::format(
                "'{}' is not a support status (active, maintenance, eol)",
                text));
        }

        bool
        IsPrintableName(std::string_view text)
        {
            if (text.empty() || text.size() > 64)
            {
                return false;
            }
            return std::all_of(text.begin(), text.end(), [](char c) {
                return c >= 0x20 && c < 0x7f;
            });
        }

        Result<TazelIndexEntry>
        ParseTazelEntry(const JsonValue &value, std::size_t position)
        {
            const std::string where
                = fmt::format("index.versions[{}]", position);
            if (auto members = CheckMembers(value,
                                            where,
                                            { "version",
                                              "released_at",
                                              "manifest_sha256",
                                              "release_family",
                                              "channel",
                                              "status",
                                              "maintenance_since",
                                              "eol_at" },
                                            { "version",
                                              "released_at",
                                              "manifest_sha256",
                                              "release_family",
                                              "channel",
                                              "status",
                                              "maintenance_since",
                                              "eol_at" });
                !members)
            {
                return Fail(members.error());
            }
            TazelIndexEntry entry;
            auto version = RequiredVersion(value, "version", where);
            auto released = RequiredTime(value, "released_at", where);
            auto manifest = RequiredSha256(value, "manifest_sha256", where);
            auto family = NullableString(value, "release_family", where);
            auto channel = NullableString(value, "channel", where);
            auto status = NullableString(value, "status", where);
            auto maintenance = NullableTime(value, "maintenance_since", where);
            auto eol = NullableTime(value, "eol_at", where);
            for (const Error *error :
                 { version ? nullptr : &version.error(),
                   released ? nullptr : &released.error(),
                   manifest ? nullptr : &manifest.error(),
                   family ? nullptr : &family.error(),
                   channel ? nullptr : &channel.error(),
                   status ? nullptr : &status.error(),
                   maintenance ? nullptr : &maintenance.error(),
                   eol ? nullptr : &eol.error() })
            {
                if (error != nullptr)
                {
                    return Fail(*error);
                }
            }
            entry.version = *version;
            entry.releasedAt = *released;
            entry.manifestSha256 = *manifest;
            entry.maintenanceSince = *maintenance;
            entry.eolAt = *eol;

            const std::optional<std::string_view> &familyName = *family;
            const std::optional<std::string_view> &channelName = *channel;
            const std::optional<std::string_view> &statusName = *status;

            if (entry.version.IsPrerelease())
            {
                // Prereleases do not take part in the support lifecycle
                // (Architecture.md §4.2).
                if (familyName || channelName || statusName
                    || entry.maintenanceSince || entry.eolAt)
                {
                    return Inconsistent(
                        fmt::format("{}: the prerelease {} must have null "
                                    "release_family, channel, status, "
                                    "maintenance_since and eol_at",
                                    where,
                                    ToString(entry.version)));
                }
                return entry;
            }

            if (familyName && !IsPrintableName(*familyName))
            {
                return Invalid(fmt::format("{}.release_family must be 1 to 64 "
                                           "printable ASCII characters",
                                           where));
            }
            if (!familyName || !channelName || !statusName || !entry.eolAt)
            {
                return Inconsistent(
                    fmt::format("{}: the stable release {} needs "
                                "release_family, channel, status and eol_at",
                                where,
                                ToString(entry.version)));
            }
            entry.releaseFamily = std::string(*familyName);
            auto parsedChannel = ParseChannel(*channelName);
            if (!parsedChannel)
            {
                return Fail(parsedChannel.error());
            }
            auto parsedStatus = ParseStatus(*statusName);
            if (!parsedStatus)
            {
                return Fail(parsedStatus.error());
            }
            entry.channel = *parsedChannel;
            entry.status = *parsedStatus;
            if (entry.status == SupportStatus::kActive
                && entry.maintenanceSince)
            {
                return Inconsistent(
                    fmt::format("{}: maintenance_since must be null while the "
                                "release is active",
                                where));
            }
            if (entry.status == SupportStatus::kMaintenance
                && !entry.maintenanceSince)
            {
                return Inconsistent(fmt::format(
                    "{}: a release in maintenance needs maintenance_since",
                    where));
            }
            if (entry.maintenanceSince
                && *entry.maintenanceSince > *entry.eolAt)
            {
                return Inconsistent(
                    fmt::format("{}: maintenance_since is later than eol_at",
                                where));
            }
            return entry;
        }

        Result<std::optional<Version>>
        ParseSelectorValue(const JsonValue &selectors, Selector selector)
        {
            const auto member = selectors.Member(SelectorName(selector));
            if (member.IsNull())
            {
                return std::optional<Version>{};
            }
            const auto text = member.String();
            if (!text)
            {
                return Invalid(
                    fmt::format("index.selectors.{} must be a version or null",
                                SelectorName(selector)));
            }
            auto version = ParseVersion(*text);
            if (!version)
            {
                return Invalid(
                    fmt::format("index.selectors.{} is not a supported version",
                                SelectorName(selector)));
            }
            return std::optional<Version>{ *version };
        }

        bool
        IsValidPlatform(Product product, std::string_view platform)
        {
            return product == Product::kTazel
                       ? PlatformFromRid(platform).has_value()
                       : PlatformFromTriple(platform).has_value();
        }

        Result<ArtifactType>
        ParseArtifactType(std::string_view text)
        {
            for (const auto type : { ArtifactType::kArchive,
                                     ArtifactType::kSbom,
                                     ArtifactType::kChecksums,
                                     ArtifactType::kDocumentation })
            {
                if (ArtifactTypeName(type) == text)
                {
                    return type;
                }
            }
            return Invalid(fmt::format("'{}' is not an artifact type", text));
        }

        /// The file name an artifact must have, given its type, platform and
        /// the manifest's version.
        std::optional<std::string>
        ExpectedArtifactName(Product product,
                             const Version &version,
                             ArtifactType type,
                             const std::optional<std::string> &platform)
        {
            const std::string versionText = ToString(version);
            if (type == ArtifactType::kDocumentation)
            {
                if (product != Product::kTazelish || platform)
                {
                    return std::nullopt;
                }
                return fmt::format("tazelish_doxygen-{}.tar.xz", versionText);
            }
            if (type == ArtifactType::kChecksums && !platform)
            {
                if (product != Product::kTazelish)
                {
                    return std::nullopt;
                }
                return fmt::format("tazelish_doxygen-{}.sha256sums",
                                   versionText);
            }
            if (!platform || !IsValidPlatform(product, *platform))
            {
                return std::nullopt;
            }
            return PackageFileName(product, version, *platform, type);
        }
    } // namespace

    std::string_view
    ProductName(Product product)
    {
        return product == Product::kTazel ? "tazel" : "tazelish";
    }

    std::string_view
    ChannelName(Channel channel)
    {
        switch (channel)
        {
            case Channel::kRolling:
                return "rolling";
            case Channel::kLts:
                return "lts";
            case Channel::kElts:
                return "elts";
        }
        return "rolling";
    }

    std::string_view
    StatusName(SupportStatus status)
    {
        switch (status)
        {
            case SupportStatus::kActive:
                return "active";
            case SupportStatus::kMaintenance:
                return "maintenance";
            case SupportStatus::kEol:
                return "eol";
        }
        return "active";
    }

    std::string_view
    ArtifactTypeName(ArtifactType type)
    {
        switch (type)
        {
            case ArtifactType::kArchive:
                return "archive";
            case ArtifactType::kSbom:
                return "sbom";
            case ArtifactType::kChecksums:
                return "checksums";
            case ArtifactType::kDocumentation:
                return "documentation";
        }
        return "archive";
    }

    const TazelIndexEntry *
    TazelIndex::Find(const Version &version) const
    {
        for (const auto &entry : versions)
        {
            if (entry.version == version)
            {
                return &entry;
            }
        }
        return nullptr;
    }

    const TazelishIndexEntry *
    TazelishIndex::Find(const Version &version) const
    {
        for (const auto &entry : versions)
        {
            if (entry.version == version)
            {
                return &entry;
            }
        }
        return nullptr;
    }

    const Artifact *
    Manifest::FindPackage(std::string_view platform, ArtifactType type) const
    {
        for (const auto &artifact : artifacts)
        {
            if (artifact.type == type && artifact.platform
                && *artifact.platform == platform)
            {
                return &artifact;
            }
        }
        return nullptr;
    }

    std::optional<Version>
    ResolveSelector(const TazelIndex &index, Selector selector)
    {
        std::optional<Version> best;
        for (const auto &entry : index.versions)
        {
            bool eligible = false;
            switch (selector)
            {
                case Selector::kStable:
                    eligible = !entry.version.IsPrerelease() && !entry.IsEol();
                    break;
                case Selector::kRolling:
                    eligible = !entry.version.IsPrerelease() && !entry.IsEol()
                               && entry.channel == Channel::kRolling;
                    break;
                case Selector::kLts:
                    eligible = !entry.version.IsPrerelease() && !entry.IsEol()
                               && entry.channel == Channel::kLts;
                    break;
                case Selector::kElts:
                    eligible = !entry.version.IsPrerelease() && !entry.IsEol()
                               && entry.channel == Channel::kElts;
                    break;
                case Selector::kAlpha:
                    eligible
                        = entry.version.prerelease == PrereleaseKind::kAlpha;
                    break;
                case Selector::kBeta:
                    eligible
                        = entry.version.prerelease == PrereleaseKind::kBeta;
                    break;
                case Selector::kRc:
                    eligible = entry.version.prerelease == PrereleaseKind::kRc;
                    break;
            }
            if (eligible && (!best || entry.version > *best))
            {
                best = entry.version;
            }
        }
        return best;
    }

    std::string
    PackageFileName(Product product,
                    const Version &version,
                    std::string_view platform,
                    ArtifactType type)
    {
        std::string_view extension = ".tar.xz";
        switch (type)
        {
            case ArtifactType::kArchive:
            {
                // Windows packages are ZIP, all others TAR.XZ (Architecture.md
                // §10).
                auto host = product == Product::kTazel
                                ? PlatformFromRid(platform)
                                : PlatformFromTriple(platform);
                extension
                    = host && host->os == OsKind::kWindows ? ".zip" : ".tar.xz";
                break;
            }
            case ArtifactType::kDocumentation:
                extension = ".tar.xz";
                break;
            case ArtifactType::kSbom:
                extension = ".cdx.json";
                break;
            case ArtifactType::kChecksums:
                extension = ".sha256sums";
                break;
        }
        return fmt::format("{}-{}-{}{}",
                           ProductName(product),
                           ToString(version),
                           platform,
                           extension);
    }

    std::string
    PackageDirectoryName(Product product,
                         const Version &version,
                         std::string_view platform)
    {
        return fmt::format("{}-{}-{}",
                           ProductName(product),
                           ToString(version),
                           platform);
    }

    Result<TazelIndex>
    ParseTazelIndex(std::string_view json)
    {
        auto document = JsonDocument::Parse(json);
        if (!document)
        {
            return Fail(document.error());
        }
        const JsonValue root = document->Root();
        if (!root.IsObject())
        {
            return Invalid("the index is not a JSON object");
        }
        if (auto schema = CheckSchema(root, kTazelIndexSchema); !schema)
        {
            return Fail(schema.error());
        }
        if (auto members = CheckMembers(root,
                                        "index",
                                        { "$schema",
                                          "schema_version",
                                          "sequence",
                                          "generated_at",
                                          "expires_at",
                                          "selectors",
                                          "versions" },
                                        { "$schema",
                                          "schema_version",
                                          "sequence",
                                          "generated_at",
                                          "expires_at",
                                          "selectors",
                                          "versions" });
            !members)
        {
            return Fail(members.error());
        }
        auto header = ParseIndexHeader(root);
        if (!header)
        {
            return Fail(header.error());
        }
        TazelIndex index;
        index.sequence = header->sequence;
        index.generatedAt = header->generatedAt;
        index.expiresAt = header->expiresAt;

        const JsonValue versions = root.Member("versions");
        if (!versions.IsArray())
        {
            return Invalid("index.versions must be an array");
        }
        std::size_t position = 0;
        for (const auto &value : versions.Elements())
        {
            auto entry = ParseTazelEntry(value, position++);
            if (!entry)
            {
                return Fail(entry.error());
            }
            if (index.Find(entry->version) != nullptr)
            {
                return Inconsistent(fmt::format("index.versions lists {} twice",
                                                ToString(entry->version)));
            }
            index.versions.push_back(std::move(*entry));
        }

        // A release family has one channel and one support period, set by its
        // first release; later releases of the family must not restart it
        // (Architecture.md §4.2).
        std::map<std::string, const TazelIndexEntry *> families;
        for (const auto &entry : index.versions)
        {
            if (!entry.releaseFamily)
            {
                continue;
            }
            const auto [it, inserted]
                = families.emplace(*entry.releaseFamily, &entry);
            if (!inserted)
            {
                const TazelIndexEntry &first = *it->second;
                if (first.channel != entry.channel
                    || first.eolAt != entry.eolAt)
                {
                    return Inconsistent(
                        fmt::format("the release family '{}' has differing "
                                    "channels or eol_at dates "
                                    "({} and {}); a later release must not "
                                    "restart the support period",
                                    *entry.releaseFamily,
                                    ToString(first.version),
                                    ToString(entry.version)));
                }
            }
        }

        const JsonValue selectors = root.Member("selectors");
        if (auto members = CheckMembers(
                selectors,
                "index.selectors",
                { "stable", "rolling", "lts", "elts", "alpha", "beta", "rc" },
                { "stable", "rolling", "lts", "elts", "alpha", "beta", "rc" });
            !members)
        {
            return Fail(members.error());
        }
        for (const auto selector : kAllSelectors)
        {
            auto value = ParseSelectorValue(selectors, selector);
            if (!value)
            {
                return Fail(value.error());
            }
            const auto computed = ResolveSelector(index, selector);
            const std::optional<Version> &recorded = *value;
            if (recorded != computed)
            {
                return Inconsistent(
                    fmt::format("index.selectors.{} is {} but the versions "
                                "resolve it to {}",
                                SelectorName(selector),
                                recorded ? ToString(*recorded) : "null",
                                computed ? ToString(*computed) : "null"));
            }
            index.selectors[selector] = recorded;
        }
        return index;
    }

    Result<TazelishIndex>
    ParseTazelishIndex(std::string_view json)
    {
        auto document = JsonDocument::Parse(json);
        if (!document)
        {
            return Fail(document.error());
        }
        const JsonValue root = document->Root();
        if (!root.IsObject())
        {
            return Invalid("the index is not a JSON object");
        }
        if (auto schema = CheckSchema(root, kTazelishIndexSchema); !schema)
        {
            return Fail(schema.error());
        }
        if (auto members = CheckMembers(root,
                                        "index",
                                        { "$schema",
                                          "schema_version",
                                          "sequence",
                                          "generated_at",
                                          "expires_at",
                                          "latest",
                                          "versions" },
                                        { "$schema",
                                          "schema_version",
                                          "sequence",
                                          "generated_at",
                                          "expires_at",
                                          "latest",
                                          "versions" });
            !members)
        {
            return Fail(members.error());
        }
        auto header = ParseIndexHeader(root);
        if (!header)
        {
            return Fail(header.error());
        }
        TazelishIndex index;
        index.sequence = header->sequence;
        index.generatedAt = header->generatedAt;
        index.expiresAt = header->expiresAt;
        auto latest = RequiredVersion(root, "latest", "index");
        if (!latest)
        {
            return Fail(latest.error());
        }
        index.latest = *latest;
        const JsonValue versions = root.Member("versions");
        if (!versions.IsArray())
        {
            return Invalid("index.versions must be an array");
        }
        std::size_t position = 0;
        for (const auto &value : versions.Elements())
        {
            const std::string where
                = fmt::format("index.versions[{}]", position++);
            if (auto members
                = CheckMembers(value,
                               where,
                               { "version", "released_at", "manifest_sha256" },
                               { "version", "released_at", "manifest_sha256" });
                !members)
            {
                return Fail(members.error());
            }
            auto version = RequiredVersion(value, "version", where);
            auto released = RequiredTime(value, "released_at", where);
            auto manifest = RequiredSha256(value, "manifest_sha256", where);
            if (!version)
            {
                return Fail(version.error());
            }
            if (!released)
            {
                return Fail(released.error());
            }
            if (!manifest)
            {
                return Fail(manifest.error());
            }
            if (index.Find(*version) != nullptr)
            {
                return Inconsistent(fmt::format("index.versions lists {} twice",
                                                ToString(*version)));
            }
            index.versions.push_back(
                TazelishIndexEntry{ *version, *released, *manifest });
        }
        const auto *latestEntry = index.Find(index.latest);
        if (latestEntry == nullptr)
        {
            return Inconsistent(
                fmt::format("index.latest {} is not among index.versions",
                            ToString(index.latest)));
        }
        if (index.latest.IsPrerelease())
        {
            return Inconsistent("index.latest must not be a prerelease");
        }
        for (const auto &entry : index.versions)
        {
            if (!entry.version.IsPrerelease() && entry.version > index.latest)
            {
                return Inconsistent(fmt::format(
                    "index.latest {} is older than the listed release {}",
                    ToString(index.latest),
                    ToString(entry.version)));
            }
        }
        return index;
    }

    Result<Manifest>
    ParseManifest(Product product, std::string_view json)
    {
        auto document = JsonDocument::Parse(json);
        if (!document)
        {
            return Fail(document.error());
        }
        const JsonValue root = document->Root();
        if (!root.IsObject())
        {
            return Invalid("the manifest is not a JSON object");
        }
        if (auto schema
            = CheckSchema(root,
                          product == Product::kTazel ? kTazelManifestSchema
                                                     : kTazelishManifestSchema);
            !schema)
        {
            return Fail(schema.error());
        }
        if (auto members = CheckMembers(root,
                                        "manifest",
                                        { "$schema",
                                          "schema_version",
                                          "version",
                                          "released_at",
                                          "artifacts" },
                                        { "$schema",
                                          "schema_version",
                                          "version",
                                          "released_at",
                                          "artifacts" });
            !members)
        {
            return Fail(members.error());
        }
        Manifest manifest;
        manifest.product = product;
        auto version = RequiredVersion(root, "version", "manifest");
        if (!version)
        {
            return Fail(version.error());
        }
        manifest.version = *version;
        auto released = RequiredTime(root, "released_at", "manifest");
        if (!released)
        {
            return Fail(released.error());
        }
        manifest.releasedAt = *released;
        const JsonValue artifacts = root.Member("artifacts");
        if (!artifacts.IsArray())
        {
            return Invalid("manifest.artifacts must be an array");
        }
        std::set<std::string> names;
        std::size_t position = 0;
        for (const auto &value : artifacts.Elements())
        {
            const std::string where
                = fmt::format("manifest.artifacts[{}]", position++);
            if (auto members = CheckMembers(
                    value,
                    where,
                    { "name", "type", "platform", "size", "sha256" },
                    { "name", "type", "platform", "size", "sha256" });
                !members)
            {
                return Fail(members.error());
            }
            Artifact artifact;
            auto name = RequiredString(value, "name", where);
            auto type = RequiredString(value, "type", where);
            auto platform = NullableString(value, "platform", where);
            auto sha256 = RequiredSha256(value, "sha256", where);
            const auto size = value.Member("size").Unsigned();
            if (!name)
            {
                return Fail(name.error());
            }
            if (!type)
            {
                return Fail(type.error());
            }
            if (!platform)
            {
                return Fail(platform.error());
            }
            if (!sha256)
            {
                return Fail(sha256.error());
            }
            if (!size || *size == 0)
            {
                return Invalid(
                    fmt::format("{}.size must be a positive integer", where));
            }
            auto parsedType = ParseArtifactType(*type);
            if (!parsedType)
            {
                return Fail(parsedType.error());
            }
            artifact.name = std::string(*name);
            artifact.type = *parsedType;
            const std::optional<std::string_view> &platformName = *platform;
            if (platformName)
            {
                artifact.platform = std::string(*platformName);
            }
            artifact.size = *size;
            artifact.sha256 = *sha256;
            const auto expected = ExpectedArtifactName(product,
                                                       manifest.version,
                                                       artifact.type,
                                                       artifact.platform);
            if (!expected || *expected != artifact.name)
            {
                return Inconsistent(fmt::format(
                    "{}: '{}' is not a valid {} file name for {} {}{}",
                    where,
                    artifact.name,
                    ArtifactTypeName(artifact.type),
                    ProductName(product),
                    ToString(manifest.version),
                    artifact.platform ? " on " + *artifact.platform
                                      : std::string()));
            }
            if (!names.insert(artifact.name).second)
            {
                return Inconsistent(
                    fmt::format("manifest.artifacts lists {} twice",
                                artifact.name));
            }
            manifest.artifacts.push_back(std::move(artifact));
        }
        return manifest;
    }

} // namespace Canonique::Tazelish
