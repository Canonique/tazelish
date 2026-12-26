// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>

#include "Canonique/Crypto/Crypto.hpp"
#include "Canonique/Json/Json.hpp"
#include "Canonique/Remote/Remote.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        constexpr std::uint64_t kMaximumMetadataBytes = 8U << 20U;

        using AcceptedMap = std::map<std::string, AcceptedIndex>;

        Result<AcceptedMap>
        ReadAcceptedMap(const ScopePaths &state)
        {
            AcceptedMap map;
            if (!PathExists(state.SequencesFile()))
            {
                return map;
            }
            auto content = ReadFileLimited(state.SequencesFile(), 65536);
            if (!content)
            {
                return Fail(content.error());
            }
            auto document = JsonDocument::Parse(*content);
            if (!document || !document->Root().IsObject())
            {
                return Fail(Diag::kMalformedJson,
                            fmt::format("{} is damaged; it records the "
                                        "rollback protection state and "
                                        "is not reset automatically",
                                        PathText(state.SequencesFile())));
            }
            for (const auto &[product, value] : document->Root().Members())
            {
                const auto sequence = value.Member("sequence").Unsigned();
                const auto sha256 = value.Member("sha256").String();
                if (!sequence || !sha256 || !IsSha256Hex(*sha256))
                {
                    return Fail(Diag::kMalformedJson,
                                fmt::format("{} is damaged",
                                            PathText(state.SequencesFile())));
                }
                map[std::string(product)]
                    = AcceptedIndex{ *sequence, std::string(*sha256) };
            }
            return map;
        }
    } // namespace

    Result<std::optional<AcceptedIndex>>
    ReadAcceptedIndex(const ScopePaths &state, Product product)
    {
        auto map = ReadAcceptedMap(state);
        if (!map)
        {
            return Fail(map.error());
        }
        const auto it = map->find(std::string(ProductName(product)));
        if (it == map->end())
        {
            return std::optional<AcceptedIndex>{};
        }
        return std::optional<AcceptedIndex>{ it->second };
    }

    Status
    AcceptIndexSequence(const ScopePaths &state,
                        Product product,
                        std::uint64_t sequence,
                        const std::string &sha256)
    {
        if (auto layout = EnsureStateLayout(state); !layout)
        {
            return layout;
        }
        // A lock of its own: the installation lock of the same scope may
        // already be held by this process.
        auto lock = FileLock::Acquire(state.Temporary() / "sequences.lock");
        if (!lock)
        {
            return Fail(lock.error());
        }
        auto map = ReadAcceptedMap(state);
        if (!map)
        {
            return Fail(map.error());
        }
        const std::string key(ProductName(product));
        if (const auto it = map->find(key); it != map->end())
        {
            if (sequence < it->second.sequence)
            {
                return Fail(Error{
                    Diag::kIndexRollback,
                    fmt::format("the {} index has sequence {}, lower than the "
                                "accepted {}; rollback rejected",
                                key,
                                sequence,
                                it->second.sequence),
                    { { "sequence", std::to_string(sequence) },
                      { "accepted", std::to_string(it->second.sequence) } } });
            }
            if (sequence == it->second.sequence)
            {
                if (sha256 != it->second.sha256)
                {
                    return Fail(Diag::kIndexSequenceReuse,
                                fmt::format("the {} index reuses sequence {} "
                                            "with different content",
                                            key,
                                            sequence));
                }
                return {};
            }
        }
        (*map)[key] = AcceptedIndex{ sequence, sha256 };
        std::string json = "{";
        bool first = true;
        for (const auto &[name, accepted] : *map)
        {
            json += first ? "\n" : ",\n";
            first = false;
            json += fmt::format(
                "    {}: {{\"sequence\": {}, \"sha256\": \"{}\"}}",
                JsonString(name),
                accepted.sequence,
                accepted.sha256);
        }
        json += "\n}\n";
        return WriteFileAtomic(state.SequencesFile(), json, state.IsPrivate());
    }

    MetadataClient::MetadataClient(const Config &config,
                                   ScopePaths trustState,
                                   Reporter &reporter)
        : config_(config)
        , trustState_(std::move(trustState))
        , reporter_(reporter)
    {}

    HttpOptions
    MetadataClient::BaseHttpOptions() const
    {
        HttpOptions options;
        options.authorizedHosts = config_.authorizedHosts;
        options.extraCaFile = config_.extraCaFile;
        return options;
    }

    std::string
    MetadataClient::PackageUrl(Product product,
                               const Version &version,
                               const std::string &fileName) const
    {
        return fmt::format("{}{}/versions/{}/{}",
                           config_.storageBaseUrl,
                           ProductName(product),
                           ToString(version),
                           fileName);
    }

    Result<std::string>
    MetadataClient::FetchVerified(const std::string &url,
                                  std::uint64_t maximumBytes)
    {
        const auto &anchor = config_.trustAnchor;
        if (!anchor)
        {
            return Fail(
                Diag::kNoTrustAnchor,
                "this Tazelish embeds no trusted Ed25519 and ML-DSA-87 key "
                "pair, so it "
                "cannot verify storage metadata; nothing was downloaded");
        }
        HttpOptions options = BaseHttpOptions();
        options.maximumBytes = maximumBytes;
        Error last{ Diag::kInternal, "no attempt was made", {} };
        for (int attempt = 1; attempt <= kSignatureAttempts; ++attempt)
        {
            reporter_.Debug(
                fmt::format("fetching {} (attempt {})", url, attempt));
            auto document = HttpGet(url, options);
            if (!document)
            {
                return Fail(document.error());
            }
            HttpOptions signatureOptions = options;
            signatureOptions.maximumBytes = kSignatureFileSize + 1;
            auto signature = HttpGet(url + ".sig", signatureOptions);
            if (!signature)
            {
                if (signature.error().code == Diag::kResponseTooLarge)
                {
                    return Fail(Diag::kSignatureLength,
                                fmt::format("{}.sig is longer than {} bytes",
                                            url,
                                            kSignatureFileSize));
                }
                return Fail(signature.error());
            }
            auto verified = VerifyDualSignature(*document, *signature, *anchor);
            if (verified)
            {
                return *document;
            }
            last = verified.error();
            last.message = fmt::format("{}: {}", url, last.message);
            reporter_.Debug(
                fmt::format("verification failed: {}", last.message));
            if (CancellationRequested())
            {
                return Fail(Diag::kInterrupted, "interrupted");
            }
        }
        return Fail(last);
    }

    Result<TazelIndex>
    MetadataClient::FetchTazelIndex()
    {
        const std::string url = config_.storageBaseUrl + "tazel/index.json";
        auto bytes = FetchVerified(url, kMaximumMetadataBytes);
        if (!bytes)
        {
            return Fail(bytes.error());
        }
        auto index = ParseTazelIndex(*bytes);
        if (!index)
        {
            return Fail(index.error());
        }
        if (index->expiresAt <= CurrentUnixTime())
        {
            return Fail(Diag::kExpiredIndex,
                        fmt::format("the Tazel index expired at {}",
                                    FormatRfc3339Utc(index->expiresAt)));
        }
        auto digest = Sha256Hex(*bytes);
        if (!digest)
        {
            return Fail(digest.error());
        }
        if (auto accepted = AcceptIndexSequence(trustState_,
                                                Product::kTazel,
                                                index->sequence,
                                                *digest);
            !accepted)
        {
            return Fail(accepted.error());
        }
        reporter_.Debug(fmt::format("accepted the Tazel index, sequence {}",
                                    index->sequence));
        return index;
    }

    Result<TazelishIndex>
    MetadataClient::FetchTazelishIndex()
    {
        const std::string url = config_.storageBaseUrl + "tazelish/index.json";
        auto bytes = FetchVerified(url, kMaximumMetadataBytes);
        if (!bytes)
        {
            return Fail(bytes.error());
        }
        auto index = ParseTazelishIndex(*bytes);
        if (!index)
        {
            return Fail(index.error());
        }
        if (index->expiresAt <= CurrentUnixTime())
        {
            return Fail(Diag::kExpiredIndex,
                        fmt::format("the Tazelish index expired at {}",
                                    FormatRfc3339Utc(index->expiresAt)));
        }
        auto digest = Sha256Hex(*bytes);
        if (!digest)
        {
            return Fail(digest.error());
        }
        if (auto accepted = AcceptIndexSequence(trustState_,
                                                Product::kTazelish,
                                                index->sequence,
                                                *digest);
            !accepted)
        {
            return Fail(accepted.error());
        }
        return index;
    }

    Result<Manifest>
    MetadataClient::FetchManifest(Product product,
                                  const Version &version,
                                  const std::string &expectedSha256)
    {
        const std::string url = PackageUrl(product, version, "manifest.json");
        auto bytes = FetchVerified(url, kMaximumMetadataBytes);
        if (!bytes)
        {
            return Fail(bytes.error());
        }
        auto digest = Sha256Hex(*bytes);
        if (!digest)
        {
            return Fail(digest.error());
        }
        if (*digest != expectedSha256)
        {
            return Fail(
                Error{ Diag::kManifestDigestMismatch,
                       fmt::format("the manifest of {} {} has SHA-256 {}, but "
                                   "the signed index records {}",
                                   ProductName(product),
                                   ToString(version),
                                   *digest,
                                   expectedSha256),
                       {} });
        }
        auto manifest = ParseManifest(product, *bytes);
        if (!manifest)
        {
            return Fail(manifest.error());
        }
        if (manifest->version != version)
        {
            return Fail(
                Diag::kManifestMismatch,
                fmt::format("the manifest at {} describes {} instead of {}",
                            url,
                            ToString(manifest->version),
                            ToString(version)));
        }
        return manifest;
    }

} // namespace Canonique::Tazelish
