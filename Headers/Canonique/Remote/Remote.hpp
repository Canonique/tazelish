// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <string>

#include "Canonique/Config/Config.hpp"
#include "Canonique/Error/Error.hpp"
#include "Canonique/Http/Http.hpp"
#include "Canonique/Metadata/Metadata.hpp"
#include "Canonique/Output/Output.hpp"
#include "Canonique/Paths/Paths.hpp"

namespace Canonique::Tazelish
{
    /// The last accepted index of a product in a state root: the base of
    /// rollback protection.
    struct AcceptedIndex
    {
        std::uint64_t sequence = 0;
        std::string sha256;
    };

    /// Checks an index against the last accepted one and records it
    /// (Architecture.md §13.1): a lower sequence is E4005, the same sequence
    /// with different bytes E4006. The record is written atomically under its
    /// own lock.
    Status
    AcceptIndexSequence(const ScopePaths &state,
                        Product product,
                        std::uint64_t sequence,
                        const std::string &sha256);
    Result<std::optional<AcceptedIndex>>
    ReadAcceptedIndex(const ScopePaths &state, Product product);

    /// Fetches and verifies the signed storage metadata. Every document is
    /// verified with both embedded keys before it is parsed; the manifest is
    /// also checked against the digest recorded in the verified index.
    class MetadataClient
    {
    public:
        MetadataClient(const Config &config,
                       ScopePaths trustState,
                       Reporter &reporter);

        Result<TazelIndex>
        FetchTazelIndex();
        Result<TazelishIndex>
        FetchTazelishIndex();
        Result<Manifest>
        FetchManifest(Product product,
                      const Version &version,
                      const std::string &expectedSha256);

        std::string
        PackageUrl(Product product,
                   const Version &version,
                   const std::string &fileName) const;
        HttpOptions
        BaseHttpOptions() const;

    private:
        Result<std::string>
        FetchVerified(const std::string &url, std::uint64_t maximumBytes);

        Config config_;
        ScopePaths trustState_;
        Reporter &reporter_;
    };

    /// Bounded retries when an index and its signature come from different
    /// publication generations.
    inline constexpr int kSignatureAttempts = 3;

} // namespace Canonique::Tazelish
