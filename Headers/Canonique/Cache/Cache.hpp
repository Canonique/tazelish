// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <string>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Http/Http.hpp"
#include "Canonique/Output/Output.hpp"
#include "Canonique/Paths/Paths.hpp"

namespace Canonique::Tazelish
{
    struct CacheRequest
    {
        std::string url;
        /// Expected SHA-256 and size from verified metadata.
        std::string sha256;
        std::uint64_t size = 0;
        /// What the progress display calls the download.
        std::string label;
    };

    /// Returns the content-addressed cache entry downloads/<sha256> for
    /// verified bytes (Architecture.md §5.2). An existing entry is reverified
    /// before use and replaced when it no longer matches; a download goes to
    /// <sha256>.partial and is promoted atomically only after its size and
    /// SHA-256 match. A mismatching download is deleted. The caller holds the
    /// scope's lock.
    Result<fs::path>
    EnsureCached(const ScopePaths &paths,
                 const CacheRequest &request,
                 HttpOptions options,
                 Reporter &reporter);

} // namespace Canonique::Tazelish
