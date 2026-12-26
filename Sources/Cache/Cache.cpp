// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>

#include "Canonique/Cache/Cache.hpp"
#include "Canonique/Crypto/Crypto.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        Status
        Verify(const fs::path &path, const CacheRequest &request)
        {
            auto digest = DigestFile(path);
            if (!digest)
            {
                return Fail(digest.error());
            }
            if (digest->size != request.size)
            {
                return Fail(Error{
                    Diag::kSizeMismatch,
                    fmt::format(
                        "{} has {} bytes; the verified metadata declares {}",
                        request.label,
                        digest->size,
                        request.size),
                    {} });
            }
            if (digest->sha256 != request.sha256)
            {
                return Fail(Error{
                    Diag::kDigestMismatch,
                    fmt::format(
                        "{} has SHA-256 {}; the verified metadata declares {}",
                        request.label,
                        digest->sha256,
                        request.sha256),
                    {} });
            }
            return {};
        }
    } // namespace

    Result<fs::path>
    EnsureCached(const ScopePaths &paths,
                 const CacheRequest &request,
                 HttpOptions options,
                 Reporter &reporter)
    {
        if (!IsSha256Hex(request.sha256))
        {
            return Fail(Diag::kInvalidMetadataField,
                        "the expected SHA-256 is not 64 lowercase hexadecimal "
                        "characters");
        }
        fs::path entry = paths.Downloads() / request.sha256;
        const fs::path partial
            = paths.Downloads() / (request.sha256 + ".partial");
        if (PathExists(entry))
        {
            if (Verify(entry, request))
            {
                reporter.Debug(
                    fmt::format("using the cached {}", PathText(entry)));
                return entry;
            }
            reporter.Warning(fmt::format("the cached {} no longer matches its "
                                         "digest; downloading it again",
                                         request.label),
                             Diag::kCorruptCacheEntry);
            if (auto removed = RemoveFile(entry); !removed)
            {
                return Fail(removed.error());
            }
        }
        // A leftover of an earlier run, never resumed: the new download must
        // start from an empty file.
        if (auto removed = RemoveFile(partial); !removed)
        {
            return Fail(removed.error());
        }

        options.maximumBytes = request.size;
        options.progress = [&reporter](std::uint64_t current,
                                       std::optional<std::uint64_t> total) {
            reporter.ProgressUpdate(current, total);
        };
        reporter.Info(fmt::format("Downloading {}", request.label));
        reporter.ProgressStart("download", request.label, request.size);
        auto downloaded = HttpDownload(request.url, partial, options);
        if (!downloaded)
        {
            reporter.ProgressAbort();
            // The download's own failure is what gets reported; the next run
            // removes what this cannot.
            static_cast<void>(RemoveFile(partial));
            return Fail(downloaded.error());
        }
        reporter.ProgressFinish();
        if (paths.IsPrivate())
        {
            std::error_code ignored;
            fs::permissions(partial,
                            fs::perms::owner_read | fs::perms::owner_write,
                            ignored);
        }
        if (auto verified = Verify(partial, request); !verified)
        {
            static_cast<void>(RemoveFile(partial));
            return Fail(verified.error());
        }
        if (auto promoted = RenameAtomic(partial, entry); !promoted)
        {
            static_cast<void>(RemoveFile(partial));
            return Fail(promoted.error());
        }
        reporter.Debug(fmt::format("verified and cached {} as {}",
                                   request.label,
                                   PathText(entry)));
        return entry;
    }

} // namespace Canonique::Tazelish
