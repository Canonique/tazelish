// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish
{
    /// An https:// URL. Tazelish has no plain-HTTP code path.
    struct HttpsUrl
    {
        std::string host;
        std::uint16_t port = 443;
        /// The request target: path and query, starting with '/'.
        std::string target;

        std::string
        ToString() const;
    };

    /// Parses an https:// URL; anything else (http://, userinfo, fragments,
    /// malformed ports) is E2001.
    Result<HttpsUrl>
    ParseHttpsUrl(std::string_view text);
    /// Resolves a Location header against the URL that answered with it.
    Result<HttpsUrl>
    ResolveLocation(const HttpsUrl &base, std::string_view location);

    using ProgressCallback
        = std::function<void(std::uint64_t received,
                             std::optional<std::uint64_t> total)>;
    using BodySink = std::function<Status(const char *data, std::size_t size)>;

    struct HttpOptions
    {
        /// Hosts that the request and every redirect may use. Empty means: only
        /// the host of the requested URL.
        std::vector<std::string> authorizedHosts;
        /// An extra trusted CA bundle in PEM (the testing build only). The
        /// system trust store is always used.
        std::optional<std::string> extraCaFile;
        int maximumRedirects = 5;
        /// The largest body accepted.
        std::uint64_t maximumBytes = 16U << 20U;
        /// Seconds without progress before the request fails.
        int timeoutSeconds = 30;
        ProgressCallback progress;
    };

    /// HTTP/1.1 GET over TLS 1.2 or 1.3 with libtls, verifying the server
    /// certificate against the system trust store and the host name. Never
    /// bypasses verification. Stops with E2009 when cancellation is requested.
    Status
    HttpGetStream(std::string_view url,
                  const HttpOptions &options,
                  const BodySink &sink);
    /// GET into memory, limited to options.maximumBytes.
    Result<std::string>
    HttpGet(std::string_view url, const HttpOptions &options);
    /// GET into a new file (truncated first).
    Status
    HttpDownload(std::string_view url,
                 const fs::path &destination,
                 const HttpOptions &options);

    /// The PEM of the first of `files` that can be read and holds a
    /// certificate; empty when none does.
    std::string
    ReadSystemBundle(const std::vector<std::string> &files);
    /// The PEM of those certificates, each in DER, that LibreSSL can parse.
    std::string
    PemOfCertificates(const std::vector<std::string> &certificates);
    /// What a connection trusts: the system's roots and, if given, the CA file.
    /// E2004 when that file holds no certificate or nothing is left to trust.
    Result<std::string>
    TrustRoots(std::string systemRoots,
               const std::optional<std::string> &extraCaFile);
#if defined(_WIN32)
    /// The certificates of the Windows ROOT store that may vouch for a TLS
    /// server, in DER.
    std::vector<std::string>
    WindowsRootCertificates();
#endif

    /// Incremental decoder for `Transfer-Encoding: chunked` (exposed for
    /// tests).
    class ChunkedDecoder
    {
    public:
        /// Feeds raw bytes; decoded data goes to the sink. Returns E2008 on
        /// malformed framing.
        Status
        Feed(const char *data, std::size_t size, const BodySink &sink);
        bool
        Finished() const
        {
            return state_ == State::kDone;
        }

    private:
        enum class State : std::uint8_t
        {
            kSize,
            kData,
            kDataEnd,
            kTrailer,
            kDone,
        };
        State state_ = State::kSize;
        std::string line_;
        std::uint64_t remaining_ = 0;
        std::size_t trailerBytes_ = 0;
    };

} // namespace Canonique::Tazelish
