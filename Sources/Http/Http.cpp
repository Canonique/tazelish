// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <cstring>
#include <fmt/format.h>
#include <fstream>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include "Canonique/Http/Http.hpp"
#include "Canonique/Text/Text.hpp"

#if defined(_WIN32)
#    include <winsock2.h>
#    include <ws2tcpip.h>
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
#else
#    include <cerrno>
#    include <fcntl.h>
#    include <netdb.h>
#    include <netinet/in.h>
#    include <poll.h>
#    include <sys/socket.h>
#    include <sys/time.h>
#    include <unistd.h>
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
#endif

namespace Canonique::Tazelish
{
    namespace
    {
        constexpr std::string_view kUserAgent = "tazelish/0.1.0";

        void
        CloseSocket(SocketHandle socket)
        {
#if defined(_WIN32)
            closesocket(socket);
#else
            ::close(socket);
#endif
        }

        bool
        IsIpLiteral(std::string_view host)
        {
            if (host.find(':') != std::string_view::npos)
            {
                return true; // IPv6
            }
            return !host.empty()
                   && std::all_of(host.begin(), host.end(), [](char c) {
                          return (c >= '0' && c <= '9') || c == '.';
                      });
        }

        bool
        IsValidHostName(std::string_view host)
        {
            if (host.empty() || host.size() > 253)
            {
                return false;
            }
            return std::all_of(host.begin(), host.end(), [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                       || (c >= '0' && c <= '9') || c == '-' || c == '.';
            });
        }

        /// A connected TLS session that closes itself.
        class TlsConnection
        {
        public:
            TlsConnection() = default;
            TlsConnection(const TlsConnection &) = delete;
            TlsConnection &
            operator=(const TlsConnection &) = delete;
            ~TlsConnection()
            {
                if (session_ != nullptr)
                {
                    gnutls_deinit(session_);
                }
                if (credentials_ != nullptr)
                {
                    gnutls_certificate_free_credentials(credentials_);
                }
                if (socket_ != kInvalidSocket)
                {
                    CloseSocket(socket_);
                }
            }

            Status
            Connect(const HttpsUrl &url, const HttpOptions &options)
            {
                if (auto connected = ConnectSocket(url, options.timeoutSeconds);
                    !connected)
                {
                    return connected;
                }
                int result
                    = gnutls_certificate_allocate_credentials(&credentials_);
                if (result < 0)
                {
                    return Fail(Diag::kTlsFailure,
                                fmt::format("GnuTLS credentials: {}",
                                            gnutls_strerror(result)));
                }
                const int systemCertificates
                    = gnutls_certificate_set_x509_system_trust(credentials_);
                int extraCertificates = 0;
                if (options.extraCaFile)
                {
                    extraCertificates = gnutls_certificate_set_x509_trust_file(
                        credentials_,
                        options.extraCaFile->c_str(),
                        GNUTLS_X509_FMT_PEM);
                    if (extraCertificates < 0)
                    {
                        return Fail(
                            Diag::kTlsFailure,
                            fmt::format("could not load the CA file {}: {}",
                                        *options.extraCaFile,
                                        gnutls_strerror(extraCertificates)));
                    }
                }
                if (systemCertificates <= 0 && extraCertificates <= 0)
                {
                    return Fail(Diag::kTlsFailure,
                                "no trusted CA certificates were found in the "
                                "system trust store");
                }
                result
                    = gnutls_init(&session_, GNUTLS_CLIENT | GNUTLS_NO_SIGNAL);
                if (result < 0)
                {
                    return Fail(Diag::kTlsFailure,
                                fmt::format("GnuTLS session: {}",
                                            gnutls_strerror(result)));
                }
                result = gnutls_priority_set_direct(
                    session_,
                    "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2",
                    nullptr);
                if (result < 0)
                {
                    return Fail(Diag::kTlsFailure,
                                fmt::format("GnuTLS priorities: {}",
                                            gnutls_strerror(result)));
                }
                gnutls_credentials_set(session_,
                                       GNUTLS_CRD_CERTIFICATE,
                                       credentials_);
                if (!IsIpLiteral(url.host))
                {
                    gnutls_server_name_set(session_,
                                           GNUTLS_NAME_DNS,
                                           url.host.data(),
                                           url.host.size());
                }
                // Verify the chain against the trust store and the certificate
                // against the host name.
                gnutls_session_set_verify_cert(session_, url.host.c_str(), 0);
                gnutls_transport_set_int(session_, static_cast<int>(socket_));
                gnutls_handshake_set_timeout(
                    session_,
                    static_cast<unsigned>(options.timeoutSeconds) * 1000u);
                do
                {
                    if (CancellationRequested())
                    {
                        return Fail(Diag::kInterrupted,
                                    "interrupted during the TLS handshake");
                    }
                    result = gnutls_handshake(session_);
                } while (result < 0 && gnutls_error_is_fatal(result) == 0);
                if (result < 0)
                {
                    if (result == GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR)
                    {
                        const unsigned status
                            = gnutls_session_get_verify_cert_status(session_);
                        gnutls_datum_t text{};
                        gnutls_certificate_verification_status_print(
                            status,
                            gnutls_certificate_type_get(session_),
                            &text,
                            0);
                        std::string message
                            = text.data != nullptr
                                  ? std::string(
                                        reinterpret_cast<char *>(text.data),
                                        text.size)
                                  : std::string("verification failed");
                        gnutls_free(text.data);
                        return Fail(Diag::kTlsFailure,
                                    fmt::format("the certificate of {} could "
                                                "not be verified: {}",
                                                url.host,
                                                message));
                    }
                    return Fail(Diag::kTlsFailure,
                                fmt::format("TLS handshake with {} failed: {}",
                                            url.host,
                                            gnutls_strerror(result)));
                }
                return {};
            }

            Status
            Send(std::string_view data)
            {
                while (!data.empty())
                {
                    const auto sent = gnutls_record_send(session_,
                                                         data.data(),
                                                         data.size());
                    if (sent < 0)
                    {
                        if (sent == GNUTLS_E_INTERRUPTED
                            || sent == GNUTLS_E_AGAIN)
                        {
                            if (CancellationRequested())
                            {
                                return Fail(
                                    Diag::kInterrupted,
                                    "interrupted while sending the request");
                            }
                            if (sent == GNUTLS_E_AGAIN)
                            {
                                return Fail(
                                    Diag::kNetworkTimeout,
                                    "timed out while sending the request");
                            }
                            continue;
                        }
                        return Fail(Diag::kConnectionFailed,
                                    fmt::format("sending failed: {}",
                                                gnutls_strerror(
                                                    static_cast<int>(sent))));
                    }
                    data.remove_prefix(static_cast<std::size_t>(sent));
                }
                return {};
            }

            /// Whether the connection ended without a TLS close_notify, so the
            /// data may have been cut off.
            bool
            Truncated() const
            {
                return truncated_;
            }

            /// Receives up to `size` bytes; 0 means the peer closed the
            /// connection.
            Result<std::size_t>
            Receive(char *buffer, std::size_t size)
            {
                for (;;)
                {
                    if (CancellationRequested())
                    {
                        return Fail(Diag::kInterrupted,
                                    "interrupted while receiving");
                    }
                    const auto received
                        = gnutls_record_recv(session_, buffer, size);
                    if (received >= 0)
                    {
                        return static_cast<std::size_t>(received);
                    }
                    if (received == GNUTLS_E_INTERRUPTED)
                    {
                        continue;
                    }
                    if (received == GNUTLS_E_AGAIN)
                    {
                        return Fail(Diag::kNetworkTimeout,
                                    "the server stopped responding");
                    }
                    if (received == GNUTLS_E_PREMATURE_TERMINATION)
                    {
                        truncated_ = true;
                        return std::size_t{
                            0
                        }; // The caller checks whether the body is complete.
                    }
                    return Fail(Diag::kConnectionFailed,
                                fmt::format("receiving failed: {}",
                                            gnutls_strerror(
                                                static_cast<int>(received))));
                }
            }

        private:
            Status
            ConnectSocket(const HttpsUrl &url, int timeoutSeconds)
            {
#if defined(_WIN32)
                static const bool started = [] {
                    WSADATA data;
                    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
                }();
                if (!started)
                {
                    return Fail(Diag::kConnectionFailed,
                                "could not start Winsock");
                }
#endif
                addrinfo hints{};
                hints.ai_family = AF_UNSPEC;
                hints.ai_socktype = SOCK_STREAM;
                addrinfo *addresses = nullptr;
                const std::string port = std::to_string(url.port);
                const int resolved = getaddrinfo(url.host.c_str(),
                                                 port.c_str(),
                                                 &hints,
                                                 &addresses);
                if (resolved != 0 || addresses == nullptr)
                {
                    return Fail(Diag::kConnectionFailed,
                                fmt::format("could not resolve {}", url.host));
                }
                std::string lastError = "no address";
                for (addrinfo *address = addresses; address != nullptr;
                     address = address->ai_next)
                {
                    if (CancellationRequested())
                    {
                        freeaddrinfo(addresses);
                        return Fail(Diag::kInterrupted,
                                    "interrupted while connecting");
                    }
                    SocketHandle candidate = ::socket(address->ai_family,
                                                      address->ai_socktype,
                                                      address->ai_protocol);
                    if (candidate == kInvalidSocket)
                    {
                        continue;
                    }
                    if (ConnectWithTimeout(candidate,
                                           address,
                                           timeoutSeconds,
                                           lastError))
                    {
                        socket_ = candidate;
                        break;
                    }
                    CloseSocket(candidate);
                }
                freeaddrinfo(addresses);
                if (socket_ == kInvalidSocket && CancellationRequested())
                {
                    return Fail(Diag::kInterrupted,
                                "interrupted while connecting");
                }
                if (socket_ == kInvalidSocket)
                {
                    return Fail(Diag::kConnectionFailed,
                                fmt::format("could not connect to {}:{}: {}",
                                            url.host,
                                            url.port,
                                            lastError));
                }
                return {};
            }

            static bool
            ConnectWithTimeout(SocketHandle socket,
                               const addrinfo *address,
                               int timeoutSeconds,
                               std::string &error)
            {
#if defined(_WIN32)
                u_long nonBlocking = 1;
                ioctlsocket(socket, FIONBIO, &nonBlocking);
                int result = ::connect(socket,
                                       address->ai_addr,
                                       static_cast<int>(address->ai_addrlen));
                if (result != 0 && WSAGetLastError() != WSAEWOULDBLOCK)
                {
                    error = SystemErrorMessage(WSAGetLastError());
                    return false;
                }
                WSAPOLLFD descriptor{ socket, POLLOUT, 0 };
                if (WSAPoll(&descriptor, 1, timeoutSeconds * 1000) <= 0)
                {
                    error = "timed out";
                    return false;
                }
                int socketError = 0;
                int length = sizeof socketError;
                getsockopt(socket,
                           SOL_SOCKET,
                           SO_ERROR,
                           reinterpret_cast<char *>(&socketError),
                           &length);
                if (socketError != 0)
                {
                    error = SystemErrorMessage(socketError);
                    return false;
                }
                nonBlocking = 0;
                ioctlsocket(socket, FIONBIO, &nonBlocking);
                const DWORD timeout = static_cast<DWORD>(timeoutSeconds) * 1000;
                setsockopt(socket,
                           SOL_SOCKET,
                           SO_RCVTIMEO,
                           reinterpret_cast<const char *>(&timeout),
                           sizeof timeout);
                setsockopt(socket,
                           SOL_SOCKET,
                           SO_SNDTIMEO,
                           reinterpret_cast<const char *>(&timeout),
                           sizeof timeout);
                return true;
#else
                const int flags = fcntl(socket, F_GETFL, 0);
                const auto nonBlocking = static_cast<unsigned>(O_NONBLOCK);
                fcntl(socket,
                      F_SETFL,
                      static_cast<int>(static_cast<unsigned>(flags)
                                       | nonBlocking));
                fcntl(socket, F_SETFD, FD_CLOEXEC);
                int result
                    = ::connect(socket, address->ai_addr, address->ai_addrlen);
                if (result != 0 && errno != EINPROGRESS)
                {
                    error = SystemErrorMessage(errno);
                    return false;
                }
                if (result != 0)
                {
                    pollfd descriptor{ socket, POLLOUT, 0 };
                    int polled = 0;
                    do
                    {
                        polled = ::poll(&descriptor, 1, timeoutSeconds * 1000);
                    } while (polled < 0 && errno == EINTR
                             && !CancellationRequested());
                    if (polled <= 0)
                    {
                        error = polled == 0 ? "timed out"
                                            : SystemErrorMessage(errno);
                        return false;
                    }
                    int socketError = 0;
                    socklen_t length = sizeof socketError;
                    getsockopt(socket,
                               SOL_SOCKET,
                               SO_ERROR,
                               &socketError,
                               &length);
                    if (socketError != 0)
                    {
                        error = SystemErrorMessage(socketError);
                        return false;
                    }
                }
                fcntl(socket,
                      F_SETFL,
                      static_cast<int>(static_cast<unsigned>(flags)
                                       & ~nonBlocking));
                timeval timeout{};
                timeout.tv_sec = timeoutSeconds;
                setsockopt(socket,
                           SOL_SOCKET,
                           SO_RCVTIMEO,
                           &timeout,
                           sizeof timeout);
                setsockopt(socket,
                           SOL_SOCKET,
                           SO_SNDTIMEO,
                           &timeout,
                           sizeof timeout);
                return true;
#endif
            }

            SocketHandle socket_ = kInvalidSocket;
            gnutls_certificate_credentials_t credentials_ = nullptr;
            gnutls_session_t session_ = nullptr;
            bool truncated_ = false;
        };

        struct ResponseHead
        {
            int status = 0;
            std::vector<std::pair<std::string, std::string>> headers;

            std::size_t
            Count(std::string_view name) const
            {
                return static_cast<std::size_t>(
                    std::count_if(headers.begin(),
                                  headers.end(),
                                  [&](const auto &header) {
                                      return header.first == name;
                                  }));
            }

            std::optional<std::string>
            Header(std::string_view name) const
            {
                for (const auto &[key, value] : headers)
                {
                    if (key == ToLowerAscii(name))
                    {
                        return value;
                    }
                }
                return std::nullopt;
            }
        };

        Result<ResponseHead>
        ParseHead(std::string_view text)
        {
            const auto lines = Split(text, '\n');
            ResponseHead head;
            bool first = true;
            for (auto line : lines)
            {
                if (!line.empty() && line.back() == '\r')
                {
                    line.remove_suffix(1);
                }
                if (first)
                {
                    first = false;
                    // HTTP/1.1 200 OK
                    if (!StartsWith(line, "HTTP/1.") || line.size() < 12
                        || line[8] != ' ')
                    {
                        return Fail(Diag::kMalformedHttp,
                                    "the response has no HTTP/1.x status line");
                    }
                    const auto code = ParseDecimal(line.substr(9, 3), 999);
                    if (!code || *code < 100)
                    {
                        return Fail(Diag::kMalformedHttp,
                                    "the response has an invalid status code");
                    }
                    head.status = static_cast<int>(*code);
                    continue;
                }
                if (line.empty())
                {
                    continue;
                }
                const auto colon = line.find(':');
                // Folded lines and whitespace in a field name are how two
                // parsers come to disagree about a response.
                if (colon == std::string_view::npos || colon == 0
                    || line.substr(0, colon).find_first_of(" \t")
                           != std::string_view::npos)
                {
                    return Fail(Diag::kMalformedHttp,
                                "the response has a malformed header line");
                }
                head.headers.emplace_back(
                    ToLowerAscii(TrimAscii(line.substr(0, colon))),
                    std::string(TrimAscii(line.substr(colon + 1))));
            }
            return head;
        }

        bool
        IsAuthorized(const HttpsUrl &url, const std::vector<std::string> &hosts)
        {
            const std::string host = ToLowerAscii(url.host);
            return std::any_of(hosts.begin(),
                               hosts.end(),
                               [&](const std::string &allowed) {
                                   return ToLowerAscii(allowed) == host;
                               });
        }

        /// Performs one request; on a redirect returns the next URL instead of
        /// streaming a body.
        Result<std::optional<HttpsUrl>>
        RequestOnce(const HttpsUrl &url,
                    const HttpOptions &options,
                    const BodySink &sink)
        {
            TlsConnection connection;
            if (auto connected = connection.Connect(url, options); !connected)
            {
                return Fail(connected.error());
            }
            const std::string hostHeader
                = url.port == 443 ? url.host
                                  : fmt::format("{}:{}", url.host, url.port);
            const std::string request = fmt::format(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: "
                "*/*\r\n"
                "Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
                url.target,
                hostHeader,
                kUserAgent);
            if (auto sent = connection.Send(request); !sent)
            {
                return Fail(sent.error());
            }

            std::string buffer;
            char chunk[1U << 16U];
            std::size_t headEnd = std::string::npos;
            while (headEnd == std::string::npos)
            {
                auto received = connection.Receive(chunk, sizeof chunk);
                if (!received)
                {
                    return Fail(received.error());
                }
                if (*received == 0)
                {
                    return Fail(Diag::kMalformedHttp,
                                fmt::format("{} closed the connection before "
                                            "the response headers",
                                            url.host));
                }
                buffer.append(chunk, *received);
                headEnd = buffer.find("\r\n\r\n");
                // The terminator may arrive in the same record that crosses the
                // limit, so both cases are checked.
                if ((headEnd == std::string::npos ? buffer.size() : headEnd)
                    > 65536)
                {
                    return Fail(Diag::kMalformedHttp,
                                "the response headers exceed 64 KiB");
                }
            }
            auto head = ParseHead(std::string_view(buffer).substr(0, headEnd));
            if (!head)
            {
                return Fail(head.error());
            }
            std::string body = buffer.substr(headEnd + 4);
            if (head->Count("content-length") > 1
                || head->Count("transfer-encoding") > 1
                || head->Count("location") > 1
                || (head->Count("content-length") != 0
                    && head->Count("transfer-encoding") != 0))
            {
                return Fail(
                    Diag::kMalformedHttp,
                    fmt::format("{} sent ambiguous framing or redirect headers",
                                url.host));
            }

            if (head->status == 301 || head->status == 302
                || head->status == 303 || head->status == 307
                || head->status == 308)
            {
                const auto location = head->Header("location");
                if (!location)
                {
                    return Fail(Diag::kMalformedHttp,
                                "a redirect has no Location header");
                }
                auto next = ResolveLocation(url, *location);
                if (!next)
                {
                    return Fail(
                        Error{ Diag::kUnauthorizedRedirect,
                               fmt::format("refusing the redirect from {} to "
                                           "'{}': not an HTTPS URL",
                                           url.ToString(),
                                           *location),
                               {} });
                }
                return std::optional<HttpsUrl>{ *next };
            }
            if (head->status != 200)
            {
                return Fail(Error{ Diag::kHttpStatus,
                                   fmt::format("{} answered {} for {}",
                                               url.host,
                                               head->status,
                                               url.ToString()),
                                   { { "status", std::to_string(head->status) },
                                     { "url", url.ToString() } } });
            }

            const auto transferEncoding = head->Header("transfer-encoding");
            const bool chunked
                = transferEncoding
                  && ToLowerAscii(*transferEncoding) == "chunked";
            if (transferEncoding && !chunked)
            {
                return Fail(Diag::kMalformedHttp,
                            fmt::format("unsupported Transfer-Encoding '{}'",
                                        *transferEncoding));
            }
            std::optional<std::uint64_t> length;
            if (!chunked)
            {
                if (const auto value = head->Header("content-length"))
                {
                    length = ParseDecimal(*value, UINT64_MAX);
                    if (!length)
                    {
                        return Fail(Diag::kMalformedHttp,
                                    "invalid Content-Length");
                    }
                    if (*length > options.maximumBytes)
                    {
                        return Fail(
                            Diag::kResponseTooLarge,
                            fmt::format(
                                "{} is {} bytes, more than the {} accepted",
                                url.ToString(),
                                *length,
                                options.maximumBytes));
                    }
                }
            }

            std::uint64_t delivered = 0;
            const BodySink counted
                = [&](const char *data, std::size_t size) -> Status {
                delivered += size;
                if (delivered > options.maximumBytes
                    || (length && delivered > *length))
                {
                    return Fail(
                        Diag::kResponseTooLarge,
                        fmt::format("{} sent more than the accepted size",
                                    url.ToString()));
                }
                if (auto written = sink(data, size); !written)
                {
                    return written;
                }
                if (options.progress)
                {
                    options.progress(delivered, length);
                }
                return {};
            };
            ChunkedDecoder decoder;
            const auto feed
                = [&](const char *data, std::size_t size) -> Status {
                if (size == 0)
                {
                    return {};
                }
                if (chunked)
                {
                    return decoder.Feed(data, size, counted);
                }
                if (length)
                {
                    const auto wanted = static_cast<std::size_t>(
                        std::min<std::uint64_t>(size, *length - delivered));
                    return counted(data, wanted);
                }
                return counted(data, size);
            };
            if (auto fed = feed(body.data(), body.size()); !fed)
            {
                return Fail(fed.error());
            }
            const auto complete = [&] {
                return chunked ? decoder.Finished()
                               : (length && delivered >= *length);
            };
            while (!complete())
            {
                auto received = connection.Receive(chunk, sizeof chunk);
                if (!received)
                {
                    return Fail(received.error());
                }
                if (*received == 0)
                {
                    if (!chunked && !length && !connection.Truncated())
                    {
                        break; // Delimited by the end of the connection.
                    }
                    return Fail(Diag::kMalformedHttp,
                                fmt::format("{} ended the connection before "
                                            "the body was complete",
                                            url.host));
                }
                if (auto fed = feed(chunk, *received); !fed)
                {
                    return Fail(fed.error());
                }
            }
            return std::optional<HttpsUrl>{};
        }
    } // namespace

    std::string
    HttpsUrl::ToString() const
    {
        return port == 443 ? fmt::format("https://{}{}", host, target)
                           : fmt::format("https://{}:{}{}", host, port, target);
    }

    Result<HttpsUrl>
    ParseHttpsUrl(std::string_view text)
    {
        const auto invalid = [&] {
            return Fail(Diag::kInvalidUrl,
                        fmt::format("'{}' is not a valid https:// URL", text));
        };
        if (!StartsWith(text, "https://"))
        {
            return invalid();
        }
        std::string_view rest = text.substr(8);
        if (rest.find('#') != std::string_view::npos)
        {
            return invalid();
        }
        const auto slash = rest.find('/');
        const std::string_view authority = rest.substr(0, slash);
        HttpsUrl url;
        url.target = slash == std::string_view::npos
                         ? "/"
                         : std::string(rest.substr(slash));
        if (authority.empty() || authority.find('@') != std::string_view::npos)
        {
            return invalid();
        }
        std::string_view host = authority;
        if (const auto colon = authority.rfind(':');
            colon != std::string_view::npos && authority.front() != '[')
        {
            host = authority.substr(0, colon);
            const auto port = ParseDecimal(authority.substr(colon + 1), 65535);
            if (!port || *port == 0)
            {
                return invalid();
            }
            url.port = static_cast<std::uint16_t>(*port);
        }
        if (!IsValidHostName(host))
        {
            return invalid();
        }
        for (const char c : url.target)
        {
            if (static_cast<unsigned char>(c) <= 0x20 || c == 0x7f)
            {
                return invalid();
            }
        }
        url.host = std::string(host);
        return url;
    }

    Result<HttpsUrl>
    ResolveLocation(const HttpsUrl &base, std::string_view location)
    {
        if (StartsWith(location, "/") && !StartsWith(location, "//"))
        {
            HttpsUrl next = base;
            next.target = std::string(location);
            for (const char c : next.target)
            {
                if (static_cast<unsigned char>(c) <= 0x20 || c == 0x7f)
                {
                    return Fail(Diag::kInvalidUrl,
                                "the redirect target is malformed");
                }
            }
            return next;
        }
        return ParseHttpsUrl(location);
    }

    Status
    ChunkedDecoder::Feed(const char *data,
                         std::size_t size,
                         const BodySink &sink)
    {
        std::size_t position = 0;
        while (position < size)
        {
            switch (state_)
            {
                case State::kSize:
                case State::kTrailer:
                case State::kDataEnd:
                {
                    const char c = data[position++];
                    if (c != '\n')
                    {
                        line_.push_back(c);
                        if (line_.size() > 4096)
                        {
                            return Fail(Diag::kMalformedHttp,
                                        "a chunk header line is too long");
                        }
                        break;
                    }
                    std::string_view line = line_;
                    if (!line.empty() && line.back() == '\r')
                    {
                        line.remove_suffix(1);
                    }
                    if (state_ == State::kDataEnd)
                    {
                        if (!line.empty())
                        {
                            return Fail(Diag::kMalformedHttp,
                                        "a chunk is not followed by CRLF");
                        }
                        state_ = State::kSize;
                    }
                    else if (state_ == State::kSize)
                    {
                        const auto extension = line.find(';');
                        const std::string_view hex
                            = TrimAscii(line.substr(0, extension));
                        if (hex.empty() || hex.size() > 15)
                        {
                            return Fail(Diag::kMalformedHttp,
                                        "a chunk size is malformed");
                        }
                        std::uint64_t value = 0;
                        for (const char h : hex)
                        {
                            int digit = -1;
                            if (h >= '0' && h <= '9')
                            {
                                digit = h - '0';
                            }
                            else if (h >= 'a' && h <= 'f')
                            {
                                digit = h - 'a' + 10;
                            }
                            else if (h >= 'A' && h <= 'F')
                            {
                                digit = h - 'A' + 10;
                            }
                            if (digit < 0)
                            {
                                return Fail(Diag::kMalformedHttp,
                                            "a chunk size is malformed");
                            }
                            value = value * 16
                                    + static_cast<std::uint64_t>(digit);
                        }
                        remaining_ = value;
                        state_ = value == 0 ? State::kTrailer : State::kData;
                    }
                    else if (line.empty())
                    {
                        state_ = State::kDone;
                    }
                    else
                    {
                        trailerBytes_ += line_.size();
                        if (trailerBytes_ > 65536)
                        {
                            return Fail(Diag::kMalformedHttp,
                                        "the chunked trailer exceeds 64 KiB");
                        }
                    }
                    line_.clear();
                    break;
                }
                case State::kData:
                {
                    const auto count = static_cast<std::size_t>(
                        std::min<std::uint64_t>(remaining_, size - position));
                    if (auto written = sink(data + position, count); !written)
                    {
                        return written;
                    }
                    position += count;
                    remaining_ -= count;
                    if (remaining_ == 0)
                    {
                        state_ = State::kDataEnd;
                    }
                    break;
                }
                case State::kDone:
                    return Fail(Diag::kMalformedHttp,
                                "data after the last chunk");
            }
        }
        return {};
    }

    Status
    HttpGetStream(std::string_view url,
                  const HttpOptions &options,
                  const BodySink &sink)
    {
        auto current = ParseHttpsUrl(url);
        if (!current)
        {
            return Fail(current.error());
        }
        std::vector<std::string> authorized = options.authorizedHosts;
        if (authorized.empty())
        {
            authorized.push_back(current->host);
        }
        if (!IsAuthorized(*current, authorized))
        {
            return Fail(Diag::kUnauthorizedRedirect,
                        fmt::format("{} is not an authorized download host",
                                    current->host));
        }
        for (int redirects = 0;; ++redirects)
        {
            auto next = RequestOnce(*current, options, sink);
            if (!next)
            {
                return Fail(next.error());
            }
            const std::optional<HttpsUrl> &target = *next;
            if (!target)
            {
                return {};
            }
            if (redirects >= options.maximumRedirects)
            {
                return Fail(Diag::kTooManyRedirects,
                            fmt::format("more than {} redirects from {}",
                                        options.maximumRedirects,
                                        std::string(url)));
            }
            if (!IsAuthorized(*target, authorized))
            {
                return Fail(
                    Diag::kUnauthorizedRedirect,
                    fmt::format(
                        "refusing the redirect to {}: not an authorized host",
                        target->ToString()));
            }
            current = *target;
        }
    }

    Result<std::string>
    HttpGet(std::string_view url, const HttpOptions &options)
    {
        std::string body;
        auto result
            = HttpGetStream(url,
                            options,
                            [&](const char *data, std::size_t size) -> Status {
                                body.append(data, size);
                                return {};
                            });
        if (!result)
        {
            return Fail(result.error());
        }
        return body;
    }

    Status
    HttpDownload(std::string_view url,
                 const fs::path &destination,
                 const HttpOptions &options)
    {
        std::ofstream file(destination, std::ios::binary | std::ios::trunc);
        if (!file)
        {
            return Fail(
                Diag::kFilesystemError,
                fmt::format("could not create {}", destination.string()));
        }
        auto result = HttpGetStream(
            url,
            options,
            [&](const char *data, std::size_t size) -> Status {
                file.write(data, static_cast<std::streamsize>(size));
                if (!file)
                {
                    return Fail(Diag::kFilesystemError,
                                fmt::format("could not write {}",
                                            destination.string()));
                }
                return {};
            });
        file.close();
        if (!result)
        {
            return result;
        }
        if (!file)
        {
            return Fail(
                Diag::kFilesystemError,
                fmt::format("could not write {}", destination.string()));
        }
        return {};
    }

} // namespace Canonique::Tazelish
