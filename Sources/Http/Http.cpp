// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <chrono>
#include <climits>
#include <fmt/format.h>
#include <fstream>

#include "Canonique/Http/Http.hpp"
#include "Canonique/Text/Text.hpp"

#if defined(_WIN32)
// Keeps wincrypt.h, whose names collide with LibreSSL's, out of windows.h.
#    ifndef WIN32_LEAN_AND_MEAN
#        define WIN32_LEAN_AND_MEAN
#    endif
#    ifndef NOMINMAX
#        define NOMINMAX
#    endif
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
#    include <unistd.h>
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <tls.h>

namespace Canonique::Tazelish
{
    namespace
    {
        constexpr std::string_view kUserAgent = "tazelish/0.1.0";
        /// Limits on what is read into memory as trusted certificates.
        constexpr std::size_t kMaximumCaFileBytes = 16U << 20U;
        constexpr std::size_t kMaximumCertificateBytes = 64U << 10U;
        constexpr std::string_view kCertificateMarker
            = "-----BEGIN CERTIFICATE-----";
        /// How long one wait lasts before cancellation is looked at again.
        constexpr long long kWaitSliceMilliseconds = 100;

        using Clock = std::chrono::steady_clock;

        void
        CloseSocket(SocketHandle socket)
        {
#if defined(_WIN32)
            closesocket(socket);
#else
            ::close(socket);
#endif
        }

        int
        SocketError()
        {
#if defined(_WIN32)
            return WSAGetLastError();
#else
            return errno;
#endif
        }

        /// Whether a socket call only has to be made again once the socket is
        /// ready.
        bool
        IsRetryable(int error)
        {
#if defined(_WIN32)
            return error == WSAEWOULDBLOCK || error == WSAEINTR
                   || error == WSAEINPROGRESS;
#else
            return error == EAGAIN || error == EWOULDBLOCK || error == EINTR
                   || error == EINPROGRESS;
#endif
        }

        enum class Wait : std::uint8_t
        {
            kReady,
            kTimedOut,
            kCancelled,
            kFailed,
        };

        /// Waits until the socket is ready for `events`, the deadline passes or
        /// cancellation is requested.
        Wait
        WaitFor(SocketHandle socket, short events, Clock::time_point deadline)
        {
            for (;;)
            {
                if (CancellationRequested())
                {
                    return Wait::kCancelled;
                }
                const long long left
                    = std::chrono::duration_cast<std::chrono::milliseconds>(
                          deadline - Clock::now())
                          .count();
                if (left <= 0)
                {
                    return Wait::kTimedOut;
                }
                const int slice
                    = static_cast<int>(std::min(left, kWaitSliceMilliseconds));
#if defined(_WIN32)
                WSAPOLLFD descriptor{ socket, events, 0 };
                const int ready = WSAPoll(&descriptor, 1, slice);
#else
                pollfd descriptor{ socket, events, 0 };
                const int ready = ::poll(&descriptor, 1, slice);
#endif
                if (ready > 0)
                {
                    return Wait::kReady;
                }
                if (ready < 0 && !IsRetryable(SocketError()))
                {
                    return Wait::kFailed;
                }
            }
        }

        Clock::time_point
        DeadlineAfter(int seconds)
        {
            return Clock::now() + std::chrono::seconds(seconds);
        }

        std::optional<std::string>
        ReadCaFile(const std::string &path)
        {
            std::ifstream file(path, std::ios::binary);
            if (!file)
            {
                return std::nullopt;
            }
            std::string content;
            char buffer[1U << 14U];
            while (file)
            {
                file.read(buffer, sizeof buffer);
                content.append(buffer, static_cast<std::size_t>(file.gcount()));
                if (content.size() > kMaximumCaFileBytes)
                {
                    return std::nullopt;
                }
            }
            if (file.bad())
            {
                return std::nullopt;
            }
            return content;
        }

        std::string
        SystemRoots()
        {
#if defined(_WIN32)
            return PemOfCertificates(WindowsRootCertificates());
#elif defined(__APPLE__)
            return ReadSystemBundle({ "/etc/ssl/cert.pem" });
#else
            // Debian, Ubuntu, Arch and Alpine; Fedora and RHEL; openSUSE.
            return ReadSystemBundle(
                { "/etc/ssl/certs/ca-certificates.crt",
                  "/etc/pki/tls/certs/ca-bundle.crt",
                  "/etc/ssl/ca-bundle.pem",
                  "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                  "/etc/ssl/cert.pem" });
#endif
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
                tls_free(tls_);
                tls_config_free(config_);
                if (socket_ != kInvalidSocket)
                {
                    CloseSocket(socket_);
                }
            }

            Status
            Connect(const HttpsUrl &url, const HttpOptions &options)
            {
                timeoutSeconds_ = options.timeoutSeconds;
                if (auto connected = ConnectSocket(url); !connected)
                {
                    return connected;
                }
                if (auto configured = Configure(url, options); !configured)
                {
                    return configured;
                }
                return Handshake(url);
            }

            Status
            Send(std::string_view data)
            {
                while (!data.empty())
                {
                    if (CancellationRequested())
                    {
                        return Fail(Diag::kInterrupted,
                                    "interrupted while sending the request");
                    }
                    const auto sent = tls_write(tls_, data.data(), data.size());
                    if (sent == TLS_WANT_POLLIN || sent == TLS_WANT_POLLOUT)
                    {
                        const Wait waited
                            = Await(sent, DeadlineAfter(timeoutSeconds_));
                        if (waited == Wait::kCancelled)
                        {
                            return Fail(
                                Diag::kInterrupted,
                                "interrupted while sending the request");
                        }
                        if (waited == Wait::kTimedOut)
                        {
                            return Fail(Diag::kNetworkTimeout,
                                        "timed out while sending the request");
                        }
                        if (waited == Wait::kReady)
                        {
                            continue;
                        }
                    }
                    if (sent <= 0)
                    {
                        return Fail(
                            Diag::kConnectionFailed,
                            fmt::format("sending failed: {}", LastError()));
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
                    const auto received = tls_read(tls_, buffer, size);
                    if (received > 0)
                    {
                        return static_cast<std::size_t>(received);
                    }
                    if (received == 0)
                    {
                        // A close_notify ends the session before the socket is
                        // read to its end. The caller checks whether the body
                        // is complete.
                        truncated_ = peerClosed_;
                        return std::size_t{ 0 };
                    }
                    if (received == TLS_WANT_POLLIN
                        || received == TLS_WANT_POLLOUT)
                    {
                        const Wait waited
                            = Await(received, DeadlineAfter(timeoutSeconds_));
                        if (waited == Wait::kReady)
                        {
                            continue;
                        }
                        if (waited == Wait::kCancelled)
                        {
                            return Fail(Diag::kInterrupted,
                                        "interrupted while receiving");
                        }
                        if (waited == Wait::kTimedOut)
                        {
                            return Fail(Diag::kNetworkTimeout,
                                        "the server stopped responding");
                        }
                    }
                    return Fail(
                        Diag::kConnectionFailed,
                        fmt::format("receiving failed: {}", LastError()));
                }
            }

        private:
            /// libtls reads and writes through these, so that no write raises
            /// SIGPIPE and every wait is ours.
            static ssize_t
            ReadSocket(struct tls *, void *buffer, std::size_t size, void *self)
            {
                auto &connection = *static_cast<TlsConnection *>(self);
#if defined(_WIN32)
                const int received = ::recv(
                    connection.socket_,
                    static_cast<char *>(buffer),
                    static_cast<int>(std::min<std::size_t>(size, INT_MAX)),
                    0);
#else
                const auto received
                    = ::recv(connection.socket_, buffer, size, 0);
#endif
                if (received > 0)
                {
                    return received;
                }
                if (received == 0)
                {
                    connection.peerClosed_ = true;
                    return 0;
                }
                return IsRetryable(SocketError()) ? TLS_WANT_POLLIN : -1;
            }

            static ssize_t
            WriteSocket(struct tls *,
                        const void *buffer,
                        std::size_t size,
                        void *self)
            {
                auto &connection = *static_cast<TlsConnection *>(self);
#if defined(_WIN32)
                const int sent = ::send(
                    connection.socket_,
                    static_cast<const char *>(buffer),
                    static_cast<int>(std::min<std::size_t>(size, INT_MAX)),
                    0);
#else
#    if defined(MSG_NOSIGNAL)
                constexpr int kFlags = MSG_NOSIGNAL;
#    else
                constexpr int kFlags = 0; // SO_NOSIGPIPE is set instead.
#    endif
                const auto sent
                    = ::send(connection.socket_, buffer, size, kFlags);
#endif
                if (sent >= 0)
                {
                    return sent;
                }
                return IsRetryable(SocketError()) ? TLS_WANT_POLLOUT : -1;
            }

            Wait
            Await(ssize_t wanted, Clock::time_point deadline) const
            {
                return WaitFor(socket_,
                               static_cast<short>(wanted == TLS_WANT_POLLIN
                                                      ? POLLIN
                                                      : POLLOUT),
                               deadline);
            }

            std::string
            LastError() const
            {
                const char *message = tls_error(tls_);
                return message != nullptr ? message : "unknown error";
            }

            Status
            Configure(const HttpsUrl &url, const HttpOptions &options)
            {
                auto roots = TrustRoots(SystemRoots(), options.extraCaFile);
                if (!roots)
                {
                    return Fail(roots.error());
                }
                config_ = tls_config_new();
                tls_ = tls_client();
                if (config_ == nullptr || tls_ == nullptr)
                {
                    return Fail(Diag::kTlsFailure, "LibreSSL: out of memory");
                }
                // The certificate chain, its validity period and the host name
                // are verified unless a libtls configuration says otherwise.
                // Nothing here does.
                if (tls_config_set_protocols(config_,
                                             TLS_PROTOCOL_TLSv1_2
                                                 | TLS_PROTOCOL_TLSv1_3)
                        != 0
                    || tls_config_set_ca_mem(
                           config_,
                           reinterpret_cast<const std::uint8_t *>(
                               roots->data()),
                           roots->size())
                           != 0)
                {
                    const char *message = tls_config_error(config_);
                    return Fail(Diag::kTlsFailure,
                                fmt::format("LibreSSL configuration: {}",
                                            message != nullptr
                                                ? message
                                                : "unknown error"));
                }
                if (tls_configure(tls_, config_) != 0
                    || tls_connect_cbs(tls_,
                                       ReadSocket,
                                       WriteSocket,
                                       this,
                                       url.host.c_str())
                           != 0)
                {
                    return Fail(
                        Diag::kTlsFailure,
                        fmt::format("LibreSSL session: {}", LastError()));
                }
                return {};
            }

            Status
            Handshake(const HttpsUrl &url)
            {
                // One deadline for the whole handshake, however slowly it
                // moves.
                const auto deadline = DeadlineAfter(timeoutSeconds_);
                for (;;)
                {
                    if (CancellationRequested())
                    {
                        return Fail(Diag::kInterrupted,
                                    "interrupted during the TLS handshake");
                    }
                    const int result = tls_handshake(tls_);
                    if (result == 0)
                    {
                        return {};
                    }
                    if (result == TLS_WANT_POLLIN || result == TLS_WANT_POLLOUT)
                    {
                        const Wait waited = Await(result, deadline);
                        if (waited == Wait::kReady)
                        {
                            continue;
                        }
                        if (waited == Wait::kCancelled)
                        {
                            return Fail(Diag::kInterrupted,
                                        "interrupted during the TLS handshake");
                        }
                        return Fail(
                            Diag::kTlsFailure,
                            fmt::format("TLS handshake with {} failed: {}",
                                        url.host,
                                        waited == Wait::kTimedOut
                                            ? "timed out"
                                            : "the socket failed"));
                    }
                    return Fail(HandshakeFailure(url.host, LastError()));
                }
            }

            /// Says when it is the certificate that was refused: its chain or
            /// validity period, or the name in it.
            static Error
            HandshakeFailure(const std::string &host, std::string_view reason)
            {
                constexpr std::string_view kChain
                    = "certificate verification failed: ";
                const bool chain = StartsWith(reason, kChain);
                if (chain)
                {
                    reason.remove_prefix(kChain.size());
                }
                if (chain
                    || reason.find("not present in server certificate")
                           != std::string_view::npos)
                {
                    return Error{ Diag::kTlsFailure,
                                  fmt::format("the certificate of {} could not "
                                              "be verified: {}",
                                              host,
                                              reason),
                                  {} };
                }
                return Error{ Diag::kTlsFailure,
                              fmt::format("TLS handshake with {} failed: {}",
                                          host,
                                          reason),
                              {} };
            }

            Status
            ConnectSocket(const HttpsUrl &url)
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
                                           timeoutSeconds_,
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

            /// Leaves the socket non-blocking.
            static bool
            ConnectWithTimeout(SocketHandle socket,
                               const addrinfo *address,
                               int timeoutSeconds,
                               std::string &error)
            {
                if (!Prepare(socket))
                {
                    error = SystemErrorMessage(SocketError());
                    return false;
                }
#if defined(_WIN32)
                const int length = static_cast<int>(address->ai_addrlen);
#else
                const socklen_t length = address->ai_addrlen;
#endif
                if (::connect(socket, address->ai_addr, length) == 0)
                {
                    return true;
                }
                if (!IsRetryable(SocketError()))
                {
                    error = SystemErrorMessage(SocketError());
                    return false;
                }
                const Wait waited
                    = WaitFor(socket, POLLOUT, DeadlineAfter(timeoutSeconds));
                if (waited != Wait::kReady)
                {
                    error = waited == Wait::kTimedOut
                                ? "timed out"
                                : SystemErrorMessage(SocketError());
                    return false;
                }
                int socketError = 0;
#if defined(_WIN32)
                int size = sizeof socketError;
                auto *value = reinterpret_cast<char *>(&socketError);
#else
                socklen_t size = sizeof socketError;
                int *value = &socketError;
#endif
                if (getsockopt(socket, SOL_SOCKET, SO_ERROR, value, &size) != 0)
                {
                    error = SystemErrorMessage(SocketError());
                    return false;
                }
                if (socketError != 0)
                {
                    error = SystemErrorMessage(socketError);
                    return false;
                }
                return true;
            }

            /// Non-blocking, not inherited by a program this one starts, and no
            /// SIGPIPE where send() cannot say so.
            static bool
            Prepare(SocketHandle socket)
            {
#if defined(_WIN32)
                u_long nonBlocking = 1;
                return ioctlsocket(socket,
                                   static_cast<long>(FIONBIO),
                                   &nonBlocking)
                       == 0;
#else
                const int flags = fcntl(socket, F_GETFL, 0);
                bool prepared
                    = flags >= 0
                      && fcntl(socket,
                               F_SETFL,
                               static_cast<int>(
                                   static_cast<unsigned>(flags)
                                   | static_cast<unsigned>(O_NONBLOCK)))
                             == 0
                      && fcntl(socket, F_SETFD, FD_CLOEXEC) == 0;
#    if defined(SO_NOSIGPIPE)
                const int enabled = 1;
                prepared = prepared
                           && setsockopt(socket,
                                         SOL_SOCKET,
                                         SO_NOSIGPIPE,
                                         &enabled,
                                         sizeof enabled)
                                  == 0;
#    endif
                return prepared;
#endif
            }

            SocketHandle socket_ = kInvalidSocket;
            struct tls_config *config_ = nullptr;
            struct tls *tls_ = nullptr;
            int timeoutSeconds_ = 0;
            bool peerClosed_ = false;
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
    ReadSystemBundle(const std::vector<std::string> &files)
    {
        for (const std::string &path : files)
        {
            if (auto content = ReadCaFile(path);
                content
                && content->find(kCertificateMarker) != std::string::npos)
            {
                return std::move(*content);
            }
        }
        return {};
    }

    std::string
    PemOfCertificates(const std::vector<std::string> &certificates)
    {
        std::string pem;
        for (const std::string &der : certificates)
        {
            if (der.size() > kMaximumCertificateBytes)
            {
                continue;
            }
            const auto *position
                = reinterpret_cast<const unsigned char *>(der.data());
            X509 *certificate
                = d2i_X509(nullptr, &position, static_cast<long>(der.size()));
            BIO *output = BIO_new(BIO_s_mem());
            if (certificate != nullptr && output != nullptr
                && PEM_write_bio_X509(output, certificate) == 1)
            {
                char *data = nullptr;
                const long size = BIO_get_mem_data(output, &data);
                if (size > 0)
                {
                    pem.append(data, static_cast<std::size_t>(size));
                }
            }
            BIO_free(output);
            X509_free(certificate);
        }
        ERR_clear_error();
        return pem;
    }

    Result<std::string>
    TrustRoots(std::string systemRoots,
               const std::optional<std::string> &extraCaFile)
    {
        std::string roots = std::move(systemRoots);
        if (extraCaFile)
        {
            const auto extra = ReadCaFile(*extraCaFile);
            if (!extra || extra->find(kCertificateMarker) == std::string::npos)
            {
                return Fail(
                    Diag::kTlsFailure,
                    fmt::format("could not load the CA file {}", *extraCaFile));
            }
            roots += '\n';
            roots += *extra;
        }
        if (roots.find(kCertificateMarker) == std::string::npos)
        {
            return Fail(Diag::kTlsFailure,
                        "no trusted CA certificates were found in the system "
                        "trust store");
        }
        return roots;
    }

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
                fmt::format("could not create {}", PathText(destination)));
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
                                            PathText(destination)));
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
                fmt::format("could not write {}", PathText(destination)));
        }
        return {};
    }

} // namespace Canonique::Tazelish
