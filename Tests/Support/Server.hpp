// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "Canonique/Platform/Platform.hpp"
#include "Tests/Support/Files.hpp"

struct tls;
struct tls_config;

namespace Canonique::Tazelish::Testing
{
    /// What the server does with one request: the raw bytes of the response and
    /// how the connection ends.
    struct Reply
    {
        std::string bytes;
        /// Whether the TLS connection is closed properly, with close_notify.
        bool closeNotify = true;
        /// Keep the connection open after the bytes until the client leaves or
        /// the server stops.
        bool stall = false;
    };

    /// A complete response with Content-Length.
    Reply
    Respond(const std::string &body,
            const std::string &status = "200 OK",
            const std::vector<std::pair<std::string, std::string>> &headers
            = {});
    Reply
    Redirect(const std::string &location,
             const std::string &status = "302 Found");

    struct ServerOptions
    {
        /// The DNS name, or IPv4 address, of the certificate.
        std::string certificateName = "localhost";
        bool expiredCertificate = false;
        /// The versions the server offers, TLS_PROTOCOL_* of libtls; 0 for 1.2
        /// and 1.3.
        unsigned protocols = 0;
        /// Instead of a TLS handshake, these bytes answer the client's first
        /// ones, and the connection stays open until the client leaves.
        std::optional<std::string> rawHandshake;
    };

    /// An HTTPS server on the loopback interface with its own certificate
    /// authority, made at start.
    class TlsServer
    {
    public:
        using Handler = std::function<Reply(const std::string &path)>;

        explicit TlsServer(Handler handler, const ServerOptions &options = {});
        ~TlsServer();
        TlsServer(const TlsServer &) = delete;
        TlsServer &
        operator=(const TlsServer &) = delete;

        /// "https://localhost:<port>/".
        std::string
        BaseUrl() const;
        std::string
        Url(const std::string &path) const
        {
            return BaseUrl() + path;
        }
        unsigned
        Port() const
        {
            return port_;
        }
        /// The PEM file of the authority that signed the server's certificate.
        std::string
        CaFile() const
        {
            return PathText(directory_ / "ca.pem");
        }
        /// The paths requested so far, without the leading slash.
        std::vector<std::string>
        Requests();
        /// What the client sent back to ServerOptions::rawHandshake; waits for
        /// the client to leave.
        std::string
        AnswerToRawHandshake(int seconds);
        /// Blocks until a stalling reply has been sent. False after the
        /// timeout.
        bool
        WaitForStall(int seconds);

    private:
        void
        Accept();
        void
        Serve(std::intptr_t socket);
        void
        AnswerRaw(std::intptr_t socket, const std::string &hello);

        Handler handler_;
        TempDirectory directory_;
        std::optional<std::string> rawHandshake_;
        struct tls_config *config_ = nullptr;
        struct tls *context_ = nullptr;
        /// A socket: a descriptor on Unix, a SOCKET on Windows.
        std::intptr_t listener_ = -1;
        unsigned port_ = 0;
        std::atomic<bool> stopping_{ false };
        std::mutex mutex_;
        std::condition_variable stalledCondition_;
        bool stalled_ = false;
        std::vector<std::string> requests_;
        std::optional<std::string> answer_;
        std::condition_variable answeredCondition_;
        std::thread acceptor_;
        std::vector<std::thread> connections_;
    };

} // namespace Canonique::Tazelish::Testing
