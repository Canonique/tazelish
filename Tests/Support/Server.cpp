// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#if defined(_WIN32)
#    ifndef WIN32_LEAN_AND_MEAN
#        define WIN32_LEAN_AND_MEAN
#    endif
// Before <windows.h>, which the headers below may include.
#    include <winsock2.h>
#    include <ws2tcpip.h>
#else
#    include <arpa/inet.h>
#    include <fcntl.h>
#    include <netinet/in.h>
#    include <poll.h>
#    include <sys/socket.h>
#    include <unistd.h>
#endif

#include <chrono>
#include <fmt/format.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <tls.h>

#include "Tests/Support/Check.hpp"
#include "Tests/Support/Server.hpp"

namespace Canonique::Tazelish::Testing
{
    Reply
    Respond(const std::string &body,
            const std::string &status,
            const std::vector<std::pair<std::string, std::string>> &headers)
    {
        Reply reply;
        reply.bytes = fmt::format(
            "HTTP/1.1 {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            status,
            body.size());
        for (const auto &[name, value] : headers)
        {
            reply.bytes += fmt::format("{}: {}\r\n", name, value);
        }
        reply.bytes += "\r\n" + body;
        return reply;
    }

    Reply
    Redirect(const std::string &location, const std::string &status)
    {
        return Respond("", status, { { "Location", location } });
    }

    namespace
    {
#if defined(_WIN32)
        using Socket = SOCKET;

        void
        StartSockets()
        {
            static const int started = [] {
                WSADATA data{};
                return WSAStartup(MAKEWORD(2, 2), &data);
            }();
            Check(started == 0, "WSAStartup");
        }

        /// Whether the socket can be read within 50 milliseconds.
        bool
        Readable(Socket socket)
        {
            WSAPOLLFD waiting{ socket, POLLRDNORM, 0 };
            return WSAPoll(&waiting, 1, 50) > 0;
        }

        int
        Receive(Socket socket, void *buffer, std::size_t size, int flags = 0)
        {
            return recv(socket,
                        static_cast<char *>(buffer),
                        static_cast<int>(size),
                        flags);
        }

        int
        Send(Socket socket, const void *buffer, std::size_t size)
        {
            return send(socket,
                        static_cast<const char *>(buffer),
                        static_cast<int>(size),
                        0);
        }

        void
        CloseSocket(Socket socket)
        {
            closesocket(socket);
        }

        /// The programs the tests run must not get the server's sockets.
        void
        KeepFromChildren(Socket socket)
        {
            Check(SetHandleInformation(reinterpret_cast<HANDLE>(socket),
                                       HANDLE_FLAG_INHERIT,
                                       0)
                      != 0,
                  "SetHandleInformation");
        }

        void
        LimitWaits(Socket socket, int seconds)
        {
            const DWORD milliseconds = static_cast<DWORD>(seconds) * 1000U;
            const auto *value = reinterpret_cast<const char *>(&milliseconds);
            setsockopt(socket,
                       SOL_SOCKET,
                       SO_RCVTIMEO,
                       value,
                       sizeof milliseconds);
            setsockopt(socket,
                       SOL_SOCKET,
                       SO_SNDTIMEO,
                       value,
                       sizeof milliseconds);
        }

        constexpr int kShutdownWrite = SD_SEND;
        using AddressLength = int;
#else
        using Socket = int;

        void
        StartSockets()
        {}

        bool
        Readable(Socket socket)
        {
            pollfd waiting{ socket, POLLIN, 0 };
            return poll(&waiting, 1, 50) > 0;
        }

        ssize_t
        Receive(Socket socket, void *buffer, std::size_t size, int flags = 0)
        {
            return recv(socket, buffer, size, flags);
        }

        // send() must not raise SIGPIPE when the client has left.
        ssize_t
        Send(Socket socket, const void *buffer, std::size_t size)
        {
#    if defined(MSG_NOSIGNAL)
            constexpr int kFlags = MSG_NOSIGNAL;
#    else
            constexpr int kFlags = 0; // SO_NOSIGPIPE is set instead.
#    endif
            return send(socket, buffer, size, kFlags);
        }

        void
        CloseSocket(Socket socket)
        {
            close(socket);
        }

        void
        KeepFromChildren(Socket socket)
        {
            Check(fcntl(socket, F_SETFD, FD_CLOEXEC) == 0, "fcntl");
        }

        void
        LimitWaits(Socket socket, int seconds)
        {
            timeval limit{ seconds, 0 };
            setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
            setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
        }

        constexpr int kShutdownWrite = SHUT_WR;
        using AddressLength = socklen_t;
#endif

        EVP_PKEY *
        NewKey()
        {
            EC_KEY *curve = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            EVP_PKEY *key = EVP_PKEY_new();
            Check(curve != nullptr && key != nullptr, "key init");
            EC_KEY_set_asn1_flag(curve, OPENSSL_EC_NAMED_CURVE);
            Check(EC_KEY_generate_key(curve) == 1
                      && EVP_PKEY_assign_EC_KEY(key, curve) == 1,
                  "key generation");
            return key;
        }

        X509 *
        NewCertificate(const std::string &commonName,
                       EVP_PKEY *key,
                       long serial,
                       bool expired)
        {
            X509 *certificate = X509_new();
            Check(certificate != nullptr
                      && X509_set_version(certificate, 2) == 1
                      && ASN1_INTEGER_set(X509_get_serialNumber(certificate),
                                          serial)
                             == 1,
                  "certificate init");
            Check(X509_gmtime_adj(X509_getm_notBefore(certificate), -7200)
                          != nullptr
                      && X509_gmtime_adj(X509_getm_notAfter(certificate),
                                         expired ? -3600 : 86400)
                             != nullptr,
                  "validity");
            Check(
                X509_NAME_add_entry_by_txt(
                    X509_get_subject_name(certificate),
                    "CN",
                    MBSTRING_ASC,
                    reinterpret_cast<const unsigned char *>(commonName.c_str()),
                    -1,
                    -1,
                    0) == 1
                    && X509_set_pubkey(certificate, key) == 1,
                "name and key");
            return certificate;
        }

        void
        AddExtension(X509 *certificate,
                     X509 *issuer,
                     int extension,
                     std::string value)
        {
            X509V3_CTX context;
            X509V3_set_ctx(&context, issuer, certificate, nullptr, nullptr, 0);
            X509_EXTENSION *made = X509V3_EXT_conf_nid(nullptr,
                                                       &context,
                                                       extension,
                                                       value.data());
            Check(made != nullptr && X509_add_ext(certificate, made, -1) == 1,
                  "extension " + value);
            X509_EXTENSION_free(made);
        }

        void
        Sign(X509 *certificate, X509 *issuer, EVP_PKEY *issuerKey)
        {
            Check(
                X509_set_issuer_name(certificate, X509_get_subject_name(issuer))
                        == 1
                    && X509_sign(certificate, issuerKey, EVP_sha256()) > 0,
                "signature");
        }

        template<typename Write>
        std::string
        Pem(Write write)
        {
            BIO *output = BIO_new(BIO_s_mem());
            Check(output != nullptr && write(output) == 1, "export");
            char *data = nullptr;
            const long size = BIO_get_mem_data(output, &data);
            std::string pem(data, static_cast<std::size_t>(size));
            BIO_free(output);
            return pem;
        }

        std::string
        PemOf(X509 *certificate)
        {
            return Pem([&](BIO *output) {
                return PEM_write_bio_X509(output, certificate);
            });
        }

        // The server's side of the callbacks, on a blocking socket with
        // timeouts.
        ssize_t
        ReadSocket(struct tls *, void *buffer, std::size_t size, void *socket)
        {
            return Receive(*static_cast<Socket *>(socket), buffer, size);
        }

        ssize_t
        WriteSocket(struct tls *,
                    const void *buffer,
                    std::size_t size,
                    void *socket)
        {
            return Send(*static_cast<Socket *>(socket), buffer, size);
        }
    } // namespace

    TlsServer::TlsServer(Handler handler, const ServerOptions &options)
        : handler_(std::move(handler))
        , rawHandshake_(options.rawHandshake)
    {
        StartSockets();
        EVP_PKEY *authorityKey = NewKey();
        X509 *authority
            = NewCertificate("Tazelish test authority", authorityKey, 1, false);
        AddExtension(authority,
                     authority,
                     NID_basic_constraints,
                     "critical,CA:TRUE");
        AddExtension(authority,
                     authority,
                     NID_key_usage,
                     "critical,keyCertSign");
        AddExtension(authority, authority, NID_subject_key_identifier, "hash");
        Sign(authority, authority, authorityKey);

        EVP_PKEY *serverKey = NewKey();
        X509 *server = NewCertificate(options.certificateName,
                                      serverKey,
                                      2,
                                      options.expiredCertificate);
        in_addr address4{};
        const bool isAddress
            = inet_pton(AF_INET, options.certificateName.c_str(), &address4)
              == 1;
        AddExtension(server, authority, NID_basic_constraints, "CA:FALSE");
        AddExtension(server,
                     authority,
                     NID_key_usage,
                     "critical,digitalSignature");
        AddExtension(server, authority, NID_ext_key_usage, "serverAuth");
        AddExtension(server,
                     authority,
                     NID_subject_alt_name,
                     (isAddress ? "IP:" : "DNS:") + options.certificateName);
        AddExtension(server, authority, NID_subject_key_identifier, "hash");
        AddExtension(server, authority, NID_authority_key_identifier, "keyid");
        Sign(server, authority, authorityKey);

        WriteText(directory_ / "ca.pem", PemOf(authority));
        const std::string certificate = PemOf(server);
        const std::string key = Pem([&](BIO *output) {
            return PEM_write_bio_PrivateKey(output,
                                            serverKey,
                                            nullptr,
                                            nullptr,
                                            0,
                                            nullptr,
                                            nullptr);
        });
        X509_free(server);
        X509_free(authority);
        EVP_PKEY_free(serverKey);
        EVP_PKEY_free(authorityKey);

        config_ = tls_config_new();
        context_ = tls_server();
        Check(config_ != nullptr && context_ != nullptr, "server init");
        const unsigned protocols
            = options.protocols != 0
                  ? options.protocols
                  : (TLS_PROTOCOL_TLSv1_2 | TLS_PROTOCOL_TLSv1_3);
        Check(tls_config_set_protocols(config_, protocols) == 0
                  && tls_config_set_keypair_mem(
                         config_,
                         reinterpret_cast<const std::uint8_t *>(
                             certificate.data()),
                         certificate.size(),
                         reinterpret_cast<const std::uint8_t *>(key.data()),
                         key.size())
                         == 0
                  && tls_configure(context_, config_) == 0,
              "server configuration");

        const Socket listener = socket(AF_INET, SOCK_STREAM, 0);
#if defined(_WIN32)
        Check(listener != INVALID_SOCKET, "socket");
#else
        Check(listener >= 0, "socket");
#endif
        listener_ = static_cast<std::intptr_t>(listener);
        KeepFromChildren(listener);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Check(bind(listener,
                   reinterpret_cast<sockaddr *>(&address),
                   sizeof(address))
                  == 0,
              "bind");
        Check(listen(listener, 16) == 0, "listen");
        AddressLength length = sizeof(address);
        Check(getsockname(listener,
                          reinterpret_cast<sockaddr *>(&address),
                          &length)
                  == 0,
              "getsockname");
        port_ = ntohs(address.sin_port);
        acceptor_ = std::thread([this] {
            Accept();
        });
    }

    TlsServer::~TlsServer()
    {
        stopping_ = true;
        acceptor_.join();
        for (auto &connection : connections_)
        {
            connection.join();
        }
        CloseSocket(static_cast<Socket>(listener_));
        tls_free(context_);
        tls_config_free(config_);
    }

    std::string
    TlsServer::BaseUrl() const
    {
        return fmt::format("https://localhost:{}/", port_);
    }

    std::vector<std::string>
    TlsServer::Requests()
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return requests_;
    }

    std::string
    TlsServer::AnswerToRawHandshake(int seconds)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        Check(answeredCondition_.wait_for(lock,
                                          std::chrono::seconds(seconds),
                                          [this] {
                                              return answer_.has_value();
                                          }),
              "no answer to the raw handshake");
        return answer_.value_or(std::string());
    }

    bool
    TlsServer::WaitForStall(int seconds)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return stalledCondition_.wait_for(lock,
                                          std::chrono::seconds(seconds),
                                          [this] {
                                              return stalled_;
                                          });
    }

    void
    TlsServer::Accept()
    {
        const auto listener = static_cast<Socket>(listener_);
        while (!stopping_)
        {
            if (!Readable(listener))
            {
                continue;
            }
            const Socket socket = accept(listener, nullptr, nullptr);
#if defined(_WIN32)
            if (socket != INVALID_SOCKET)
#else
            if (socket >= 0)
#endif
            {
                KeepFromChildren(socket);
                connections_.emplace_back([this, socket] {
                    Serve(static_cast<std::intptr_t>(socket));
                });
            }
        }
    }

    void
    TlsServer::AnswerRaw(std::intptr_t connection, const std::string &hello)
    {
        auto socket = static_cast<Socket>(connection);
        char buffer[4096];
        // The client's first flight, then whatever it says to the answer.
        if (Receive(socket, buffer, sizeof(buffer)) > 0 && !hello.empty())
        {
            const ssize_t written
                = WriteSocket(nullptr, hello.data(), hello.size(), &socket);
            Check(written == static_cast<ssize_t>(hello.size()),
                  "raw handshake");
        }
        std::string answer;
        while (!stopping_)
        {
            if (!Readable(socket))
            {
                continue;
            }
            const auto received = Receive(socket, buffer, sizeof(buffer));
            if (received <= 0)
            {
                break;
            }
            answer.append(buffer, static_cast<std::size_t>(received));
        }
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            answer_ = answer;
        }
        answeredCondition_.notify_all();
    }

    void
    TlsServer::Serve(std::intptr_t connection)
    {
        auto socket = static_cast<Socket>(connection);
        // A client that never speaks must not hang the test at shutdown.
        LimitWaits(socket, 5);
#if defined(SO_NOSIGPIPE)
        const int enabled = 1;
        setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
        if (rawHandshake_)
        {
            AnswerRaw(connection, *rawHandshake_);
            CloseSocket(socket);
            return;
        }

        struct tls *session = nullptr;
        Check(
            tls_accept_cbs(context_, &session, ReadSocket, WriteSocket, &socket)
                == 0,
            "session");
        const bool connected = tls_handshake(session) == 0;

        std::string request;
        while (connected && request.find("\r\n\r\n") == std::string::npos
               && request.size() < 65536)
        {
            char buffer[4096];
            const ssize_t received = tls_read(session, buffer, sizeof(buffer));
            if (received <= 0)
            {
                break;
            }
            request.append(buffer, static_cast<std::size_t>(received));
        }

        if (request.find("\r\n\r\n") != std::string::npos
            && request.compare(0, 5, "GET /") == 0)
        {
            const std::string path
                = request.substr(5, request.find(' ', 5) - 5);
            Reply reply;
            {
                const std::lock_guard<std::mutex> lock(mutex_);
                requests_.push_back(path);
                reply = handler_(path);
            }
            std::size_t sent = 0;
            while (sent < reply.bytes.size())
            {
                const ssize_t written = tls_write(session,
                                                  reply.bytes.data() + sent,
                                                  reply.bytes.size() - sent);
                if (written <= 0)
                {
                    break;
                }
                sent += static_cast<std::size_t>(written);
            }
            if (reply.stall)
            {
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    stalled_ = true;
                }
                stalledCondition_.notify_all();
                while (!stopping_)
                {
                    char byte = 0;
                    if (Readable(socket)
                        && Receive(socket, &byte, 1, MSG_PEEK) <= 0)
                    {
                        break;
                    }
                }
            }
            if (reply.closeNotify)
            {
                // A client that has already left is not an error here.
                tls_close(session);
            }
        }
        tls_free(session);

        // Closing with unread input would reset the connection and could
        // discard what was just sent.
        shutdown(socket, kShutdownWrite);
        char sink[512];
        while (Receive(socket, sink, sizeof(sink)) > 0)
        {
        }
        CloseSocket(socket);
    }

} // namespace Canonique::Tazelish::Testing
