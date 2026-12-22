// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <arpa/inet.h>
#include <chrono>
#include <ctime>
#include <fmt/format.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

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
        gnutls_x509_privkey_t
        NewKey()
        {
            gnutls_x509_privkey_t key = nullptr;
            Check(gnutls_x509_privkey_init(&key) == 0, "key init");
            Check(gnutls_x509_privkey_generate(
                      key,
                      GNUTLS_PK_ECDSA,
                      GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1),
                      0)
                      == 0,
                  "key generation");
            return key;
        }

        gnutls_x509_crt_t
        NewCertificate(const std::string &commonName,
                       gnutls_x509_privkey_t key,
                       unsigned char serial,
                       bool expired)
        {
            gnutls_x509_crt_t certificate = nullptr;
            Check(gnutls_x509_crt_init(&certificate) == 0, "certificate init");
            Check(gnutls_x509_crt_set_version(certificate, 3) == 0, "version");
            Check(gnutls_x509_crt_set_serial(certificate, &serial, 1) == 0,
                  "serial");
            const std::time_t now = std::time(nullptr);
            Check(gnutls_x509_crt_set_activation_time(certificate, now - 7200)
                      == 0,
                  "activation time");
            Check(gnutls_x509_crt_set_expiration_time(certificate,
                                                      expired ? now - 3600
                                                              : now + 86400)
                      == 0,
                  "expiration time");
            Check(gnutls_x509_crt_set_dn_by_oid(
                      certificate,
                      GNUTLS_OID_X520_COMMON_NAME,
                      0,
                      commonName.data(),
                      static_cast<unsigned>(commonName.size()))
                      == 0,
                  "name");
            Check(gnutls_x509_crt_set_key(certificate, key) == 0, "public key");
            return certificate;
        }

        void
        SetKeyIdentifier(gnutls_x509_crt_t certificate,
                         gnutls_x509_privkey_t key)
        {
            unsigned char identifier[64];
            std::size_t size = sizeof(identifier);
            Check(gnutls_x509_privkey_get_key_id(key,
                                                 GNUTLS_KEYID_USE_SHA256,
                                                 identifier,
                                                 &size)
                      == 0,
                  "key id");
            Check(gnutls_x509_crt_set_subject_key_id(certificate,
                                                     identifier,
                                                     size)
                      == 0,
                  "subject key id");
        }
    } // namespace

    TlsServer::TlsServer(Handler handler, const ServerOptions &options)
        : handler_(std::move(handler))
    {
        gnutls_x509_privkey_t authorityKey = NewKey();
        gnutls_x509_crt_t authority
            = NewCertificate("Tazelish test authority", authorityKey, 1, false);
        Check(gnutls_x509_crt_set_basic_constraints(authority, 1, -1) == 0,
              "constraints");
        Check(gnutls_x509_crt_set_key_usage(authority, GNUTLS_KEY_KEY_CERT_SIGN)
                  == 0,
              "key usage");
        SetKeyIdentifier(authority, authorityKey);
        Check(gnutls_x509_crt_sign2(authority,
                                    authority,
                                    authorityKey,
                                    GNUTLS_DIG_SHA256,
                                    0)
                  == 0,
              "self signature");

        gnutls_x509_privkey_t serverKey = NewKey();
        gnutls_x509_crt_t server = NewCertificate(options.certificateName,
                                                  serverKey,
                                                  2,
                                                  options.expiredCertificate);
        Check(gnutls_x509_crt_set_basic_constraints(server, 0, -1) == 0,
              "constraints");
        Check(
            gnutls_x509_crt_set_key_usage(server, GNUTLS_KEY_DIGITAL_SIGNATURE)
                == 0,
            "key usage");
        Check(gnutls_x509_crt_set_key_purpose_oid(server,
                                                  GNUTLS_KP_TLS_WWW_SERVER,
                                                  0)
                  == 0,
              "purpose");
        Check(gnutls_x509_crt_set_subject_alt_name(
                  server,
                  GNUTLS_SAN_DNSNAME,
                  options.certificateName.data(),
                  static_cast<unsigned>(options.certificateName.size()),
                  GNUTLS_FSAN_SET)
                  == 0,
              "alternative name");
        Check(gnutls_x509_crt_sign2(server,
                                    authority,
                                    authorityKey,
                                    GNUTLS_DIG_SHA256,
                                    0)
                  == 0,
              "signature");

        gnutls_datum_t pem{ nullptr, 0 };
        Check(gnutls_x509_crt_export2(authority, GNUTLS_X509_FMT_PEM, &pem)
                  == 0,
              "export");
        WriteText(directory_ / "ca.pem",
                  std::string_view(reinterpret_cast<const char *>(pem.data),
                                   pem.size));
        gnutls_free(pem.data);

        Check(gnutls_certificate_allocate_credentials(&credentials_) == 0,
              "credentials");
        Check(
            gnutls_certificate_set_x509_key(credentials_, &server, 1, serverKey)
                == 0,
            "server credentials");
        gnutls_x509_crt_deinit(server);
        gnutls_x509_crt_deinit(authority);
        gnutls_x509_privkey_deinit(serverKey);
        gnutls_x509_privkey_deinit(authorityKey);

        listener_ = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        Check(listener_ >= 0, "socket");
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Check(bind(listener_,
                   reinterpret_cast<sockaddr *>(&address),
                   sizeof(address))
                  == 0,
              "bind");
        Check(listen(listener_, 16) == 0, "listen");
        socklen_t length = sizeof(address);
        Check(getsockname(listener_,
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
        close(listener_);
        gnutls_certificate_free_credentials(credentials_);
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
        while (!stopping_)
        {
            pollfd waiting{ listener_, POLLIN, 0 };
            if (poll(&waiting, 1, 50) <= 0)
            {
                continue;
            }
            const int socket
                = accept4(listener_, nullptr, nullptr, SOCK_CLOEXEC);
            if (socket >= 0)
            {
                connections_.emplace_back([this, socket] {
                    Serve(socket);
                });
            }
        }
    }

    void
    TlsServer::Serve(int socket)
    {
        // A client that never speaks must not hang the test at shutdown.
        timeval limit{ 5, 0 };
        setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
        setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));

        gnutls_session_t session = nullptr;
        Check(gnutls_init(&session, GNUTLS_SERVER | GNUTLS_NO_SIGNAL) == 0,
              "session");
        Check(gnutls_set_default_priority(session) == 0, "priority");
        Check(gnutls_credentials_set(session,
                                     GNUTLS_CRD_CERTIFICATE,
                                     credentials_)
                  == 0,
              "session credentials");
        gnutls_transport_set_int(session, socket);
        int result = 0;
        do
        {
            result = gnutls_handshake(session);
        } while (result < 0 && result != GNUTLS_E_AGAIN
                 && gnutls_error_is_fatal(result) == 0);

        std::string request;
        while (result == 0 && request.find("\r\n\r\n") == std::string::npos
               && request.size() < 65536)
        {
            char buffer[4096];
            const ssize_t received
                = gnutls_record_recv(session, buffer, sizeof(buffer));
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
                const ssize_t written
                    = gnutls_record_send(session,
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
                    pollfd waiting{ socket, POLLIN, 0 };
                    char byte = 0;
                    if (poll(&waiting, 1, 50) > 0
                        && recv(socket, &byte, 1, MSG_PEEK) <= 0)
                    {
                        break;
                    }
                }
            }
            if (reply.closeNotify)
            {
                gnutls_bye(session, GNUTLS_SHUT_WR);
            }
        }
        gnutls_deinit(session);

        // Closing with unread input would reset the connection and could
        // discard what was just sent.
        shutdown(socket, SHUT_WR);
        char sink[512];
        while (recv(socket, sink, sizeof(sink), 0) > 0)
        {
        }
        close(socket);
    }

} // namespace Canonique::Tazelish::Testing
