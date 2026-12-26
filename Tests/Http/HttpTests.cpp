// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <map>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <string>
#include <thread>
#include <tls.h>
#include <utility>
#include <vector>

#include "Canonique/Http/Http.hpp"
#include "Canonique/Platform/Platform.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"
#include "Tests/Support/Server.hpp"

namespace Tazelish = Canonique::Tazelish;
using Canonique::Tazelish::Testing::ReadText;
using Canonique::Tazelish::Testing::Redirect;
using Canonique::Tazelish::Testing::Reply;
using Canonique::Tazelish::Testing::Respond;
using Canonique::Tazelish::Testing::ServerOptions;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::TlsServer;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;

namespace
{
    /// A server that answers each path with a prepared reply.
    struct Site
    {
        std::map<std::string, Reply> replies;
        TlsServer server;

        explicit Site(const ServerOptions &options = {})
            : server(
                  [this](const std::string &path) {
                      const auto found = replies.find(path);
                      return found == replies.end()
                                 ? Respond("", "404 Not Found")
                                 : found->second;
                  },
                  options)
        {}

        Tazelish::HttpOptions
        Options() const
        {
            Tazelish::HttpOptions options;
            options.authorizedHosts = { "localhost" };
            options.extraCaFile = server.CaFile();
            options.timeoutSeconds = 10;
            return options;
        }

        Tazelish::Result<std::string>
        Get(const std::string &path)
        {
            return Tazelish::HttpGet(server.Url(path), Options());
        }
    };

    Reply
    Raw(const std::string &bytes, bool closeNotify = true)
    {
        return Reply{ bytes, closeNotify, false };
    }

    const std::string kChunkedHead
        = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
} // namespace

TEST_CASE("only well-formed https URLs are accepted", "[http]")
{
    auto url = Tazelish::ParseHttpsUrl(
        "https://storage.example/tazel/index.json?x=1");
    REQUIRE_OK(url);
    CHECK(url->host == "storage.example");
    CHECK(url->port == 443);
    CHECK(url->target == "/tazel/index.json?x=1");
    auto port = Tazelish::ParseHttpsUrl("https://localhost:8443");
    REQUIRE_OK(port);
    CHECK(port->port == 8443);
    CHECK(port->target == "/");

    for (const std::string text : { "http://storage.example/x",
                                    "ftp://storage.example/x",
                                    "HTTPS://storage.example/x",
                                    "storage.example/x",
                                    "https://",
                                    "https:///x",
                                    "https://user@storage.example/x",
                                    "https://storage.example:0/x",
                                    "https://storage.example:65536/x",
                                    "https://storage.example:abc/x",
                                    "https://storage.example/x#f",
                                    "https://storage.example/a b",
                                    "https://storage.example/a\r\nX: y",
                                    "https://sto rage.example/x",
                                    "https://storage.example\\@evil.example/x",
                                    "https://[::1]/x" })
    {
        INFO(text);
        REQUIRE_FAILS(Tazelish::ParseHttpsUrl(text), Diag::kInvalidUrl);
    }
}

TEST_CASE("a redirect target is another https URL or a path", "[http]")
{
    auto base = Tazelish::ParseHttpsUrl("https://a.example:444/one/two");
    REQUIRE_OK(base);
    auto path = Tazelish::ResolveLocation(*base, "/three");
    REQUIRE_OK(path);
    CHECK(path->ToString() == "https://a.example:444/three");
    auto other = Tazelish::ResolveLocation(*base, "https://b.example/x");
    REQUIRE_OK(other);
    CHECK(other->host == "b.example");
    for (const std::string location : { "http://a.example/x",
                                        "//b.example/x",
                                        "three",
                                        "/a b",
                                        "javascript:x",
                                        "" })
    {
        INFO(location);
        CHECK_FALSE(
            static_cast<bool>(Tazelish::ResolveLocation(*base, location)));
    }
}

TEST_CASE("a body arrives with each kind of framing", "[http]")
{
    Site site;
    site.replies["length"] = Respond("hello");
    site.replies["chunked"] = Raw(
        kChunkedHead + "3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\nTrailer: x\r\n\r\n");
    site.replies["close"] = Raw("HTTP/1.1 200 OK\r\n\r\nhello");
    site.replies["extra"]
        = Raw("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello and more");
    for (const std::string path : { "length", "chunked", "close", "extra" })
    {
        INFO(path);
        auto body = site.Get(path);
        REQUIRE_OK(body);
        CHECK(*body == "hello");
    }
}

TEST_CASE("an incomplete body is an error, never a short result", "[http]")
{
    Site site;
    site.replies["short"]
        = Raw("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
    site.replies["cut"] = Raw("HTTP/1.1 200 OK\r\n\r\nhello", false);
    site.replies["chunk"] = Raw(kChunkedHead + "5\r\nhello\r\n");
    site.replies["head"] = Raw("HTTP/1.1 200 OK\r\nContent-Len");
    for (const std::string path : { "short", "cut", "chunk", "head" })
    {
        INFO(path);
        CHECK_FALSE(static_cast<bool>(site.Get(path)));
    }
}

TEST_CASE("ambiguous or malformed responses are rejected", "[http]")
{
    Site site;
    const std::vector<std::string> responses = {
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: "
        "4\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: "
        "chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello",
        "HTTP/2 200\r\n\r\nhello",
        "garbage\r\n\r\n",
        "HTTP/1.1 302 Found\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
        kChunkedHead + "zz\r\nhello\r\n0\r\n\r\n",
        kChunkedHead + "5\r\nhelloX\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX: " + std::string(70000, 'a') + "\r\n\r\n",
    };
    for (std::size_t i = 0; i < responses.size(); ++i)
    {
        const std::string path = "r" + std::to_string(i);
        site.replies[path] = Raw(responses[i]);
        INFO(responses[i].substr(0, 100));
        REQUIRE_FAILS(site.Get(path), Diag::kMalformedHttp);
    }
}

TEST_CASE("status codes other than 200 fail", "[http]")
{
    Site site;
    site.replies["partial"] = Respond("x", "206 Partial Content");
    site.replies["error"] = Respond("x", "500 Internal Server Error");
    REQUIRE_FAILS(site.Get("absent"), Diag::kHttpStatus);
    REQUIRE_FAILS(site.Get("partial"), Diag::kHttpStatus);
    REQUIRE_FAILS(site.Get("error"), Diag::kHttpStatus);
}

TEST_CASE("a body beyond the limit is refused", "[http]")
{
    Site site;
    site.replies["length"] = Respond(std::string(101, 'a'));
    site.replies["chunked"] = Raw(kChunkedHead + "65\r\n"
                                  + std::string(101, 'a') + "\r\n0\r\n\r\n");
    site.replies["close"]
        = Raw("HTTP/1.1 200 OK\r\n\r\n" + std::string(101, 'a'));
    for (const std::string path : { "length", "chunked", "close" })
    {
        INFO(path);
        auto options = site.Options();
        options.maximumBytes = 100;
        REQUIRE_FAILS(Tazelish::HttpGet(site.server.Url(path), options),
                      Diag::kResponseTooLarge);
    }
}

TEST_CASE("redirects stay on authorized https hosts", "[http]")
{
    Site elsewhere;
    elsewhere.replies["loot"] = Respond("stolen");
    Site site;
    site.replies["hop"] = Redirect("/end");
    site.replies["end"] = Respond("done");
    site.replies["absolute"]
        = Redirect(site.server.Url("end"), "307 Temporary Redirect");
    site.replies["loop"] = Redirect("/loop");
    // The same server under a name that is not authorized, and an HTTPS
    // downgrade.
    const std::string otherName
        = "https://127.0.0.1:" + std::to_string(elsewhere.server.Port())
          + "/loot";
    site.replies["away"] = Redirect(otherName);
    site.replies["plain"] = Redirect("http://localhost/loot");
    site.replies["relative"] = Redirect("loot");

    for (const std::string path : { "hop", "absolute" })
    {
        auto body = site.Get(path);
        REQUIRE_OK(body);
        CHECK(*body == "done");
    }
    REQUIRE_FAILS(site.Get("away"), Diag::kUnauthorizedRedirect);
    CHECK(elsewhere.server.Requests().empty());
    REQUIRE_FAILS(site.Get("plain"), Diag::kUnauthorizedRedirect);
    REQUIRE_FAILS(site.Get("relative"), Diag::kUnauthorizedRedirect);
    REQUIRE_FAILS(site.Get("loop"), Diag::kTooManyRedirects);
}

TEST_CASE("the requested host must be authorized", "[http]")
{
    Site site;
    site.replies["file"] = Respond("x");
    auto options = site.Options();
    options.authorizedHosts = { "storage.example" };
    REQUIRE_FAILS(Tazelish::HttpGet(site.server.Url("file"), options),
                  Diag::kUnauthorizedRedirect);
    CHECK(site.server.Requests().empty());
}

TEST_CASE("the server's certificate is verified", "[http]")
{
    Site site;
    site.replies["file"] = Respond("x");

    // An authority nobody trusts.
    auto untrusted = site.Options();
    untrusted.extraCaFile.reset();
    REQUIRE_FAILS(Tazelish::HttpGet(site.server.Url("file"), untrusted),
                  Diag::kTlsFailure);

    // Another authority's file does not vouch for this server.
    Site other;
    auto wrongAuthority = site.Options();
    wrongAuthority.extraCaFile = other.server.CaFile();
    REQUIRE_FAILS(Tazelish::HttpGet(site.server.Url("file"), wrongAuthority),
                  Diag::kTlsFailure);

    ServerOptions otherName;
    otherName.certificateName = "storage.example";
    Site misnamed(otherName);
    misnamed.replies["file"] = Respond("x");
    REQUIRE_FAILS(misnamed.Get("file"), Diag::kTlsFailure);
    CHECK(misnamed.server.Requests().empty());

    ServerOptions old;
    old.expiredCertificate = true;
    Site expired(old);
    expired.replies["file"] = Respond("x");
    REQUIRE_FAILS(expired.Get("file"), Diag::kTlsFailure);
    CHECK(expired.server.Requests().empty());
}

TEST_CASE("a server that stops sending ends the request", "[http]")
{
    Site site;
    site.replies["slow"]
        = Reply{ "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
                 false,
                 true };
    auto options = site.Options();
    options.timeoutSeconds = 1;
    const auto body = Tazelish::HttpGet(site.server.Url("slow"), options);
    CHECK_FALSE(static_cast<bool>(body));
}

TEST_CASE("a download is written to a new file and reports progress", "[http]")
{
    Site site;
    site.replies["file"] = Respond(std::string(200000, 'z'));
    const TempDirectory directory;
    WriteText(directory / "out", "old content that must not survive");
    auto options = site.Options();
    std::uint64_t last = 0;
    options.progress
        = [&last](std::uint64_t received, std::optional<std::uint64_t> total) {
              CHECK(total == std::optional<std::uint64_t>(200000));
              CHECK(received >= last);
              last = received;
          };
    REQUIRE_OK(Tazelish::HttpDownload(site.server.Url("file"),
                                      directory / "out",
                                      options));
    CHECK(last == 200000);
    CHECK(ReadText(directory / "out") == std::string(200000, 'z'));
}

TEST_CASE("the chunked decoder accepts data split anywhere", "[http]")
{
    const std::string encoded = "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
    std::string decoded;
    Tazelish::ChunkedDecoder decoder;
    for (const char c : encoded)
    {
        REQUIRE_OK(decoder.Feed(
            &c,
            1,
            [&decoded](const char *data, std::size_t size) -> Tazelish::Status {
                decoded.append(data, size);
                return {};
            }));
    }
    CHECK(decoder.Finished());
    CHECK(decoded == "Wikipedia");

    const auto discard = [](const char *, std::size_t) -> Tazelish::Status {
        return {};
    };
    Tazelish::ChunkedDecoder trailing;
    const std::string more = encoded + "x";
    REQUIRE_FAILS(trailing.Feed(more.data(), more.size(), discard),
                  Diag::kMalformedHttp);
    Tazelish::ChunkedDecoder huge;
    const std::string size = "ffffffffffffffffff\r\n";
    REQUIRE_FAILS(huge.Feed(size.data(), size.size(), discard),
                  Diag::kMalformedHttp);
    Tazelish::ChunkedDecoder trailers;
    std::string endless = "0\r\n";
    for (int i = 0; i < 100; ++i)
    {
        endless += "T: " + std::string(1000, 'a') + "\r\n";
    }
    REQUIRE_FAILS(trailers.Feed(endless.data(), endless.size(), discard),
                  Diag::kMalformedHttp);
}

TEST_CASE("TLS 1.2 and TLS 1.3 servers are both served", "[http][tls]")
{
    for (const unsigned version :
         { unsigned{ TLS_PROTOCOL_TLSv1_2 }, unsigned{ TLS_PROTOCOL_TLSv1_3 } })
    {
        INFO(version);
        ServerOptions only;
        only.protocols = version;
        Site site(only);
        site.replies["file"] = Respond("hello");
        site.replies["cut"] = Raw("HTTP/1.1 200 OK\r\n\r\nhello", false);
        site.replies["whole"] = Raw("HTTP/1.1 200 OK\r\n\r\nhello");
        auto body = site.Get("file");
        REQUIRE_OK(body);
        CHECK(*body == "hello");
        // Without a length, only close_notify says that the body is complete.
        REQUIRE_OK(site.Get("whole"));
        CHECK_FALSE(static_cast<bool>(site.Get("cut")));
    }
}

TEST_CASE("a server that only speaks TLS 1.1 is refused", "[http][tls]")
{
    // A ServerHello of TLS 1.1. LibreSSL cannot serve that version itself.
    std::string hello;
    hello += std::string("\x16\x03\x02\x00\x2a", 5); // handshake record
    hello += std::string("\x02\x00\x00\x26", 4);     // ServerHello
    hello += std::string("\x03\x02", 2);             // TLS 1.1
    hello += std::string(32, 'r');                   // random
    hello += std::string("\x00", 1);                 // no session id
    hello += std::string("\xc0\x09\x00", 3);         // cipher, no compression

    ServerOptions old;
    old.rawHandshake = hello;
    Site site(old);
    REQUIRE_FAILS(site.Get("file"), Diag::kTlsFailure);
    // A fatal protocol_version alert: the version is what was refused.
    const std::string answer = site.server.AnswerToRawHandshake(10);
    REQUIRE(answer.size() == 7);
    CHECK(answer[0] == '\x15');
    CHECK(answer.substr(5) == std::string("\x02\x46", 2));
}

TEST_CASE("an address is matched against the certificate's addresses",
          "[http][tls]")
{
    const auto get = [](Site &site) {
        auto options = site.Options();
        options.authorizedHosts = { "127.0.0.1" };
        return Tazelish::HttpGet(
            "https://127.0.0.1:" + std::to_string(site.server.Port()) + "/file",
            options);
    };

    ServerOptions address;
    address.certificateName = "127.0.0.1";
    Site named(address);
    named.replies["file"] = Respond("x");
    REQUIRE_OK(get(named));

    Site unnamed; // Its certificate is for "localhost".
    unnamed.replies["file"] = Respond("x");
    REQUIRE_FAILS(get(unnamed), Diag::kTlsFailure);
    CHECK(unnamed.server.Requests().empty());
}

TEST_CASE("a handshake that goes nowhere ends at the timeout", "[http][tls]")
{
    ServerOptions silent;
    silent.rawHandshake = "";
    Site site(silent);
    auto options = site.Options();
    options.timeoutSeconds = 1;
    REQUIRE_FAILS(Tazelish::HttpGet(site.server.Url("file"), options),
                  Diag::kTlsFailure);
}

TEST_CASE("cancellation ends a request that is waiting", "[http]")
{
    Site site;
    site.replies["slow"]
        = Reply{ "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
                 false,
                 true };
    auto options = site.Options();
    options.timeoutSeconds = 60;
    std::thread interrupt([&site] {
        if (site.server.WaitForStall(10))
        {
            Tazelish::RequestCancellation(SIGINT);
        }
    });
    const auto started = std::chrono::steady_clock::now();
    const auto body = Tazelish::HttpGet(site.server.Url("slow"), options);
    interrupt.join();
    const auto took = std::chrono::steady_clock::now() - started;
    // Nothing else may fail between here and the reset.
    const auto before = Tazelish::HttpGet(site.server.Url("slow"), options);
    Tazelish::RequestCancellation(0);

    REQUIRE_FAILS(body, Diag::kInterrupted);
    REQUIRE_FAILS(before, Diag::kInterrupted);
    CHECK(took < std::chrono::seconds(30));
}

TEST_CASE("nothing is trusted unless a certificate says so", "[http][tls]")
{
    const TempDirectory directory;
    WriteText(directory / "empty.pem", "");
    WriteText(directory / "text.pem", "not a certificate");
    const std::string absent = Tazelish::PathText(directory / "absent.pem");
    const std::string empty = Tazelish::PathText(directory / "empty.pem");
    const std::string text = Tazelish::PathText(directory / "text.pem");

    CHECK(Tazelish::ReadSystemBundle({ absent, empty, text }).empty());
    CHECK(Tazelish::ReadSystemBundle({}).empty());

    // No system roots and no CA file.
    REQUIRE_FAILS(Tazelish::TrustRoots("", std::nullopt), Diag::kTlsFailure);
    REQUIRE_FAILS(Tazelish::TrustRoots("garbage", std::nullopt),
                  Diag::kTlsFailure);
    // A CA file that gives nothing is an error even beside system roots.
    Site site;
    const std::string authority = site.server.CaFile();
    for (const std::string &file : { absent, empty, text })
    {
        INFO(file);
        REQUIRE_FAILS(Tazelish::TrustRoots(ReadText(authority), file),
                      Diag::kTlsFailure);
    }
    REQUIRE_OK(Tazelish::TrustRoots("", authority));
    CHECK(Tazelish::ReadSystemBundle({ absent, authority })
          == ReadText(authority));
}

TEST_CASE("certificates from a system store become trust roots", "[http][tls]")
{
    // What the Windows ROOT store goes through, with this test's authority.
    Site site;
    site.replies["file"] = Respond("x");
    const std::string pem = ReadText(site.server.CaFile());
    BIO *input = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    X509 *certificate = PEM_read_bio_X509(input, nullptr, nullptr, nullptr);
    REQUIRE(certificate != nullptr);
    unsigned char *encoded = nullptr;
    const int size = i2d_X509(certificate, &encoded);
    REQUIRE(size > 0);
    const std::string der(reinterpret_cast<const char *>(encoded),
                          static_cast<std::size_t>(size));
    std::free(encoded);
    X509_free(certificate);
    BIO_free(input);

    CHECK(Tazelish::PemOfCertificates({}).empty());
    CHECK(Tazelish::PemOfCertificates({ "garbage", std::string(70000, '0') })
              .empty());
    // One that cannot be read does not take the others with it.
    const std::string roots = Tazelish::PemOfCertificates({ "garbage", der });
    const TempDirectory directory;
    WriteText(directory / "roots.pem", roots);
    auto options = site.Options();
    options.extraCaFile = Tazelish::PathText(directory / "roots.pem");
    REQUIRE_OK(Tazelish::HttpGet(site.server.Url("file"), options));
}

TEST_CASE("a refused certificate is reported as such", "[http][tls]")
{
    const auto refusal
        = [](Site &site, const Tazelish::HttpOptions &options) -> std::string {
        const auto body = Tazelish::HttpGet(site.server.Url("file"), options);
        return body ? std::string() : body.error().message;
    };
    const std::string prefix
        = "the certificate of localhost could not be verified: ";

    Site site;
    auto untrusted = site.Options();
    untrusted.extraCaFile.reset();
    CHECK(refusal(site, untrusted).rfind(prefix, 0) == 0);

    ServerOptions old;
    old.expiredCertificate = true;
    Site expired(old);
    CHECK(refusal(expired, expired.Options())
          == prefix + "certificate has expired");

    ServerOptions otherName;
    otherName.certificateName = "storage.example";
    Site misnamed(otherName);
    CHECK(refusal(misnamed, misnamed.Options())
          == prefix + "name `localhost' not present in server certificate");
}
