// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <map>
#include <string>
#include <utility>
#include <vector>

#include "Canonique/Http/Http.hpp"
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
