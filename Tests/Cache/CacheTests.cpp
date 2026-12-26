// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>

#include "Canonique/Cache/Cache.hpp"
#include "Canonique/Crypto/Crypto.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"
#include "Tests/Support/Server.hpp"

namespace Tazelish = Canonique::Tazelish;
namespace fs = Tazelish::fs;
using Canonique::Tazelish::Testing::ReadText;
using Canonique::Tazelish::Testing::Respond;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::TlsServer;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;

namespace
{
    const std::string kContent(5000, 'p');

    struct Fixture
    {
        std::string served = kContent;
        TlsServer server{ [this](const std::string &) {
            return Respond(served);
        } };
        TempDirectory home;
        Tazelish::OutputOptions output;
        Tazelish::Reporter reporter{ output };
        Tazelish::ScopePaths paths;
        std::string digest;

        Fixture()
        {
            paths.stateRoot = home / "state";
            fs::create_directories(paths.Downloads());
            auto sha256 = Tazelish::Sha256Hex(kContent);
            REQUIRE_OK(sha256);
            digest = *sha256;
        }

        Tazelish::Result<fs::path>
        Get(const std::string &sha256, std::uint64_t size)
        {
            Tazelish::HttpOptions options;
            options.extraCaFile = server.CaFile();
            return Tazelish::EnsureCached(
                paths,
                { server.Url("package"), sha256, size, "package" },
                options,
                reporter);
        }

        std::size_t
        Entries() const
        {
            std::size_t count = 0;
            for (fs::directory_iterator it(paths.Downloads()), end; it != end;
                 ++it)
            {
                ++count;
            }
            return count;
        }
    };
} // namespace

TEST_CASE("a verified download is cached by digest and reused", "[cache]")
{
    Fixture fixture;
    auto entry = fixture.Get(fixture.digest, kContent.size());
    REQUIRE_OK(entry);
    CHECK(entry->filename() == fixture.digest);
    CHECK(ReadText(*entry) == kContent);
#if !defined(_WIN32)
    CHECK(fs::status(*entry).permissions()
          == (fs::perms::owner_read | fs::perms::owner_write));
#endif
    REQUIRE_OK(fixture.Get(fixture.digest, kContent.size()));
    CHECK(fixture.server.Requests().size() == 1);
    CHECK(fixture.Entries() == 1);
}

TEST_CASE("a changed cache entry is downloaded again", "[cache]")
{
    Fixture fixture;
    WriteText(fixture.paths.Downloads() / fixture.digest,
              std::string(kContent.size(), 'x'));
    auto entry = fixture.Get(fixture.digest, kContent.size());
    REQUIRE_OK(entry);
    CHECK(ReadText(*entry) == kContent);
    CHECK(fixture.server.Requests().size() == 1);
}

TEST_CASE("content that does not match the metadata is discarded", "[cache]")
{
    Fixture fixture;
    fixture.served = std::string(kContent.size(), 'x');
    REQUIRE_FAILS(fixture.Get(fixture.digest, kContent.size()),
                  Diag::kDigestMismatch);
    CHECK(fixture.Entries() == 0);

    fixture.served = kContent.substr(1);
    REQUIRE_FAILS(fixture.Get(fixture.digest, kContent.size()),
                  Diag::kSizeMismatch);
    CHECK(fixture.Entries() == 0);

    fixture.served = kContent + "!";
    REQUIRE_FAILS(fixture.Get(fixture.digest, kContent.size()),
                  Diag::kResponseTooLarge);
    CHECK(fixture.Entries() == 0);
}

TEST_CASE("a leftover partial download is never resumed", "[cache]")
{
    Fixture fixture;
    WriteText(fixture.paths.Downloads() / (fixture.digest + ".partial"),
              "junk from an interrupted run");
    auto entry = fixture.Get(fixture.digest, kContent.size());
    REQUIRE_OK(entry);
    CHECK(ReadText(*entry) == kContent);
    CHECK(fixture.Entries() == 1);
}

TEST_CASE("the digest names a file, so only a digest is accepted", "[cache]")
{
    Fixture fixture;
    for (const std::string &name :
         { std::string("../../escape"), std::string(64, 'A'), std::string() })
    {
        REQUIRE_FAILS(fixture.Get(name, 1), Diag::kInvalidMetadataField);
    }
    CHECK(fixture.server.Requests().empty());
}
