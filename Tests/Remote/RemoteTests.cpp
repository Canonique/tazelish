// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>

#include "Canonique/Remote/Remote.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"
#include "Tests/Support/Storage.hpp"

namespace Tazelish = Canonique::Tazelish;
using Canonique::Tazelish::Testing::AnchorOf;
using Canonique::Tazelish::Testing::DualSign;
using Canonique::Tazelish::Testing::kAttacker;
using Canonique::Tazelish::Testing::kPrimary;
using Canonique::Tazelish::Testing::ReadText;
using Canonique::Tazelish::Testing::Release;
using Canonique::Tazelish::Testing::Respond;
using Canonique::Tazelish::Testing::SignEd25519;
using Canonique::Tazelish::Testing::SignMlDsa87;
using Canonique::Tazelish::Testing::Storage;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::TlsServer;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;

namespace
{
    struct Origin
    {
        Storage storage;
        TlsServer server{ [this](const std::string &path) {
            return storage.Serve(path);
        } };
        TempDirectory home;
        Tazelish::OutputOptions output;
        Tazelish::Reporter reporter{ output };

        Origin()
        {
            Release release;
            release.version = "1.0.0";
            storage.Add(release);
            storage.Publish(5);
        }

        Tazelish::Config
        Configuration() const
        {
            Tazelish::Config config;
            config.storageBaseUrl = server.BaseUrl();
            config.authorizedHosts = { "localhost" };
            config.extraCaFile = server.CaFile();
            config.trustAnchor = AnchorOf(kPrimary);
            return config;
        }

        Tazelish::ScopePaths
        State() const
        {
            Tazelish::ScopePaths paths;
            paths.stateRoot = home / "state";
            paths.binDirectory = home / "bin";
            return paths;
        }

        Tazelish::Result<Tazelish::TazelIndex>
        Fetch()
        {
            return Tazelish::MetadataClient(Configuration(), State(), reporter)
                .FetchTazelIndex();
        }
    };

    const std::string kIndex = "tazel/index.json";

    std::string
    Replace(std::string text, const std::string &from, const std::string &to)
    {
        const auto position = text.find(from);
        REQUIRE(position != std::string::npos);
        text.replace(position, from.size(), to);
        return text;
    }
} // namespace

TEST_CASE("a properly signed index is accepted and its sequence recorded",
          "[remote]")
{
    Origin origin;
    auto index = origin.Fetch();
    REQUIRE_OK(index);
    CHECK(index->sequence == 5);
    // The same publication again is fine.
    REQUIRE_OK(origin.Fetch());
    auto accepted = Tazelish::ReadAcceptedIndex(origin.State(),
                                                Tazelish::Product::kTazel);
    REQUIRE_OK(accepted);
    REQUIRE(accepted->has_value());
    CHECK((*accepted)->sequence == 5);
}

TEST_CASE("an index signed by the attacker is rejected", "[remote]")
{
    Origin origin;
    origin.storage.Publish(6, kAttacker);
    REQUIRE_FAILS(origin.Fetch(), Diag::kEd25519Invalid);
    auto accepted = Tazelish::ReadAcceptedIndex(origin.State(),
                                                Tazelish::Product::kTazel);
    REQUIRE_OK(accepted);
    CHECK_FALSE(accepted->has_value());
}

TEST_CASE("an index with one genuine signature is rejected", "[remote]")
{
    Origin origin;
    const std::string body = origin.storage.files[kIndex];
    origin.storage.files[kIndex + ".sig"]
        = SignEd25519(kPrimary, body) + SignMlDsa87(kAttacker, body);
    REQUIRE_FAILS(origin.Fetch(), Diag::kMlDsa87Invalid);
    origin.storage.files[kIndex + ".sig"] = SignEd25519(kPrimary, body);
    REQUIRE_FAILS(origin.Fetch(), Diag::kSignatureLength);
    origin.storage.files[kIndex + ".sig"] = std::string(100000, 'x');
    REQUIRE_FAILS(origin.Fetch(), Diag::kSignatureLength);
    origin.storage.files.erase(kIndex + ".sig");
    REQUIRE_FAILS(origin.Fetch(), Diag::kHttpStatus);
}

TEST_CASE("a tampered index is rejected before it is parsed", "[remote]")
{
    Origin origin;
    origin.storage.files[kIndex] = Replace(origin.storage.files[kIndex],
                                           "\"sequence\":5",
                                           "\"sequence\":9");
    REQUIRE_FAILS(origin.Fetch(), Diag::kEd25519Invalid);
    // Unparseable bytes with no valid signature give a signature error, not a
    // parser error.
    origin.storage.files[kIndex] = "}{";
    REQUIRE_FAILS(origin.Fetch(), Diag::kEd25519Invalid);
}

TEST_CASE(
    "an index and a signature from different publications are fetched again",
    "[remote]")
{
    Origin origin;
    const std::string current = origin.storage.files[kIndex + ".sig"];
    int served = 0;
    TlsServer changing([&](const std::string &path) {
        if (path == kIndex + ".sig" && ++served == 1)
        {
            return Respond(DualSign(kPrimary, "the previous publication"));
        }
        return origin.storage.Serve(path);
    });
    auto config = origin.Configuration();
    config.storageBaseUrl = changing.BaseUrl();
    config.extraCaFile = changing.CaFile();
    REQUIRE_OK(Tazelish::MetadataClient(config, origin.State(), origin.reporter)
                   .FetchTazelIndex());
    CHECK(served == 2);
}

TEST_CASE("an older index or a reused sequence is rejected", "[remote]")
{
    Origin origin;
    REQUIRE_OK(origin.Fetch());

    origin.storage.Publish(4);
    REQUIRE_FAILS(origin.Fetch(), Diag::kIndexRollback);

    // Sequence 5 again, but with other content.
    origin.storage.Publish(5, kPrimary, "2098-01-01T00:00:00Z");
    REQUIRE_FAILS(origin.Fetch(), Diag::kIndexSequenceReuse);

    origin.storage.Publish(6);
    REQUIRE_OK(origin.Fetch());
}

TEST_CASE("damaged rollback state is not reset", "[remote]")
{
    Origin origin;
    WriteText(origin.State().SequencesFile(), "{");
    REQUIRE_FAILS(origin.Fetch(), Diag::kMalformedJson);
    CHECK(ReadText(origin.State().SequencesFile()) == "{");
}

TEST_CASE("an expired index is rejected and not recorded", "[remote]")
{
    Origin origin;
    origin.storage.Publish(7, kPrimary, "2026-02-01T00:00:00Z");
    REQUIRE_FAILS(origin.Fetch(), Diag::kExpiredIndex);
    auto accepted = Tazelish::ReadAcceptedIndex(origin.State(),
                                                Tazelish::Product::kTazel);
    REQUIRE_OK(accepted);
    CHECK_FALSE(accepted->has_value());
}

TEST_CASE("without a trust anchor nothing is downloaded", "[remote]")
{
    Origin origin;
    auto config = origin.Configuration();
    config.trustAnchor.reset();
    REQUIRE_FAILS(
        Tazelish::MetadataClient(config, origin.State(), origin.reporter)
            .FetchTazelIndex(),
        Diag::kNoTrustAnchor);
    CHECK(origin.server.Requests().empty());
}

TEST_CASE("a manifest must be signed and be the one the index names",
          "[remote]")
{
    Origin origin;
    auto index = origin.Fetch();
    REQUIRE_OK(index);
    const auto &entry = index->versions.front();
    Tazelish::MetadataClient client(origin.Configuration(),
                                    origin.State(),
                                    origin.reporter);
    const auto fetch = [&] {
        return client.FetchManifest(Tazelish::Product::kTazel,
                                    entry.version,
                                    entry.manifestSha256);
    };
    REQUIRE_OK(fetch());

    const std::string path = "tazel/versions/1.0.0/manifest.json";
    const std::string genuine = origin.storage.files[path];
    origin.storage.Sign(path, genuine, kAttacker);
    REQUIRE_FAILS(fetch(), Diag::kEd25519Invalid);

    // Validly signed, but not the manifest recorded in the index.
    origin.storage.Sign(path, genuine + "\n");
    REQUIRE_FAILS(fetch(), Diag::kManifestDigestMismatch);
}

TEST_CASE("the production configuration trusts no key yet", "[remote]")
{
    const Tazelish::Config config = Tazelish::ProductionConfig();
    CHECK_FALSE(config.trustAnchor.has_value());
    CHECK(config.storageBaseUrl == "https://storage.canoniqueapis.com/");
    CHECK(config.authorizedHosts
          == std::vector<std::string>{ "storage.canoniqueapis.com" });
    CHECK_FALSE(config.extraCaFile.has_value());
    CHECK_FALSE(config.hostOverride.has_value());
    CHECK_FALSE(config.machineStateRoot.has_value());
    CHECK(config.requireAdministratorForMachine);
}
