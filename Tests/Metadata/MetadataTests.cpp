// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <map>
#include <string>
#include <utility>
#include <vector>

#include "Canonique/Metadata/Metadata.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Storage.hpp"

namespace Tazelish = Canonique::Tazelish;
using Canonique::Tazelish::Testing::IndexJson;
using Canonique::Tazelish::Testing::Release;
using Tazelish::Diag;

namespace
{
    std::string
    Replace(std::string text, const std::string &from, const std::string &to)
    {
        const auto position = text.find(from);
        REQUIRE(position != std::string::npos);
        text.replace(position, from.size(), to);
        return text;
    }

    std::string
    Index(const std::vector<Release> &releases)
    {
        std::map<std::string, std::string> manifests;
        for (const auto &release : releases)
        {
            manifests[release.version] = "manifest of " + release.version;
        }
        return IndexJson(releases, manifests, 3);
    }

    std::vector<Release>
    Catalog()
    {
        std::vector<Release> releases(8);
        releases[0].version = "1.0.0";
        releases[0].channel = "elts";
        releases[1].version = "1.2.0";
        releases[1].channel = "lts";
        releases[2].version = "1.3.0";
        releases[3].version = "1.4.0";
        releases[3].status = "eol";
        releases[3].eolAt = "2026-03-01T00:00:00Z";
        releases[4].version = "2.0.0-alpha.1";
        releases[5].version = "2.0.0-beta.1";
        releases[6].version = "2.0.0-rc.1";
        releases[7].version = "2.0.0-rc.2";
        return releases;
    }

    std::string
    Selected(const Tazelish::TazelIndex &index, Tazelish::Selector selector)
    {
        const auto version = Tazelish::ResolveSelector(index, selector);
        return version ? Tazelish::ToString(*version) : "none";
    }

    const std::string kDigest(64, 'a');

    std::string
    Artifact(const std::string &name,
             const std::string &type,
             const std::string &platform)
    {
        return "{\"name\":\"" + name + "\",\"type\":\"" + type
               + "\",\"platform\":" + platform + ",\"size\":5,\"sha256\":\""
               + kDigest + "\"}";
    }

    std::string
    Manifest(const std::string &artifacts)
    {
        return "{\"$schema\":\"" + std::string(Tazelish::kTazelManifestSchema)
               + "\",\"schema_version\":1,\"version\":\"1.2.0\",\"released_"
                 "at\":\"2026-01-01T00:00:00Z\",\"artifacts\":["
               + artifacts + "]}";
    }
} // namespace

TEST_CASE("a valid index parses and selectors resolve from its versions",
          "[metadata]")
{
    auto index = Tazelish::ParseTazelIndex(Index(Catalog()));
    REQUIRE_OK(index);
    CHECK(index->sequence == 3);
    CHECK(index->versions.size() == 8);
    CHECK(Selected(*index, Tazelish::Selector::kStable) == "1.3.0");
    CHECK(Selected(*index, Tazelish::Selector::kRolling) == "1.3.0");
    CHECK(Selected(*index, Tazelish::Selector::kLts) == "1.2.0");
    CHECK(Selected(*index, Tazelish::Selector::kElts) == "1.0.0");
    CHECK(Selected(*index, Tazelish::Selector::kAlpha) == "2.0.0-alpha.1");
    CHECK(Selected(*index, Tazelish::Selector::kBeta) == "2.0.0-beta.1");
    CHECK(Selected(*index, Tazelish::Selector::kRc) == "2.0.0-rc.2");

    Tazelish::TazelIndex empty;
    for (const auto selector : Tazelish::kAllSelectors)
    {
        CHECK(Selected(empty, selector) == "none");
    }
}

TEST_CASE("an index that is not exactly the schema is rejected", "[metadata]")
{
    const std::string good = Index(Catalog());
    const std::vector<std::pair<std::string, Diag>> cases = {
        { "", Diag::kMalformedJson },
        { "not json", Diag::kMalformedJson },
        { good + "x", Diag::kMalformedJson },
        { good.substr(0, good.size() / 2), Diag::kMalformedJson },
        { "[]", Diag::kInvalidMetadataField },
        { Replace(good, "tazel-release-index", "other-index"),
          Diag::kSchemaMismatch },
        { Replace(good, "\"schema_version\":1", "\"schema_version\":2"),
          Diag::kSchemaMismatch },
        { Replace(good, "\"sequence\":3", "\"sequence\":-3"),
          Diag::kInvalidMetadataField },
        { Replace(good, "\"sequence\":3", "\"sequence\":\"3\""),
          Diag::kInvalidMetadataField },
        { Replace(good, "\"sequence\":3", "\"sequence\":3,\"extra\":true"),
          Diag::kInvalidMetadataField },
        { Replace(good, "\"sequence\":3,", ""), Diag::kInvalidMetadataField },
        { Replace(good,
                  "2099-01-01T00:00:00Z\",\"selectors",
                  "2025-01-01T00:00:00Z\",\"selectors"),
          Diag::kInconsistentMetadata },
        { Replace(good,
                  "2099-01-01T00:00:00Z\",\"selectors",
                  "2099-01-01\",\"selectors"),
          Diag::kInvalidMetadataField },
        { Replace(good, "\"version\":\"1.0.0\"", "\"version\":\"../1.0.0\""),
          Diag::kInvalidMetadataField },
        { Replace(good, "\"manifest_sha256\":\"", "\"manifest_sha256\":\"X"),
          Diag::kInvalidMetadataField },
        { Replace(good, "\"channel\":\"elts\"", "\"channel\":\"weekly\""),
          Diag::kInvalidMetadataField },
        { Replace(good, "\"channel\":\"elts\"", "\"channel\":null"),
          Diag::kInconsistentMetadata },
        { Replace(good,
                  "\"release_family\":\"1.0\"",
                  "\"release_family\":\"1.0\\u001b\""),
          Diag::kInvalidMetadataField },
        // The declared selectors must be what the versions say.
        { Replace(good, "\"stable\":\"1.3.0\"", "\"stable\":\"1.4.0\""),
          Diag::kInconsistentMetadata },
        { Replace(good, "\"lts\":\"1.2.0\"", "\"lts\":null"),
          Diag::kInconsistentMetadata },
    };
    for (const auto &[document, code] : cases)
    {
        INFO(document);
        REQUIRE_FAILS(Tazelish::ParseTazelIndex(document), code);
    }
}

TEST_CASE("duplicate JSON keys and deep nesting are rejected", "[metadata]")
{
    const std::string good = Index(Catalog());
    REQUIRE_FAILS(
        Tazelish::ParseTazelIndex(
            Replace(good, "\"sequence\":3", "\"sequence\":3,\"sequence\":4")),
        Diag::kMalformedJson);
    const std::string deep
        = std::string(100000, '[') + std::string(100000, ']');
    CHECK_FALSE(static_cast<bool>(Tazelish::ParseTazelIndex(deep)));
}

TEST_CASE(
    "an index lists every version once and keeps a family's support period",
    "[metadata]")
{
    std::vector<Release> twice(2);
    twice[0].version = "1.0.0";
    twice[1].version = "1.0.0";
    REQUIRE_FAILS(Tazelish::ParseTazelIndex(Index(twice)),
                  Diag::kInconsistentMetadata);

    std::vector<Release> family(2);
    family[0].version = "1.0.0";
    family[1].version = "1.0.1";
    family[1].eolAt = "2100-01-01T00:00:00Z";
    REQUIRE_FAILS(Tazelish::ParseTazelIndex(Index(family)),
                  Diag::kInconsistentMetadata);
}

TEST_CASE("a prerelease has no support lifecycle", "[metadata]")
{
    std::vector<Release> releases(1);
    releases[0].version = "1.0.0-rc.1";
    const std::string good = Index(releases);
    REQUIRE_OK(Tazelish::ParseTazelIndex(good));
    REQUIRE_FAILS(Tazelish::ParseTazelIndex(
                      Replace(good, "\"channel\":null", "\"channel\":\"lts\"")),
                  Diag::kInconsistentMetadata);
}

TEST_CASE("a manifest names only packages that match its version and platform",
          "[metadata]")
{
    const std::string good
        = Artifact("tazel-1.2.0-linux-x64.tar.xz", "archive", "\"linux-x64\"");
    const std::string windows
        = Artifact("tazel-1.2.0-win-x64.zip", "archive", "\"win-x64\"");
    auto manifest = Tazelish::ParseManifest(Tazelish::Product::kTazel,
                                            Manifest(good + "," + windows));
    REQUIRE_OK(manifest);
    CHECK(manifest->FindPackage("linux-x64", Tazelish::ArtifactType::kArchive)
          != nullptr);
    CHECK(manifest->FindPackage("linux-arm64", Tazelish::ArtifactType::kArchive)
          == nullptr);

    for (const std::string &bad : {
             Artifact("../tazel-1.2.0-linux-x64.tar.xz",
                      "archive",
                      "\"linux-x64\""),
             Artifact("/etc/passwd", "archive", "\"linux-x64\""),
             Artifact("tazel-1.3.0-linux-x64.tar.xz",
                      "archive",
                      "\"linux-x64\""),
             Artifact("tazel-1.2.0-linux-arm64.tar.xz",
                      "archive",
                      "\"linux-x64\""),
             Artifact("tazel-1.2.0-solaris-x64.tar.xz",
                      "archive",
                      "\"solaris-x64\""),
             Artifact("tazel-1.2.0-win-x64.tar.xz", "archive", "\"win-x64\""),
             Artifact("tazel-1.2.0-linux-x64.tar.xz", "msi", "\"linux-x64\""),
             Artifact("tazel-1.2.0-linux-x64.tar.xz", "archive", "null"),
             good + "," + good,
         })
    {
        INFO(bad);
        CHECK_FALSE(static_cast<bool>(
            Tazelish::ParseManifest(Tazelish::Product::kTazel, Manifest(bad))));
    }
    // A manifest of one product is not one of the other.
    REQUIRE_FAILS(
        Tazelish::ParseManifest(Tazelish::Product::kTazelish, Manifest(good)),
        Diag::kSchemaMismatch);
}

TEST_CASE("the Tazelish index names its newest stable version as latest",
          "[metadata]")
{
    const std::string entry
        = "\"released_at\":\"2026-01-01T00:00:00Z\",\"manifest_sha256\":\""
          + kDigest + "\"}";
    const std::string good
        = "{\"$schema\":\"" + std::string(Tazelish::kTazelishIndexSchema)
          + "\",\"schema_version\":1,\"sequence\":1,\"generated_at\":\"2026-01-"
            "01T00:00:00Z\","
            "\"expires_at\":\"2099-01-01T00:00:00Z\",\"latest\":\"1.1.0\","
            "\"versions\":["
            "{\"version\":\"1.0.0\","
          + entry + ",{\"version\":\"1.1.0\"," + entry + "]}";
    auto index = Tazelish::ParseTazelishIndex(good);
    REQUIRE_OK(index);
    CHECK(Tazelish::ToString(index->latest) == "1.1.0");
    REQUIRE_FAILS(
        Tazelish::ParseTazelishIndex(
            Replace(good, "\"latest\":\"1.1.0\"", "\"latest\":\"1.0.0\"")),
        Diag::kInconsistentMetadata);
    REQUIRE_FAILS(
        Tazelish::ParseTazelishIndex(
            Replace(good, "\"latest\":\"1.1.0\"", "\"latest\":\"9.0.0\"")),
        Diag::kInconsistentMetadata);
}

TEST_CASE("package names follow the platform", "[metadata]")
{
    const auto version = Tazelish::ParseVersion("1.2.0");
    REQUIRE_OK(version);
    CHECK(Tazelish::PackageFileName(Tazelish::Product::kTazel,
                                    *version,
                                    "linux-x64",
                                    Tazelish::ArtifactType::kArchive)
          == "tazel-1.2.0-linux-x64.tar.xz");
    CHECK(Tazelish::PackageFileName(Tazelish::Product::kTazel,
                                    *version,
                                    "win-arm64",
                                    Tazelish::ArtifactType::kArchive)
          == "tazel-1.2.0-win-arm64.zip");
    CHECK(Tazelish::PackageDirectoryName(Tazelish::Product::kTazel,
                                         *version,
                                         "macos-arm64")
          == "tazel-1.2.0-macos-arm64");
}
