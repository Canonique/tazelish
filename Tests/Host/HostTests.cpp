// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <set>
#include <string>

#include "Canonique/Host/Host.hpp"
#include "Tests/Support/Expect.hpp"

namespace Tazelish = Canonique::Tazelish;
using Tazelish::Diag;

TEST_CASE("the eight supported hosts have their own identifiers", "[host]")
{
    std::set<std::string_view> rids;
    std::set<std::string_view> triples;
    for (const auto &platform : Tazelish::kSupportedPlatforms)
    {
        const auto rid = Tazelish::Rid(platform);
        const auto triple = Tazelish::Triple(platform);
        rids.insert(rid);
        triples.insert(triple);
        CHECK(Tazelish::PlatformFromRid(rid) == std::optional(platform));
        CHECK(Tazelish::PlatformFromTriple(triple) == std::optional(platform));
    }
    CHECK(rids
          == std::set<std::string_view>{ "linux-x64",
                                         "linux-arm64",
                                         "linux-musl-x64",
                                         "linux-musl-arm64",
                                         "osx-x64",
                                         "osx-arm64",
                                         "win-x64",
                                         "win-arm64" });
    CHECK(triples.size() == 8);
    CHECK_FALSE(Tazelish::PlatformFromRid("windows-x64").has_value());
    CHECK_FALSE(Tazelish::PlatformFromRid("").has_value());
}

TEST_CASE("hosts below the minimum are refused", "[host]")
{
    const auto check
        = [](Tazelish::HostPlatform platform, const std::string &version) {
              const auto parsed = Tazelish::ParseHostVersion(version);
              REQUIRE(parsed.has_value());
              return Tazelish::CheckMinimum({ platform, *parsed });
          };
    using Tazelish::Arch;
    using Tazelish::Libc;
    using Tazelish::OsKind;
    const Tazelish::HostPlatform glibc{ OsKind::kLinux,
                                        Arch::kX64,
                                        Libc::kGlibc };
    const Tazelish::HostPlatform musl{ OsKind::kLinux,
                                       Arch::kArm64,
                                       Libc::kMusl };
    const Tazelish::HostPlatform mac{ OsKind::kMacOs,
                                      Arch::kArm64,
                                      Libc::kNone };
    const Tazelish::HostPlatform windows{ OsKind::kWindows,
                                          Arch::kX64,
                                          Libc::kNone };
    REQUIRE_OK(check(glibc, "2.28"));
    REQUIRE_OK(check(glibc, "2.43"));
    REQUIRE_FAILS(check(glibc, "2.27"), Diag::kHostBelowMinimum);
    REQUIRE_OK(check(musl, "1.2.3"));
    REQUIRE_FAILS(check(musl, "1.2.2"), Diag::kHostBelowMinimum);
    REQUIRE_OK(check(mac, "15.0"));
    REQUIRE_FAILS(check(mac, "14.7"), Diag::kHostBelowMinimum);
    REQUIRE_OK(check(windows, "10.0.17763"));
    REQUIRE_FAILS(check(windows, "10.0.17134"), Diag::kHostBelowMinimum);
}

TEST_CASE("loader output gives the C library version", "[host]")
{
    const auto glibc = Tazelish::ParseGlibcLoaderOutput(
        "ld.so (GNU libc) stable release version 2.28.\nCopyright (C) 2018 "
        "Free Software Foundation, Inc.\n");
    REQUIRE(glibc.has_value());
    CHECK(Tazelish::ToString(*glibc).rfind("2.28", 0) == 0);
    const auto musl = Tazelish::ParseMuslLoaderOutput(
        "musl libc (x86_64)\nVersion 1.2.5\nDynamic Program Loader\n");
    REQUIRE(musl.has_value());
    CHECK(Tazelish::ToString(*musl) == "1.2.5");
    CHECK_FALSE(Tazelish::ParseGlibcLoaderOutput("no number here").has_value());
    CHECK_FALSE(Tazelish::ParseMuslLoaderOutput("Version ").has_value());
}

TEST_CASE("the host running the tests is detected", "[host]")
{
    auto host = Tazelish::DetectHost();
    REQUIRE_OK(host);
    const auto compiled = Tazelish::CompiledPlatform();
    REQUIRE(compiled.has_value());
    CHECK(host->platform.os == compiled->os);
}
