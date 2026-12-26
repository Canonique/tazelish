// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>

#include "Canonique/Store/Selectors.hpp"
#include "Canonique/Store/Store.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"

namespace Tazelish = Canonique::Tazelish;
namespace fs = Tazelish::fs;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;
using Tazelish::Selector;

namespace
{
    Tazelish::Version
    Parsed(const std::string &text)
    {
        auto version = Tazelish::ParseVersion(text);
        REQUIRE_OK(version);
        return *version;
    }
} // namespace

TEST_CASE("recorded selectors are written and read back", "[store]")
{
    const TempDirectory home;
    Tazelish::ScopePaths paths;
    paths.stateRoot = home / "state";
    fs::create_directories(paths.stateRoot);
    auto empty = Tazelish::ReadSelectors(paths);
    REQUIRE_OK(empty);
    CHECK(empty->empty());

    const Tazelish::SelectorMap written
        = { { Selector::kLts, Parsed("1.2.0") },
            { Selector::kRc, Parsed("2.0.0-rc.1") } };
    REQUIRE_OK(Tazelish::WriteSelectors(paths, written));
    auto read = Tazelish::ReadSelectors(paths);
    REQUIRE_OK(read);
    CHECK(*read == written);
}

TEST_CASE("selector state that does not make sense is not used", "[store]")
{
    const TempDirectory home;
    Tazelish::ScopePaths paths;
    paths.stateRoot = home.Path();
    for (const std::string content : { "",
                                       "{",
                                       "[]",
                                       R"({"newest":"1.0.0"})",
                                       R"({"lts":"1.0"})",
                                       R"({"lts":null})",
                                       R"({"lts":"1.0.0-rc.1"})",
                                       R"({"rc":"1.0.0"})",
                                       R"({"alpha":"1.0.0-beta.1"})",
                                       R"({"lts":"1.0.0","lts":"2.0.0"})",
                                       R"({"lts":"../../x"})" })
    {
        INFO(content);
        WriteText(paths.SelectorsFile(), content);
        CHECK_FALSE(static_cast<bool>(Tazelish::ReadSelectors(paths)));
    }
}

TEST_CASE("an installation is healthy only with a runnable tazel", "[store]")
{
    const TempDirectory home;
    Tazelish::ScopePaths paths;
    paths.stateRoot = home.Path();
    const Tazelish::HostPlatform platform{ Tazelish::OsKind::kLinux,
                                           Tazelish::Arch::kX64,
                                           Tazelish::Libc::kGlibc };
    CHECK_FALSE(Tazelish::FindInstallation(paths, platform, Parsed("1.0.0"))
                    .has_value());

    const fs::path directory = paths.Versions() / "tazel-1.0.0-linux-x64/bin";
    const fs::path tazel
        = directory / Tazelish::PathFromText(Tazelish::TazelExecutableName());
    fs::create_directories(directory);
#if !defined(_WIN32)
    // Present but not executable; Windows has no such state.
    WriteText(tazel, "#!/bin/sh\n");
#endif
    auto broken = Tazelish::FindInstallation(paths, platform, Parsed("1.0.0"));
    REQUIRE(broken.has_value());
    CHECK_FALSE(broken->healthy);
    WriteText(tazel, "#!/bin/sh\n");
    fs::permissions(tazel, fs::perms(0755));
    auto healthy = Tazelish::FindInstallation(paths, platform, Parsed("1.0.0"));
    REQUIRE(healthy.has_value());
    CHECK(healthy->healthy);

    // Other hosts' packages and unrelated directories are not listed.
    fs::create_directories(paths.Versions() / "tazel-1.0.0-linux-arm64");
    fs::create_directories(paths.Versions() / "tazel-nonsense-linux-x64");
    fs::create_directories(paths.Versions() / "other");
    auto list = Tazelish::ListInstallations(paths, platform);
    REQUIRE_OK(list);
    REQUIRE(list->size() == 1);
    CHECK(Tazelish::ToString(list->front().version) == "1.0.0");
}
