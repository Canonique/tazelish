// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <optional>
#include <string>

#include "Canonique/Selection/Selection.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"

namespace Tazelish = Canonique::Tazelish;
namespace fs = Tazelish::fs;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;
using Tazelish::SelectionSource;

namespace
{
    struct Tree
    {
        TempDirectory root;
        Tazelish::ScopePaths user;
        fs::path project;
        fs::path nested;

        Tree()
        {
            user.stateRoot = root / "home";
            project = root / "project";
            nested = project / "a/b";
            fs::create_directories(nested);
        }

        Tazelish::Result<std::optional<Tazelish::Selection>>
        Find(const std::optional<std::string> &argument,
             const std::optional<std::string> &environment) const
        {
            return Tazelish::FindSelection(argument, environment, nested, user);
        }
    };

    void
    Expect(const Tazelish::Result<std::optional<Tazelish::Selection>> &found,
           const std::string &value,
           SelectionSource source)
    {
        REQUIRE_OK(found);
        REQUIRE(found->has_value());
        CHECK(Tazelish::ToString((*found)->request) == value);
        CHECK((*found)->source == source);
    }
} // namespace

TEST_CASE("the version comes from the highest source that is present",
          "[selection]")
{
    Tree tree;
    auto none = tree.Find(std::nullopt, std::nullopt);
    REQUIRE_OK(none);
    CHECK_FALSE(none->has_value());

    WriteText(tree.user.ConfigFile(), "1.0.0\n");
    Expect(tree.Find(std::nullopt, std::nullopt),
           "1.0.0",
           SelectionSource::kUserConfig);
    WriteText(tree.project / "tazelish.txt", "  lts \r\n");
    Expect(tree.Find(std::nullopt, std::nullopt),
           "lts",
           SelectionSource::kDirectoryFile);
    WriteText(tree.nested / "tazelish.txt", "2.0.0");
    Expect(tree.Find(std::nullopt, std::nullopt),
           "2.0.0",
           SelectionSource::kDirectoryFile);
    Expect(tree.Find(std::nullopt, "rc"), "rc", SelectionSource::kEnvironment);
    Expect(tree.Find("3.0.0", "rc"), "3.0.0", SelectionSource::kCommandLine);
    // An empty variable selects nothing.
    Expect(tree.Find(std::nullopt, ""),
           "2.0.0",
           SelectionSource::kDirectoryFile);
}

TEST_CASE("a present but invalid source is an error, never skipped",
          "[selection]")
{
    Tree tree;
    WriteText(tree.user.ConfigFile(), "1.0.0\n");
    REQUIRE_FAILS(tree.Find(std::nullopt, "newest"),
                  Diag::kInvalidVersionEnvironment);
    REQUIRE_FAILS(tree.Find("v1", std::nullopt), Diag::kInvalidVersion);

    for (const std::string &content : { std::string(),
                                        std::string("1.0"),
                                        std::string("1.0.0\n2.0.0\n"),
                                        std::string("# 1.0.0"),
                                        std::string("1.0.0\0x", 7),
                                        std::string(10000, '1') })
    {
        WriteText(tree.project / "tazelish.txt", content);
        CHECK_FALSE(static_cast<bool>(tree.Find(std::nullopt, std::nullopt)));
    }
    fs::remove(tree.project / "tazelish.txt");
    fs::create_directories(tree.project / "tazelish.txt");
    REQUIRE_FAILS(tree.Find(std::nullopt, std::nullopt),
                  Diag::kUnreadableSelectionFile);
}

TEST_CASE("auto-install is on unless turned off, and anything else fails",
          "[selection]")
{
    for (const std::optional<std::string> &value :
         { std::optional<std::string>{},
           std::optional<std::string>("1"),
           std::optional<std::string>("true"),
           std::optional<std::string>("True") })
    {
        auto enabled = Tazelish::ParseAutoInstall(value);
        REQUIRE_OK(enabled);
        CHECK(*enabled);
    }
    for (const std::string value : { "0", "false", "FALSE" })
    {
        auto enabled = Tazelish::ParseAutoInstall(value);
        REQUIRE_OK(enabled);
        CHECK_FALSE(*enabled);
    }
    for (const std::string value : { "no", "off", "2", " 0", "false ", "" })
    {
        INFO(value);
        REQUIRE_FAILS(Tazelish::ParseAutoInstall(value),
                      Diag::kInvalidAutoInstall);
    }
}
