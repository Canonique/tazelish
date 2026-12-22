// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>
#include <vector>

#include "Canonique/Version/Version.hpp"
#include "Tests/Support/Expect.hpp"

namespace Tazelish = Canonique::Tazelish;
using Tazelish::Diag;

TEST_CASE("supported versions parse and print unchanged", "[version]")
{
    for (const std::string text : { "0.0.0",
                                    "1.2.3",
                                    "10.20.30",
                                    "65535.65535.65535",
                                    "1.0.0-alpha.1",
                                    "1.0.0-beta.2",
                                    "1.0.0-rc.10" })
    {
        auto version = Tazelish::ParseVersion(text);
        REQUIRE_OK(version);
        CHECK(Tazelish::ToString(*version) == text);
    }
}

TEST_CASE("anything outside the version grammar is rejected", "[version]")
{
    for (const std::string text : { "",
                                    "1",
                                    "1.2",
                                    "1.2.3.4",
                                    "v1.2.3",
                                    "01.2.3",
                                    "1.02.3",
                                    "1.2.03",
                                    "65536.0.0",
                                    "1.2.3-",
                                    "1.2.3-alpha",
                                    "1.2.3-alpha.01",
                                    "1.2.3-Alpha.1",
                                    "1.2.3-dev.1",
                                    "1.2.3+build",
                                    "1.2.3-rc.1+build",
                                    " 1.2.3",
                                    "1.2.3 ",
                                    "1.2.3\n",
                                    "-1.2.3",
                                    "1.-2.3",
                                    "1..3",
                                    "../1.2.3",
                                    "99999999999999999999.0.0" })
    {
        INFO(text);
        REQUIRE_FAILS(Tazelish::ParseVersion(text), Diag::kInvalidVersion);
    }
}

TEST_CASE("versions order by SemVer precedence", "[version]")
{
    const std::vector<std::string> ascending
        = { "0.9.9",        "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10",
            "1.0.0-beta.1", "1.0.0-rc.1",    "1.0.0",         "1.0.1",
            "1.2.0",        "1.10.0",        "2.0.0" };
    for (std::size_t i = 0; i + 1 < ascending.size(); ++i)
    {
        const auto lower = Tazelish::ParseVersion(ascending[i]);
        const auto higher = Tazelish::ParseVersion(ascending[i + 1]);
        REQUIRE_OK(lower);
        REQUIRE_OK(higher);
        INFO(ascending[i] + " < " + ascending[i + 1]);
        CHECK(*lower < *higher);
        CHECK(*higher > *lower);
        CHECK(*lower != *higher);
    }
}

TEST_CASE("the seven selectors are case-sensitive", "[version]")
{
    for (const auto selector : Tazelish::kAllSelectors)
    {
        CHECK(Tazelish::ParseSelector(Tazelish::SelectorName(selector))
              == selector);
    }
    for (const std::string text :
         { "Stable", "LTS", "latest", "nightly", "", " lts", "lts\n" })
    {
        CHECK_FALSE(Tazelish::ParseSelector(text).has_value());
    }
    CHECK(Tazelish::IsPrereleaseSelector(Tazelish::Selector::kAlpha));
    CHECK(Tazelish::IsPrereleaseSelector(Tazelish::Selector::kRc));
    CHECK_FALSE(Tazelish::IsPrereleaseSelector(Tazelish::Selector::kStable));
}

TEST_CASE("a request is a version or a selector", "[version]")
{
    auto fixed = Tazelish::ParseRequest("1.2.3");
    REQUIRE_OK(fixed);
    CHECK_FALSE(fixed->IsSelector());
    CHECK(Tazelish::ToString(*fixed) == "1.2.3");

    auto selector = Tazelish::ParseRequest("elts");
    REQUIRE_OK(selector);
    REQUIRE(selector->IsSelector());
    CHECK(*selector->AsSelector() == Tazelish::Selector::kElts);

    REQUIRE_FAILS(Tazelish::ParseRequest("newest"), Diag::kInvalidVersion);
    REQUIRE_FAILS(Tazelish::ParseRequest("+lts"), Diag::kInvalidVersion);
}
