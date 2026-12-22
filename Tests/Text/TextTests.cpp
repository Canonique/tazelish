// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>

#include "Canonique/Json/Json.hpp"
#include "Canonique/Text/Text.hpp"
#include "Canonique/Time/Time.hpp"
#include "Tests/Support/Expect.hpp"

namespace Tazelish = Canonique::Tazelish;

TEST_CASE("text from a server cannot drive the terminal", "[text]")
{
    CHECK(Tazelish::SanitizeForTerminal("plain\n\ttext \xc3\xbc")
          == "plain\n\ttext \xc3\xbc");
    CHECK(Tazelish::SanitizeForTerminal("a\x1b[31mred\x1b[0m")
          == "a?[31mred?[0m");
    CHECK(Tazelish::SanitizeForTerminal("over\rwrite\a\x7f") == "over?write??");
    // The C1 control sequence introducer, and bytes that are not UTF-8.
    CHECK(Tazelish::SanitizeForTerminal("\xc2\x9b"
                                        "2J")
          == "?2J");
    CHECK(Tazelish::SanitizeForTerminal("\x9b\xff\xc3") == "???");
}

TEST_CASE("JSON strings stay valid JSON whatever they hold", "[text]")
{
    const std::string hostile
        = "quote\" slash\\ line\n bell\a escape\x1b nul\0 bad\xff end";
    const std::string text(hostile.data(), hostile.size());
    const std::string encoded
        = Tazelish::JsonString(std::string("quote\" \\ \n\x1b\xff"));
    CHECK(encoded == "\"quote\\\" \\\\ \\n\\u001b\\ufffd\"");
    auto document = Tazelish::JsonDocument::Parse(
        "{\"value\":" + Tazelish::JsonString(text) + "}");
    REQUIRE_OK(document);
    CHECK_FALSE(Tazelish::ContainsAnsi(Tazelish::JsonString(text)));
}

TEST_CASE("decimal numbers do not overflow", "[text]")
{
    CHECK(Tazelish::ParseDecimal("0", 10) == std::optional<std::uint64_t>(0));
    CHECK(Tazelish::ParseDecimal("18446744073709551615", UINT64_MAX)
          == std::optional<std::uint64_t>(UINT64_MAX));
    CHECK_FALSE(
        Tazelish::ParseDecimal("18446744073709551616", UINT64_MAX).has_value());
    CHECK_FALSE(Tazelish::ParseDecimal("11", 10).has_value());
    for (const std::string bad : { "", "-1", "+1", "1 ", "0x10" })
    {
        CHECK_FALSE(Tazelish::ParseDecimal(bad, 100).has_value());
    }
}

TEST_CASE("timestamps are RFC 3339 in UTC", "[time]")
{
    CHECK(Tazelish::ParseRfc3339Utc("1970-01-01T00:00:00Z")
          == std::optional<Tazelish::UnixTime>(0));
    CHECK(Tazelish::ParseRfc3339Utc("2026-12-22T12:34:56.789Z").has_value());
    for (const std::string text : { "2028-02-29T00:00:00Z",
                                    "2099-12-31T23:59:59Z",
                                    "1999-03-01T01:02:03Z" })
    {
        const auto time = Tazelish::ParseRfc3339Utc(text);
        REQUIRE(time.has_value());
        CHECK(Tazelish::FormatRfc3339Utc(*time) == text);
    }
    for (const std::string bad : { "2026-02-29T00:00:00Z",
                                   "2026-13-01T00:00:00Z",
                                   "2026-00-01T00:00:00Z",
                                   "2026-01-00T00:00:00Z",
                                   "2026-01-01T24:00:00Z",
                                   "2026-01-01T00:00:00+01:00",
                                   "2026-01-01T00:00:00",
                                   "2026-01-01 00:00:00Z",
                                   "2026-01-01T00:00:00.Z",
                                   "2026-01-01T00:00:00.1aZ",
                                   "",
                                   "tomorrow" })
    {
        INFO(bad);
        CHECK_FALSE(Tazelish::ParseRfc3339Utc(bad).has_value());
    }
}
