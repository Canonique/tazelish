// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Canonique::Tazelish
{
    bool
    StartsWith(std::string_view text, std::string_view prefix);
    bool
    EndsWith(std::string_view text, std::string_view suffix);
    std::string_view
    TrimAscii(std::string_view text);
    std::string
    ToLowerAscii(std::string_view text);
    std::vector<std::string_view>
    Split(std::string_view text, char separator);

    /// Parses a decimal number without sign, leading zeros (except "0" itself)
    /// or overflow.
    std::optional<std::uint64_t>
    ParseDecimal(std::string_view text, std::uint64_t maximum);

    /// Lowercase hexadecimal encoding.
    std::string
    HexEncode(const unsigned char *data, std::size_t size);
    /// Whether the text is exactly 64 lowercase hexadecimal characters (a
    /// SHA-256 digest).
    bool
    IsSha256Hex(std::string_view text);

    /// The length of the well-formed UTF-8 sequence starting at `position`, or
    /// 0 if the bytes there are not one.
    std::size_t
    Utf8SequenceLength(std::string_view text, std::size_t position);
    /// Replaces control characters other than newline and tab, and bytes that
    /// are not UTF-8, with '?'. Applied to every string that reaches a
    /// terminal, because file names, arguments and server answers are not under
    /// our control.
    std::string
    SanitizeForTerminal(std::string_view text);

    /// Escapes a string for a JSON string literal (without the quotes). Control
    /// characters become \u escapes and bytes that are not UTF-8 become U+FFFD.
    std::string
    JsonEscape(std::string_view text);
    /// A JSON string literal with quotes.
    std::string
    JsonString(std::string_view text);

    /// Whether the text contains an ANSI escape (ESC) character.
    bool
    ContainsAnsi(std::string_view text);

} // namespace Canonique::Tazelish
