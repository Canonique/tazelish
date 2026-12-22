// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    bool
    StartsWith(std::string_view text, std::string_view prefix)
    {
        return text.size() >= prefix.size()
               && text.compare(0, prefix.size(), prefix) == 0;
    }

    bool
    EndsWith(std::string_view text, std::string_view suffix)
    {
        return text.size() >= suffix.size()
               && text.compare(text.size() - suffix.size(),
                               suffix.size(),
                               suffix)
                      == 0;
    }

    std::string_view
    TrimAscii(std::string_view text)
    {
        const auto isSpace = [](char c) {
            return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v'
                   || c == '\f';
        };
        while (!text.empty() && isSpace(text.front()))
        {
            text.remove_prefix(1);
        }
        while (!text.empty() && isSpace(text.back()))
        {
            text.remove_suffix(1);
        }
        return text;
    }

    std::string
    ToLowerAscii(std::string_view text)
    {
        std::string result(text);
        for (char &c : result)
        {
            if (c >= 'A' && c <= 'Z')
            {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }
        return result;
    }

    std::vector<std::string_view>
    Split(std::string_view text, char separator)
    {
        std::vector<std::string_view> parts;
        std::size_t start = 0;
        for (;;)
        {
            const auto position = text.find(separator, start);
            if (position == std::string_view::npos)
            {
                parts.push_back(text.substr(start));
                return parts;
            }
            parts.push_back(text.substr(start, position - start));
            start = position + 1;
        }
    }

    std::optional<std::uint64_t>
    ParseDecimal(std::string_view text, std::uint64_t maximum)
    {
        if (text.empty() || text.size() > 20
            || (text.size() > 1 && text.front() == '0'))
        {
            return std::nullopt;
        }
        std::uint64_t value = 0;
        for (const char c : text)
        {
            if (c < '0' || c > '9')
            {
                return std::nullopt;
            }
            const auto digit = static_cast<std::uint64_t>(c - '0');
            if (value > (maximum - digit) / 10)
            {
                return std::nullopt;
            }
            value = value * 10 + digit;
        }
        return value;
    }

    std::string
    HexEncode(const unsigned char *data, std::size_t size)
    {
        static constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(size * 2);
        for (std::size_t i = 0; i < size; ++i)
        {
            result.push_back(digits[static_cast<unsigned>(data[i]) >> 4U]);
            result.push_back(digits[static_cast<unsigned>(data[i]) & 0x0fU]);
        }
        return result;
    }

    bool
    IsSha256Hex(std::string_view text)
    {
        if (text.size() != 64)
        {
            return false;
        }
        for (const char c : text)
        {
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f'))
            {
                return false;
            }
        }
        return true;
    }

    std::size_t
    Utf8SequenceLength(std::string_view text, std::size_t position)
    {
        const auto at = [&](std::size_t offset) {
            return static_cast<unsigned>(
                static_cast<unsigned char>(text[position + offset]));
        };
        const unsigned first = at(0);
        if (first < 0x80)
        {
            return 1;
        }
        std::size_t length = 0;
        unsigned lowest = 0x80;
        unsigned highest = 0xbf;
        if (first >= 0xc2 && first <= 0xdf)
        {
            length = 2;
        }
        else if (first >= 0xe0 && first <= 0xef)
        {
            length = 3;
            lowest = first == 0xe0 ? 0xa0 : 0x80;
            highest = first == 0xed ? 0x9f : 0xbf; // No UTF-16 surrogates.
        }
        else if (first >= 0xf0 && first <= 0xf4)
        {
            length = 4;
            lowest = first == 0xf0 ? 0x90 : 0x80;
            highest = first == 0xf4 ? 0x8f : 0xbf;
        }
        if (length == 0 || position + length > text.size() || at(1) < lowest
            || at(1) > highest)
        {
            return 0;
        }
        for (std::size_t i = 2; i < length; ++i)
        {
            if (at(i) < 0x80 || at(i) > 0xbf)
            {
                return 0;
            }
        }
        return length;
    }

    std::string
    SanitizeForTerminal(std::string_view text)
    {
        std::string result;
        result.reserve(text.size());
        for (std::size_t i = 0; i < text.size();)
        {
            const std::size_t length = Utf8SequenceLength(text, i);
            const auto byte = static_cast<unsigned char>(text[i]);
            // C0, DEL and the C1 controls (U+0080-U+009F, encoded C2 80 - C2
            // 9F) start terminal escape sequences.
            const bool control
                = (byte < 0x20 && byte != '\n' && byte != '\t') || byte == 0x7f
                  || (length == 2 && byte == 0xc2
                      && static_cast<unsigned char>(text[i + 1]) < 0xa0);
            if (length == 0 || control)
            {
                result += '?';
                i += length == 0 ? 1 : length;
                continue;
            }
            result.append(text.substr(i, length));
            i += length;
        }
        return result;
    }

    std::string
    JsonEscape(std::string_view text)
    {
        static constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(text.size() + 2);
        for (std::size_t i = 0; i < text.size();)
        {
            const std::size_t length = Utf8SequenceLength(text, i);
            if (length == 0)
            {
                result += "\\ufffd";
                ++i;
                continue;
            }
            if (length > 1)
            {
                result.append(text.substr(i, length));
                i += length;
                continue;
            }
            const char c = text[i++];
            const auto byte = static_cast<unsigned char>(c);
            switch (c)
            {
                case '"':
                    result += "\\\"";
                    break;
                case '\\':
                    result += "\\\\";
                    break;
                case '\n':
                    result += "\\n";
                    break;
                case '\r':
                    result += "\\r";
                    break;
                case '\t':
                    result += "\\t";
                    break;
                default:
                    if (byte < 0x20 || byte == 0x7f)
                    {
                        result += "\\u00";
                        result.push_back(
                            digits[static_cast<unsigned>(byte) >> 4U]);
                        result.push_back(
                            digits[static_cast<unsigned>(byte) & 0x0fU]);
                    }
                    else
                    {
                        result.push_back(c);
                    }
            }
        }
        return result;
    }

    std::string
    JsonString(std::string_view text)
    {
        return "\"" + JsonEscape(text) + "\"";
    }

    bool
    ContainsAnsi(std::string_view text)
    {
        return text.find('\x1b') != std::string_view::npos;
    }

} // namespace Canonique::Tazelish
