// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// A build tool: collects the copyright notices and license texts from the
// comments of a library's source files.
//   notices <output> <title> <list>
// <list> names the source files, separated by white space. Each license text is
// written once, under the copyright lines of all files that carry it. The
// output depends only on the files, not on their order.

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    struct Notice
    {
        std::vector<std::string> holders;
        std::vector<std::string> text;
    };

    bool
    IsSpace(char c)
    {
        return std::isspace(static_cast<unsigned char>(c)) != 0;
    }

    std::string
    TrimRight(std::string line)
    {
        while (!line.empty() && IsSpace(line.back()))
        {
            line.pop_back();
        }
        return line;
    }

    std::string_view
    TrimLeft(std::string_view line)
    {
        while (!line.empty() && IsSpace(line.front()))
        {
            line.remove_prefix(1);
        }
        return line;
    }

    bool
    StartsWith(std::string_view text, std::string_view prefix)
    {
        return text.substr(0, prefix.size()) == prefix;
    }

    /// "Copyright (c) ...", "Portions Copyright 2002 ..." and their like, but
    /// not a sentence of a license that starts with the word.
    bool
    IsCopyrightLine(std::string_view line)
    {
        if (StartsWith(line, "Portions "))
        {
            line.remove_prefix(9);
        }
        if (!StartsWith(line, "Copyright"))
        {
            return false;
        }
        const std::string_view rest = TrimLeft(line.substr(9));
        return !rest.empty()
               && (StartsWith(rest, "(c)") || StartsWith(rest, "(C)")
                   || StartsWith(rest, "\xc2\xa9")
                   || std::isdigit(static_cast<unsigned char>(rest.front()))
                          != 0);
    }

    /// The text of every comment of a C source: each block comment, and each
    /// run of line comments, with the comment marks taken off.
    std::vector<std::vector<std::string>>
    Comments(const std::string &source)
    {
        std::vector<std::vector<std::string>> comments;
        std::vector<std::string> current;
        bool inBlock = false;
        std::size_t start = 0;
        const auto finish = [&] {
            if (!current.empty())
            {
                comments.push_back(current);
                current.clear();
            }
        };
        while (start < source.size())
        {
            std::size_t end = source.find('\n', start);
            if (end == std::string::npos)
            {
                end = source.size();
            }
            const std::string line
                = TrimRight(source.substr(start, end - start));
            start = end + 1;
            std::string_view rest = line;
            if (!inBlock)
            {
                const std::string_view trimmed = TrimLeft(rest);
                if (StartsWith(trimmed, "//"))
                {
                    std::string_view text = trimmed.substr(2);
                    if (StartsWith(text, " "))
                    {
                        text.remove_prefix(1);
                    }
                    current.emplace_back(text);
                    continue;
                }
                const auto open = rest.find("/*");
                if (open == std::string_view::npos)
                {
                    finish();
                    continue;
                }
                finish();
                inBlock = true;
                rest = rest.substr(open + 2);
                while (StartsWith(rest, "*") && !StartsWith(rest, "*/"))
                {
                    rest.remove_prefix(1);
                }
                if (StartsWith(rest, "-"))
                {
                    rest.remove_prefix(1);
                }
                if (StartsWith(rest, " "))
                {
                    rest.remove_prefix(1);
                }
            }
            else
            {
                const std::string_view trimmed = TrimLeft(rest);
                if (StartsWith(trimmed, "*") && !StartsWith(trimmed, "*/"))
                {
                    rest = trimmed.substr(1);
                    if (StartsWith(rest, " "))
                    {
                        rest.remove_prefix(1);
                    }
                }
            }
            const auto close = rest.find("*/");
            if (close != std::string_view::npos)
            {
                current.push_back(
                    TrimRight(std::string(rest.substr(0, close))));
                finish();
                inBlock = false;
                continue;
            }
            current.emplace_back(rest);
        }
        finish();
        return comments;
    }

    /// The words of a text, so that one license wrapped in two ways counts
    /// once.
    std::string
    Words(const std::vector<std::string> &text)
    {
        std::string words;
        for (const auto &line : text)
        {
            for (const char c : line)
            {
                if (!IsSpace(c))
                {
                    words += c;
                }
                else if (!words.empty() && words.back() != ' ')
                {
                    words += ' ';
                }
            }
            if (!words.empty() && words.back() != ' ')
            {
                words += ' ';
            }
        }
        return words;
    }

    /// The copyright lines and the remaining text of a comment; false when the
    /// comment is not a notice.
    bool
    Parse(const std::vector<std::string> &comment, Notice &notice)
    {
        for (const auto &line : comment)
        {
            const std::string_view trimmed = TrimLeft(line);
            if (IsCopyrightLine(trimmed))
            {
                notice.holders.push_back(Words({ std::string(trimmed) }));
                notice.holders.back().pop_back();
                continue;
            }
            // Version control keywords and machine-readable tags are not part
            // of a notice.
            if (StartsWith(trimmed, "$OpenBSD")
                || StartsWith(trimmed, "$FreeBSD")
                || StartsWith(trimmed, "$NetBSD")
                || StartsWith(trimmed, "SPDX-License-Identifier"))
            {
                continue;
            }
            notice.text.push_back(line);
        }
        while (!notice.text.empty() && TrimLeft(notice.text.front()).empty())
        {
            notice.text.erase(notice.text.begin());
        }
        while (!notice.text.empty() && TrimLeft(notice.text.back()).empty())
        {
            notice.text.pop_back();
        }
        return !notice.holders.empty();
    }

    std::string
    BaseName(const std::string &path)
    {
        const auto slash = path.find_last_of("/\\");
        return slash == std::string::npos ? path : path.substr(slash + 1);
    }

    bool
    Read(const std::string &path, std::string &content)
    {
        std::ifstream in(path, std::ios::binary);
        if (!in)
        {
            std::fprintf(stderr, "notices: cannot read %s\n", path.c_str());
            return false;
        }
        content.assign(std::istreambuf_iterator<char>(in),
                       std::istreambuf_iterator<char>());
        return true;
    }
} // namespace

int
main(int argc, char **argv)
{
    if (argc != 4)
    {
        std::fputs("usage: notices <output> <title> <list>\n", stderr);
        return 2;
    }
    std::string list;
    if (!Read(argv[3], list))
    {
        return 1;
    }
    std::vector<std::string> paths;
    std::string path;
    for (const char c : list + "\n")
    {
        if (!IsSpace(c))
        {
            path += c;
        }
        else if (!path.empty())
        {
            paths.push_back(path);
            path.clear();
        }
    }
    // The paths of external repositories differ between hosts in front of the
    // name, so the name decides the order.
    std::sort(paths.begin(),
              paths.end(),
              [](const std::string &left, const std::string &right) {
                  const std::string first = BaseName(left);
                  const std::string second = BaseName(right);
                  return first != second ? first < second : left < right;
              });

    std::vector<Notice> notices;
    std::map<std::string, std::size_t> byText;
    for (const auto &source : paths)
    {
        std::string content;
        if (!Read(source, content))
        {
            return 1;
        }
        for (const auto &comment : Comments(content))
        {
            Notice notice;
            if (!Parse(comment, notice))
            {
                continue;
            }
            const auto [found, added]
                = byText.emplace(Words(notice.text), notices.size());
            if (added)
            {
                notices.push_back(Notice{ {}, notice.text });
            }
            auto &holders = notices[found->second].holders;
            for (const auto &holder : notice.holders)
            {
                if (std::find(holders.begin(), holders.end(), holder)
                    == holders.end())
                {
                    holders.push_back(holder);
                }
            }
        }
    }

    std::ofstream out(argv[1], std::ios::binary | std::ios::trunc);
    out << argv[2]
        << ": the copyright notices and license texts of its source files, "
           "beside those of its license file.\n"
           "Each text appears once, under the copyright lines of all files "
           "that carry it. Parts of it may be in the public\n"
           "domain and carry no notice. Generated by //Build:notices.\n";
    for (const auto &notice : notices)
    {
        out << "\n------------------------------------------------------------"
               "------------------\n\n";
        for (const auto &holder : notice.holders)
        {
            out << holder << '\n';
        }
        if (!notice.text.empty())
        {
            out << '\n';
            for (const auto &line : notice.text)
            {
                out << line << '\n';
            }
        }
    }
    out.close();
    return out ? 0 : 1;
}
