// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <fmt/format.h>
#include <fmt/ranges.h>

#include "Canonique/Cli/Documents.hpp"
#include "Canonique/Embed/Embedded.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    extern const EmbeddedFile kDocumentPages[];
    extern const std::size_t kDocumentPagesCount;
    extern const EmbeddedFile kLicenseTexts[];
    extern const std::size_t kLicenseTextsCount;

    namespace
    {
        const EmbeddedFile *
        FindPage(std::string_view name)
        {
            for (std::size_t i = 0; i < kDocumentPagesCount; ++i)
            {
                if (kDocumentPages[i].name == name)
                {
                    return &kDocumentPages[i];
                }
            }
            return nullptr;
        }

        /// The page without its license comments.
        std::string_view
        Body(std::string_view text)
        {
            const auto title = text.find("# ");
            return title == std::string_view::npos ? text : text.substr(title);
        }

        /// Rewrites `[text](name.md)` to the command that prints that page.
        std::string
        RewriteLinks(std::string_view text)
        {
            std::string result;
            std::size_t copied = 0;
            for (std::size_t open = text.find('[');
                 open != std::string_view::npos;
                 open = text.find('[', open + 1))
            {
                const auto middle = text.find("](", open);
                if (middle == std::string_view::npos)
                {
                    break;
                }
                const auto close = text.find(')', middle);
                const std::string_view target
                    = close == std::string_view::npos
                          ? std::string_view()
                          : text.substr(middle + 2, close - middle - 2);
                if (!EndsWith(target, ".md")
                    || target.find("://") != std::string_view::npos)
                {
                    continue;
                }
                result += text.substr(copied, open - copied);
                result += fmt::format("{} (`tazelish doc {}`)",
                                      text.substr(open + 1, middle - open - 1),
                                      target.substr(0, target.size() - 3));
                copied = close + 1;
                open = close;
            }
            result += text.substr(copied);
            return result;
        }

        std::size_t
        EditDistance(std::string_view left, std::string_view right)
        {
            std::vector<std::size_t> row(right.size() + 1);
            for (std::size_t j = 0; j <= right.size(); ++j)
            {
                row[j] = j;
            }
            for (std::size_t i = 1; i <= left.size(); ++i)
            {
                std::size_t diagonal = row[0];
                row[0] = i;
                for (std::size_t j = 1; j <= right.size(); ++j)
                {
                    const std::size_t above = row[j];
                    row[j] = std::min(
                        { row[j] + 1,
                          row[j - 1] + 1,
                          diagonal + (left[i - 1] == right[j - 1] ? 0u : 1u) });
                    diagonal = above;
                }
            }
            return row[right.size()];
        }

        tl::unexpected<Error>
        UnknownSubject(std::string_view given,
                       const std::vector<std::string_view> &known)
        {
            std::string_view closest = known.front();
            for (const auto candidate : known)
            {
                if (EditDistance(given, candidate)
                    < EditDistance(given, closest))
                {
                    closest = candidate;
                }
            }
            return Fail(
                Diag::kUnknownDocSubject,
                fmt::format(
                    "there is no documentation on '{}'; did you mean '{}'?",
                    given,
                    closest));
        }

        Result<std::string>
        CliPage(const std::vector<CommandHelp> &commands,
                const std::vector<std::string> &subject,
                Detail detail)
        {
            if (subject.size() == 1)
            {
                std::string text = "# Commands\n\n";
                for (const auto &command : commands)
                {
                    text += fmt::format("- `tazelish doc cli {}`: {}\n",
                                        command.path,
                                        command.summary);
                }
                return text;
            }
            const std::vector<std::string> topic(subject.begin() + 1,
                                                 subject.end());
            auto help = RenderHelp(commands, topic, detail);
            if (!help)
            {
                std::vector<std::string_view> paths;
                paths.reserve(commands.size());
                for (const auto &command : commands)
                {
                    paths.push_back(command.path);
                }
                return UnknownSubject(fmt::format("{}", fmt::join(topic, " ")),
                                      paths);
            }
            return fmt::format("# tazelish {}\n\n```text\n{}```\n",
                               fmt::join(topic, " "),
                               *help);
        }
    } // namespace

    std::vector<std::string_view>
    DocSubjects()
    {
        std::vector<std::string_view> subjects = { "cli" };
        for (std::size_t i = 0; i < kDocumentPagesCount; ++i)
        {
            subjects.push_back(kDocumentPages[i].name);
        }
        std::sort(subjects.begin(), subjects.end());
        return subjects;
    }

    Result<std::string>
    RenderDoc(const std::vector<CommandHelp> &commands,
              const std::vector<std::string> &subject,
              Detail detail)
    {
        if (subject.empty())
        {
            std::string text = "# Tazelish documentation\n\n";
            for (const auto name : DocSubjects())
            {
                const EmbeddedFile *page = FindPage(name);
                std::string_view title = "Commands";
                if (page != nullptr)
                {
                    title = Body(page->View()).substr(2);
                    title = title.substr(0, title.find('\n'));
                }
                text += fmt::format("- `tazelish doc {}`: {}\n", name, title);
            }
            return text;
        }
        if (subject.front() == "cli")
        {
            return CliPage(commands, subject, detail);
        }
        const EmbeddedFile *page = FindPage(subject.front());
        if (page == nullptr || subject.size() > 1)
        {
            return UnknownSubject(fmt::format("{}", fmt::join(subject, " ")),
                                  DocSubjects());
        }
        std::string_view text = Body(page->View());
        if (detail == Detail::kShort)
        {
            // The title and the first paragraph.
            const auto title = text.find("\n\n");
            const auto summary = title == std::string_view::npos
                                     ? title
                                     : text.find("\n\n", title + 2);
            text = text.substr(0, summary);
        }
        else if (detail == Detail::kMedium)
        {
            text = text.substr(0, text.find("\n## Details"));
        }
        std::string result = RewriteLinks(text);
        while (!result.empty() && result.back() == '\n')
        {
            result.pop_back();
        }
        return result + "\n";
    }

    std::string
    RenderLicenses(LicenseFormat format)
    {
        std::string result = format == LicenseFormat::kMarkdown ? "# Licenses\n"
                             : format == LicenseFormat::kReStructuredText
                                 ? "Licenses\n========\n"
                                 : "";
        for (std::size_t i = 0; i < kLicenseTextsCount; ++i)
        {
            const std::string_view name = kLicenseTexts[i].name;
            const std::string_view text = kLicenseTexts[i].View();
            switch (format)
            {
                case LicenseFormat::kText:
                    result += fmt::format("{}{}\n{:=<{}}\n\n{}",
                                          i == 0 ? "" : "\n",
                                          name,
                                          "",
                                          name.size(),
                                          text);
                    break;
                case LicenseFormat::kMarkdown:
                    // Four tildes, because license texts may contain back
                    // quotes.
                    result += fmt::format("\n## {}\n\n~~~~text\n{}~~~~\n",
                                          name,
                                          text);
                    break;
                case LicenseFormat::kReStructuredText:
                    result += fmt::format("\n{}\n{:-<{}}\n\n::\n\n",
                                          name,
                                          "",
                                          name.size());
                    for (const auto line : Split(text, '\n'))
                    {
                        result += line.empty() ? std::string("\n")
                                               : fmt::format("   {}\n", line);
                    }
                    break;
            }
            if (!result.empty() && result.back() != '\n')
            {
                result += '\n';
            }
        }
        return result;
    }

} // namespace Canonique::Tazelish
