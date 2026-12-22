// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/color.h>
#include <fmt/format.h>
#include <indicators/indicators.hpp>
#include <iostream>

#include "Canonique/Json/Json.hpp"
#include "Canonique/Output/Output.hpp"
#include "Canonique/Output/Table.hpp"
#include "Canonique/Platform/Platform.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    class ProgressDisplay
    {
    public:
        ProgressDisplay(std::string_view label,
                        std::optional<std::uint64_t> total)
            : total_(total.value_or(0))
            , bar_(indicators::option::BarWidth{ 30 },
                   indicators::option::Start{ "[" },
                   indicators::option::Fill{ "=" },
                   indicators::option::Lead{ ">" },
                   indicators::option::Remainder{ " " },
                   indicators::option::End{ "]" },
                   indicators::option::PrefixText{ std::string(label) + " " },
                   indicators::option::ShowPercentage{ true },
                   indicators::option::MaxProgress{ 100 },
                   indicators::option::Stream{ std::cerr })
        {}

        void
        Update(std::uint64_t current, std::optional<std::uint64_t> total)
        {
            if (total)
            {
                total_ = *total;
            }
            if (total_ == 0)
            {
                return;
            }
            const auto percent = static_cast<std::size_t>(
                current >= total_ ? 100 : (current * 100) / total_);
            if (percent != lastPercent_)
            {
                lastPercent_ = percent;
                bar_.set_progress(percent);
            }
        }

        void
        Finish()
        {
            if (!bar_.is_completed())
            {
                bar_.set_progress(100);
            }
        }

    private:
        std::uint64_t total_ = 0;
        std::size_t lastPercent_ = 1000;
        indicators::ProgressBar bar_;
    };

    std::string_view
    MessageFormatName(MessageFormat format)
    {
        switch (format)
        {
            case MessageFormat::kRichStdio:
                return "rich-stdio";
            case MessageFormat::kScriptFriendlyStdio:
                return "script-friendly-stdio";
            case MessageFormat::kJsonl:
                return "jsonl";
        }
        return "rich-stdio";
    }

    Reporter::Reporter(OutputOptions options, bool proxyMode)
        : options_(options)
        , proxyMode_(proxyMode)
    {}

    Reporter::~Reporter() = default;

    bool
    Reporter::ColorEnabled(int fd) const
    {
        if (options_.format != MessageFormat::kRichStdio)
        {
            return false;
        }
        const Toggle color = options_.color.value_or(Toggle::kAuto);
        if (color == Toggle::kAlways)
        {
            return true;
        }
        if (color == Toggle::kNever)
        {
            return false;
        }
        const auto noColor = GetEnvironment("NO_COLOR");
        return IsTerminal(fd) && (!noColor || noColor->empty());
    }

    bool
    Reporter::ProgressEnabled() const
    {
        if (options_.verbosity == Verbosity::kQuiet)
        {
            return false;
        }
        if (options_.format == MessageFormat::kRichStdio)
        {
            const Toggle progress = options_.progress.value_or(Toggle::kAuto);
            return progress == Toggle::kAlways
                   || (progress == Toggle::kAuto && IsTerminal(2));
        }
        // JSONL carries structured progress events only when asked for (its
        // default is never); the script-friendly format never shows progress.
        return options_.format == MessageFormat::kJsonl
               && options_.progress == Toggle::kAuto;
    }

    std::FILE *
    Reporter::NormalStream() const
    {
        return proxyMode_ ? stderr : stdout;
    }

    void
    Reporter::WriteLine(std::FILE *stream, std::string_view line)
    {
        std::fwrite(line.data(), 1, line.size(), stream);
        std::fputc('\n', stream);
        std::fflush(stream);
    }

    void
    Reporter::WriteJson(std::string_view kind, std::string_view members)
    {
        std::string line = "{\"kind\":" + JsonString(kind);
        if (!members.empty())
        {
            line += ',';
            line += members;
        }
        line += '}';
        WriteLine(NormalStream(), line);
    }

    void
    Reporter::Info(std::string_view raw)
    {
        const std::string message = options_.format == MessageFormat::kJsonl
                                        ? std::string(raw)
                                        : SanitizeForTerminal(raw);
        if (options_.verbosity == Verbosity::kQuiet)
        {
            return;
        }
        if (options_.format == MessageFormat::kJsonl)
        {
            WriteJson("info", "\"message\":" + JsonString(message));
            return;
        }
        WriteLine(NormalStream(), message);
    }

    void
    Reporter::Success(std::string_view raw, std::string_view extraJsonMembers)
    {
        const std::string message = options_.format == MessageFormat::kJsonl
                                        ? std::string(raw)
                                        : SanitizeForTerminal(raw);
        if (options_.verbosity == Verbosity::kQuiet)
        {
            return;
        }
        if (options_.format == MessageFormat::kJsonl)
        {
            std::string members = "\"message\":" + JsonString(message);
            if (!extraJsonMembers.empty())
            {
                members += ',';
                members += extraJsonMembers;
            }
            WriteJson("success", members);
            return;
        }
        const int fd = proxyMode_ ? 2 : 1;
        if (ColorEnabled(fd))
        {
            WriteLine(NormalStream(),
                      fmt::format(fmt::fg(fmt::terminal_color::green),
                                  "{}",
                                  message));
            return;
        }
        WriteLine(NormalStream(), message);
    }

    void
    Reporter::Warning(std::string_view raw, std::optional<Diag> code)
    {
        const std::string message = options_.format == MessageFormat::kJsonl
                                        ? std::string(raw)
                                        : SanitizeForTerminal(raw);
        if (options_.format == MessageFormat::kJsonl)
        {
            std::string members;
            if (code)
            {
                members = "\"code\":" + JsonString(FormatDiag(*code)) + ",";
            }
            members += "\"message\":" + JsonString(message);
            WriteJson("warning", members);
            return;
        }
        const std::string prefix
            = code ? fmt::format("warning[{}]", FormatDiag(*code))
                   : std::string("warning");
        if (ColorEnabled(2))
        {
            WriteLine(
                stderr,
                fmt::format("{}: {}",
                            fmt::format(fmt::fg(fmt::terminal_color::yellow)
                                            | fmt::emphasis::bold,
                                        "{}",
                                        prefix),
                            message));
            return;
        }
        WriteLine(stderr, fmt::format("{}: {}", prefix, message));
    }

    void
    Reporter::Error(const Tazelish::Error &error)
    {
        if (progress_)
        {
            progress_.reset();
            std::fputc('\n', stderr);
        }
        if (options_.format == MessageFormat::kJsonl)
        {
            JsonObjectWriter writer;
            writer.Add("kind", "error")
                .Add("code", FormatDiag(error.code))
                .Add("message", error.message);
            for (const auto &[key, value] : error.context)
            {
                if (key != "kind" && key != "code" && key != "message")
                {
                    writer.Add(key, value);
                }
            }
            WriteLine(NormalStream(), writer.Finish());
            return;
        }
        const std::string prefix
            = fmt::format("error[{}]", FormatDiag(error.code));
        const std::string message = SanitizeForTerminal(error.message);
        if (ColorEnabled(2))
        {
            WriteLine(stderr,
                      fmt::format("{}: {}",
                                  fmt::format(fmt::fg(fmt::terminal_color::red)
                                                  | fmt::emphasis::bold,
                                              "{}",
                                              prefix),
                                  message));
        }
        else
        {
            WriteLine(stderr, fmt::format("{}: {}", prefix, message));
        }
        if (options_.verbosity == Verbosity::kVerbose)
        {
            WriteLine(stderr,
                      fmt::format("  explain: tazelish explain {}",
                                  FormatDiag(error.code)));
        }
    }

    void
    Reporter::Debug(std::string_view message)
    {
        if (options_.verbosity != Verbosity::kVerbose)
        {
            return;
        }
        if (options_.format == MessageFormat::kJsonl)
        {
            WriteJson("debug", "\"message\":" + JsonString(message));
            return;
        }
        WriteLine(stderr,
                  fmt::format("debug: {}", SanitizeForTerminal(message)));
    }

    void
    Reporter::ProgressStart(std::string_view phase,
                            std::string_view label,
                            std::optional<std::uint64_t> total)
    {
        progressPhase_ = std::string(phase);
        lastJsonProgress_ = 0;
        if (!ProgressEnabled())
        {
            return;
        }
        if (options_.format == MessageFormat::kRichStdio)
        {
            progress_ = std::make_unique<ProgressDisplay>(label, total);
        }
    }

    void
    Reporter::ProgressUpdate(std::uint64_t current,
                             std::optional<std::uint64_t> total)
    {
        if (!ProgressEnabled())
        {
            return;
        }
        if (options_.format == MessageFormat::kJsonl)
        {
            // At most one event per MiB, plus the final one.
            const bool done = total && current >= *total;
            if (!done && current < lastJsonProgress_ + (1U << 20U))
            {
                return;
            }
            lastJsonProgress_ = current;
            JsonObjectWriter writer;
            writer.Add("phase", progressPhase_).Add("current", current);
            if (total)
            {
                writer.Add("total", *total);
            }
            else
            {
                writer.AddNull("total");
            }
            writer.Add("unit", "bytes");
            std::string members = writer.Finish();
            WriteJson("progress",
                      std::string_view(members).substr(1, members.size() - 2));
            return;
        }
        if (progress_)
        {
            progress_->Update(current, total);
        }
    }

    void
    Reporter::ProgressFinish()
    {
        if (progress_)
        {
            progress_->Finish();
            progress_.reset();
        }
    }

    void
    Reporter::ProgressAbort()
    {
        if (progress_)
        {
            progress_.reset();
            std::fputc('\n', stderr);
        }
    }

    void
    Reporter::Result(std::string_view command,
                     std::string_view text,
                     std::string_view jsonMembers)
    {
        if (options_.format == MessageFormat::kJsonl)
        {
            std::string members = "\"command\":" + JsonString(command);
            if (!jsonMembers.empty())
            {
                members += ',';
                members += jsonMembers;
            }
            WriteJson("result", members);
            return;
        }
        std::string_view body = text;
        if (!body.empty() && body.back() == '\n')
        {
            body.remove_suffix(1);
        }
        WriteLine(NormalStream(), SanitizeForTerminal(body));
    }

    void
    Reporter::ResultTable(std::string_view command,
                          const Tazelish::ResultTable &table,
                          std::string_view jsonMembers)
    {
        if (options_.format == MessageFormat::kJsonl)
        {
            Result(command, {}, jsonMembers);
            return;
        }
        if (options_.format == MessageFormat::kRichStdio)
        {
            if (table.rows.empty())
            {
                Result(command, "(none)", jsonMembers);
                return;
            }
            std::vector<std::vector<std::string>> rows = table.rows;
            for (auto &row : rows)
            {
                for (auto &cell : row)
                {
                    cell = SanitizeForTerminal(cell);
                }
            }
            // The renderer's own color codes must survive, so this does not go
            // through Result().
            WriteLine(NormalStream(),
                      RenderRichTable(table.headers,
                                      rows,
                                      ColorEnabled(proxyMode_ ? 2 : 1)));
            return;
        }
        // Script-friendly: tab-separated rows without a header line.
        std::string text;
        for (const auto &row : table.rows)
        {
            for (std::size_t i = 0; i < row.size(); ++i)
            {
                text += (i != 0 ? "\t" : "") + row[i];
            }
            text += '\n';
        }
        if (!text.empty())
        {
            Result(command, text, jsonMembers);
        }
    }

} // namespace Canonique::Tazelish
