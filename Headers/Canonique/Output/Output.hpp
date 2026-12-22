// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "Canonique/Error/Error.hpp"

namespace Canonique::Tazelish
{
    enum class MessageFormat : std::uint8_t
    {
        kRichStdio,
        kScriptFriendlyStdio,
        kJsonl,
    };

    enum class Toggle : std::uint8_t
    {
        kAlways,
        kAuto,
        kNever,
    };

    enum class Verbosity : std::uint8_t
    {
        kQuiet,
        kNormal,
        kVerbose,
    };

    /// The common output options of Architecture.md §8.1.
    struct OutputOptions
    {
        MessageFormat format = MessageFormat::kRichStdio;
        std::optional<Toggle> color;
        std::optional<Toggle> progress;
        Verbosity verbosity = Verbosity::kNormal;
    };

    std::string_view
    MessageFormatName(MessageFormat format);

    /// A column-oriented result table, rendered with tabulate (rich),
    /// tab-separated (script) or as JSON (jsonl).
    struct ResultTable
    {
        std::vector<std::string> headers;
        std::vector<std::vector<std::string>> rows;
    };

    class ProgressDisplay;

    /// Routes every message by format, verbosity, color and progress settings
    /// (Architecture.md §8.2-§8.4). In proxy mode every message goes to stderr
    /// so that Tazel's stdout stays clean.
    class Reporter
    {
    public:
        explicit Reporter(OutputOptions options, bool proxyMode = false);
        ~Reporter();
        Reporter(const Reporter &) = delete;
        Reporter &
        operator=(const Reporter &) = delete;

        const OutputOptions &
        Options() const
        {
            return options_;
        }
        bool
        ColorEnabled(int fd) const;
        bool
        ProgressEnabled() const;

        void
        Info(std::string_view raw);
        void
        Success(std::string_view raw, std::string_view extraJsonMembers = {});
        void
        Warning(std::string_view raw, std::optional<Diag> code = std::nullopt);
        void
        Error(const Tazelish::Error &error);
        void
        Debug(std::string_view message);

        /// Progress of a byte transfer.
        void
        ProgressStart(std::string_view phase,
                      std::string_view label,
                      std::optional<std::uint64_t> total);
        void
        ProgressUpdate(std::uint64_t current,
                       std::optional<std::uint64_t> total);
        void
        ProgressFinish();
        /// Ends the display of a transfer that failed, without showing it as
        /// complete.
        void
        ProgressAbort();

        /// A command result: `text` for the stdio formats, `jsonMembers`
        /// (serialized members without braces, may be empty) for JSONL, where
        /// it becomes {"kind":"result","command":...,<members>}.
        void
        Result(std::string_view command,
               std::string_view text,
               std::string_view jsonMembers);
        void
        ResultTable(std::string_view command,
                    const Tazelish::ResultTable &table,
                    std::string_view jsonMembers);

    private:
        void
        WriteLine(std::FILE *stream, std::string_view line);
        void
        WriteJson(std::string_view kind, std::string_view members);
        std::FILE *
        NormalStream() const;

        OutputOptions options_;
        bool proxyMode_ = false;
        std::unique_ptr<ProgressDisplay> progress_;
        std::string progressPhase_;
        std::uint64_t lastJsonProgress_ = 0;
    };

} // namespace Canonique::Tazelish
