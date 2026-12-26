// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>

#include "Canonique/Selection/Selection.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        constexpr std::size_t kMaximumSelectionBytes = 4096;
    } // namespace

    std::string_view
    SelectionSourceName(SelectionSource source)
    {
        switch (source)
        {
            case SelectionSource::kCommandLine:
                return "command-line";
            case SelectionSource::kEnvironment:
                return "environment";
            case SelectionSource::kDirectoryFile:
                return "tazelish.txt";
            case SelectionSource::kUserConfig:
                return "config.txt";
        }
        return "config.txt";
    }

    Result<std::optional<VersionRequest>>
    ReadSelectionFile(const fs::path &path)
    {
        std::error_code error;
        const auto link = fs::symlink_status(path, error);
        if (link.type() == fs::file_type::not_found)
        {
            return std::optional<VersionRequest>{};
        }
        const auto unreadable = [&](std::string_view reason) {
            return Fail(
                Diag::kUnreadableSelectionFile,
                fmt::format("could not read {}: {}", PathText(path), reason));
        };
        if (error)
        {
            return unreadable(error.message());
        }
        // Opening a FIFO would block for ever, so only regular files are read.
        if (!fs::is_regular_file(path, error))
        {
            return unreadable("it is not a regular file");
        }
        auto content = ReadFileLimited(path, kMaximumSelectionBytes);
        if (!content)
        {
            return unreadable(content.error().message);
        }
        auto request = ParseRequest(TrimAscii(*content));
        if (!request)
        {
            return Fail(
                Diag::kInvalidSelectionFile,
                fmt::format("{} does not hold exactly one version or selector",
                            PathText(path)));
        }
        return std::optional<VersionRequest>{ *request };
    }

    Result<std::optional<Selection>>
    FindFileSelection(const fs::path &directory, const ScopePaths &user)
    {
        for (fs::path current = directory; !current.empty();
             current = current.parent_path())
        {
            const fs::path file = current / PathFromText(kSelectionFileName);
            auto request = ReadSelectionFile(file);
            if (!request)
            {
                return Fail(request.error());
            }
            const std::optional<VersionRequest> &parsed = *request;
            if (parsed)
            {
                return std::optional<Selection>{
                    Selection{ *parsed, SelectionSource::kDirectoryFile, file }
                };
            }
            if (current == current.root_path())
            {
                break;
            }
        }
        auto request = ReadSelectionFile(user.ConfigFile());
        if (!request)
        {
            return Fail(request.error());
        }
        const std::optional<VersionRequest> &parsed = *request;
        if (parsed)
        {
            return std::optional<Selection>{ Selection{
                *parsed,
                SelectionSource::kUserConfig,
                user.ConfigFile() } };
        }
        return std::optional<Selection>{};
    }

    Result<std::optional<Selection>>
    FindSelection(const std::optional<std::string> &commandLine,
                  const std::optional<std::string> &environment,
                  const fs::path &directory,
                  const ScopePaths &user)
    {
        if (commandLine)
        {
            auto request = ParseRequest(*commandLine);
            if (!request)
            {
                return Fail(request.error());
            }
            return std::optional<Selection>{ Selection{
                *request,
                SelectionSource::kCommandLine,
                std::nullopt } };
        }
        if (environment && !environment->empty())
        {
            auto request = ParseRequest(*environment);
            if (!request)
            {
                return Fail(
                    Diag::kInvalidVersionEnvironment,
                    fmt::format(
                        "{} is '{}', which is neither a version nor a selector",
                        kVersionEnvironment,
                        *environment));
            }
            return std::optional<Selection>{ Selection{
                *request,
                SelectionSource::kEnvironment,
                std::nullopt } };
        }
        return FindFileSelection(directory, user);
    }

    Result<bool>
    ParseAutoInstall(const std::optional<std::string> &value)
    {
        if (!value)
        {
            return true;
        }
        const std::string lower = ToLowerAscii(*value);
        if (lower == "1" || lower == "true")
        {
            return true;
        }
        if (lower == "0" || lower == "false")
        {
            return false;
        }
        return Fail(Diag::kInvalidAutoInstall,
                    fmt::format("TAZELISH_AUTO_INSTALL is '{}'; use 1, true, 0 "
                                "or false, or unset it",
                                *value));
    }

} // namespace Canonique::Tazelish
