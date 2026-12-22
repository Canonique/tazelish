// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Paths/Paths.hpp"
#include "Canonique/Version/Version.hpp"

namespace Canonique::Tazelish
{
    /// The project selection file of `tazelish use`.
    inline constexpr std::string_view kSelectionFileName = "tazelish.txt";
    /// The environment variable of precedence step 2.
    inline constexpr const char *kVersionEnvironment = "TAZELISH_TAZEL_VERSION";

    /// Where the effective selection came from (Architecture.md §6.2).
    enum class SelectionSource : std::uint8_t
    {
        kCommandLine,
        kEnvironment,
        kDirectoryFile,
        kUserConfig,
    };

    std::string_view
    SelectionSourceName(SelectionSource source);

    struct Selection
    {
        VersionRequest request;
        SelectionSource source = SelectionSource::kUserConfig;
        /// The file, for the two file sources.
        std::optional<fs::path> file;
    };

    /// Reads a file holding one version or selector. std::nullopt when nothing
    /// exists at the path; E1004 when it cannot be read and E1003 when its
    /// content is not one version or selector.
    Result<std::optional<VersionRequest>>
    ReadSelectionFile(const fs::path &path);

    /// Precedence steps 3 to 5: tazelish.txt in `directory` and its parents,
    /// then the user's config.txt.
    Result<std::optional<Selection>>
    FindFileSelection(const fs::path &directory, const ScopePaths &user);

    /// Precedence steps 1 to 5. `commandLine` is the text after the '+',
    /// `environment` the value of TAZELISH_TAZEL_VERSION. An invalid present
    /// source is an error and never falls through.
    Result<std::optional<Selection>>
    FindSelection(const std::optional<std::string> &commandLine,
                  const std::optional<std::string> &environment,
                  const fs::path &directory,
                  const ScopePaths &user);

    /// TAZELISH_AUTO_INSTALL: unset, 1 or true enable it, 0 or false disable it
    /// (case-insensitive); anything else is E1007.
    Result<bool>
    ParseAutoInstall(const std::optional<std::string> &value);

} // namespace Canonique::Tazelish
