// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "Canonique/Cli/CommandLine.hpp"
#include "Canonique/Cli/Help.hpp"
#include "Canonique/Error/Error.hpp"

namespace Canonique::Tazelish
{
    /// The subjects of `tazelish doc`: "cli" and the pages of docs/.
    std::vector<std::string_view>
    DocSubjects();

    /// The Markdown of `tazelish doc`, with relative links rewritten to
    /// commands. E0011 with a suggestion otherwise.
    Result<std::string>
    RenderDoc(const std::vector<CommandHelp> &commands,
              const std::vector<std::string> &subject,
              Detail detail);

    /// The licenses of Tazelish and of the libraries it ships with.
    std::string
    RenderLicenses(LicenseFormat format);

} // namespace Canonique::Tazelish
