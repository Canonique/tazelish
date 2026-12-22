// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The command words and help of `self` exist; the operations themselves are not
// implemented yet and fail closed.

#include "Canonique/Self/Self.hpp"

namespace Canonique::Tazelish
{
    SelfCommands
    RegisterSelfCommands()
    {
        SelfCommands commands;
        commands.help = {
            { "self update",
              "",
              "Update Tazelish itself (not available yet).",
              "Will update Tazelish from its signed release index. This "
              "release reports E8002." },
            { "self remove",
              "",
              "Remove Tazelish (not available yet).",
              "Will remove Tazelish and the Tazel versions it installed, "
              "keeping settings and downloads. This release "
              "reports E8002." },
            { "self purge",
              "",
              "Remove Tazelish and its state (not available yet).",
              "Will remove Tazelish and its state in the scope. This release "
              "reports E8002." },
        };
        commands.run = [](SelfAction) -> Status {
            return Fail(Diag::kSelfUpdateUnsupported,
                        "self-management is not implemented in this release; "
                        "nothing was changed");
        };
        return commands;
    }

} // namespace Canonique::Tazelish
