// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include "Canonique/Cli/Help.hpp"

namespace Canonique::Tazelish
{
    /// The `self` commands. Two libraries define this function, and the build
    /// picks one with `--//:self` (Architecture.md §9): `self_commands`
    /// registers them, `no_self_commands` registers nothing, so that a packaged
    /// Tazelish holds no self-management code.
    SelfCommands
    RegisterSelfCommands();

} // namespace Canonique::Tazelish
