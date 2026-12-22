// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <string>

namespace Canonique::Tazelish::Testing
{
    /// Stops the test process: a broken fixture is not a test result.
    [[noreturn]] void
    Die(const std::string &message);
    void
    Check(bool condition, const std::string &message);

} // namespace Canonique::Tazelish::Testing
