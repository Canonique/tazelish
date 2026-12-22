// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <Progmasoft/Catch3/All.hpp>

#include "Canonique/Error/Error.hpp"

/// Fails the test with the diagnostic's message when a Result or Status holds
/// an error.
#define REQUIRE_OK(expression)                                                 \
    do                                                                         \
    {                                                                          \
        auto &&outcome_ = (expression);                                        \
        if (!outcome_)                                                         \
        {                                                                      \
            FAIL(outcome_.error().message);                                    \
        }                                                                      \
    } while (false)

/// Requires a failure with exactly this diagnostic.
#define REQUIRE_FAILS(expression, diag)                                        \
    do                                                                         \
    {                                                                          \
        auto &&outcome_ = (expression);                                        \
        REQUIRE_FALSE(static_cast<bool>(outcome_));                            \
        INFO(outcome_.error().message);                                        \
        CHECK(static_cast<int>(outcome_.error().code)                          \
              == static_cast<int>(diag));                                      \
    } while (false)
