// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <string>
#include <string_view>

#include "Canonique/Crypto/Crypto.hpp"

namespace Canonique::Tazelish::Testing
{
    /// The test key pairs: "primary" is the one the testing configuration
    /// trusts, "rotated" its successor and "attacker" a key pair nobody trusts.
    inline constexpr std::string_view kPrimary = "primary";
    inline constexpr std::string_view kRotated = "rotated";
    inline constexpr std::string_view kAttacker = "attacker";

    TrustAnchor
    AnchorOf(std::string_view keySet);
    std::string
    SignEd25519(std::string_view keySet, std::string_view message);
    std::string
    SignMlDsa87(std::string_view keySet, std::string_view message);
    /// A `.sig` file: both signatures in the fixed layout.
    std::string
    DualSign(std::string_view keySet, std::string_view message);

} // namespace Canonique::Tazelish::Testing
