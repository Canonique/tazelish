// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The ML-DSA-87 verifier that production links, against NIST's vectors.

#include <Progmasoft/Catch3/All.hpp>
#include <map>
#include <string>
#include <vector>

#include "Canonique/Embed/Embedded.hpp"
#include "mldsa_native.h"

namespace Canonique::Tazelish
{
    extern const EmbeddedFile kAcvpVectors[];
} // namespace Canonique::Tazelish

namespace
{
    using Block = std::map<std::string, std::string>;

    std::vector<Block>
    Blocks(std::string_view text)
    {
        std::vector<Block> blocks(1);
        while (!text.empty())
        {
            const auto end = text.find('\n');
            const std::string_view line = text.substr(0, end);
            text.remove_prefix(end == std::string_view::npos ? text.size()
                                                             : end + 1);
            const auto equals = line.find('=');
            if (line.empty() && !blocks.back().empty())
            {
                blocks.emplace_back();
            }
            else if (equals != std::string_view::npos && line.front() != '#')
            {
                blocks.back().emplace(line.substr(0, equals),
                                      line.substr(equals + 1));
            }
        }
        if (blocks.back().empty())
        {
            blocks.pop_back();
        }
        return blocks;
    }

    std::vector<std::uint8_t>
    Unhex(const std::string &hex)
    {
        REQUIRE(hex.size() % 2 == 0);
        const auto value = [](char digit) {
            return digit <= '9' ? digit - '0' : digit - 'A' + 10;
        };
        std::vector<std::uint8_t> bytes;
        bytes.reserve(hex.size() / 2);
        for (std::size_t i = 0; i < hex.size(); i += 2)
        {
            bytes.push_back(static_cast<std::uint8_t>(value(hex[i]) * 16
                                                      + value(hex[i + 1])));
        }
        return bytes;
    }
} // namespace

TEST_CASE("NIST's ML-DSA-87 verification vectors", "[crypto][acvp]")
{
    const auto blocks = Blocks(Canonique::Tazelish::kAcvpVectors[0].View());
    REQUIRE(blocks.size() == 6);
    int passing = 0;
    for (const Block &block : blocks)
    {
        INFO("tcId " << block.at("tcId") << ": " << block.at("reason"));
        const auto publicKey = Unhex(block.at("pk"));
        const auto message = Unhex(block.at("message"));
        const auto context = Unhex(block.at("context"));
        const auto signature = Unhex(block.at("signature"));
        REQUIRE(publicKey.size() == MLDSA87_PUBLICKEYBYTES);
        REQUIRE(signature.size() == MLDSA87_BYTES);

        const bool verified = PQCP_MLDSA_NATIVE_MLDSA87_verify(signature.data(),
                                                               message.data(),
                                                               message.size(),
                                                               context.data(),
                                                               context.size(),
                                                               publicKey.data())
                              == 0;
        const bool expected = block.at("testPassed") == "true";
        CHECK(verified == expected);
        if (expected)
        {
            ++passing;
            // The context is part of what was signed.
            REQUIRE_FALSE(context.empty());
            CHECK(PQCP_MLDSA_NATIVE_MLDSA87_verify(signature.data(),
                                                   message.data(),
                                                   message.size(),
                                                   nullptr,
                                                   0,
                                                   publicKey.data())
                  != 0);
        }
    }
    CHECK(passing == 1);
}
