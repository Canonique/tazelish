// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <string>

#include "Canonique/Crypto/Crypto.hpp"
#include "Canonique/Embed/Embedded.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"
#include "Tests/Support/Keys.hpp"

namespace Canonique::Tazelish
{
    extern const EmbeddedFile kSignatureFixture[];
} // namespace Canonique::Tazelish

namespace Tazelish = Canonique::Tazelish;
using Canonique::Tazelish::Testing::AnchorOf;
using Canonique::Tazelish::Testing::DualSign;
using Canonique::Tazelish::Testing::kAttacker;
using Canonique::Tazelish::Testing::kPrimary;
using Canonique::Tazelish::Testing::kRotated;
using Canonique::Tazelish::Testing::SignEd25519;
using Canonique::Tazelish::Testing::SignMlDsa87;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;

namespace
{
    const std::string kMessage = "{\"sequence\": 7}\n";

    std::string
    Rotation(const Tazelish::TrustAnchor &next)
    {
        std::string statement(Tazelish::kRotationStatementPrefix);
        statement.append(next.ed25519.begin(), next.ed25519.end());
        statement.append(next.mldsa87.begin(), next.mldsa87.end());
        return statement;
    }
} // namespace

TEST_CASE("a signature by both trusted keys verifies", "[crypto]")
{
    const std::string signature = DualSign(kPrimary, kMessage);
    REQUIRE(signature.size() == Tazelish::kSignatureFileSize);
    REQUIRE_OK(
        Tazelish::VerifyDualSignature(kMessage, signature, AnchorOf(kPrimary)));
}

TEST_CASE("the attacker's signatures are rejected", "[crypto]")
{
    REQUIRE_FAILS(Tazelish::VerifyDualSignature(kMessage,
                                                DualSign(kAttacker, kMessage),
                                                AnchorOf(kPrimary)),
                  Diag::kEd25519Invalid);
}

TEST_CASE("one valid signature is never enough", "[crypto]")
{
    const auto anchor = AnchorOf(kPrimary);

    // Only Ed25519 is genuine.
    REQUIRE_FAILS(
        Tazelish::VerifyDualSignature(kMessage,
                                      SignEd25519(kPrimary, kMessage)
                                          + SignMlDsa87(kAttacker, kMessage),
                                      anchor),
        Diag::kMlDsa87Invalid);
    // Only ML-DSA-87 is genuine.
    REQUIRE_FAILS(
        Tazelish::VerifyDualSignature(kMessage,
                                      SignEd25519(kAttacker, kMessage)
                                          + SignMlDsa87(kPrimary, kMessage),
                                      anchor),
        Diag::kEd25519Invalid);
    // A genuine half padded to the full length.
    REQUIRE_FAILS(Tazelish::VerifyDualSignature(
                      kMessage,
                      SignEd25519(kPrimary, kMessage)
                          + std::string(Tazelish::kMlDsa87SignatureSize, '\0'),
                      anchor),
                  Diag::kMlDsa87Invalid);
    REQUIRE_FAILS(Tazelish::VerifyDualSignature(
                      kMessage,
                      std::string(Tazelish::kEd25519SignatureSize, '\0')
                          + SignMlDsa87(kPrimary, kMessage),
                      anchor),
                  Diag::kEd25519Invalid);
}

TEST_CASE("a signature file of another length is rejected", "[crypto]")
{
    const auto anchor = AnchorOf(kPrimary);
    const std::string signature = DualSign(kPrimary, kMessage);
    for (const std::string &other : { std::string(),
                                      SignEd25519(kPrimary, kMessage),
                                      SignMlDsa87(kPrimary, kMessage),
                                      signature.substr(0, signature.size() - 1),
                                      signature + '\0',
                                      signature + signature })
    {
        INFO(other.size());
        REQUIRE_FAILS(Tazelish::VerifyDualSignature(kMessage, other, anchor),
                      Diag::kSignatureLength);
    }
}

TEST_CASE("the signature covers every byte of the message", "[crypto]")
{
    const std::string signature = DualSign(kPrimary, kMessage);
    const auto anchor = AnchorOf(kPrimary);
    for (const std::string &altered : { std::string("{\"sequence\": 8}\n"),
                                        kMessage + " ",
                                        kMessage.substr(0, kMessage.size() - 1),
                                        std::string() })
    {
        CHECK_FALSE(static_cast<bool>(
            Tazelish::VerifyDualSignature(altered, signature, anchor)));
    }
}

TEST_CASE("one flipped bit is enough to reject, for both algorithms",
          "[crypto]")
{
    const auto anchor = AnchorOf(kPrimary);
    const std::string ed25519 = SignEd25519(kPrimary, kMessage);
    const std::string mldsa87 = SignMlDsa87(kPrimary, kMessage);
    REQUIRE_OK(
        Tazelish::VerifyDualSignature(kMessage, ed25519 + mldsa87, anchor));
    const auto flipped = [](std::string bytes, std::size_t index) {
        bytes[index]
            = static_cast<char>(static_cast<unsigned char>(bytes[index]) ^ 1U);
        return bytes;
    };

    // In the message: each algorithm is given the other's genuine signature of
    // the altered message, so that it alone has to notice.
    const std::string message = flipped(kMessage, 3);
    REQUIRE_FAILS(
        Tazelish::VerifyDualSignature(message,
                                      ed25519 + SignMlDsa87(kPrimary, message),
                                      anchor),
        Diag::kEd25519Invalid);
    REQUIRE_FAILS(
        Tazelish::VerifyDualSignature(message,
                                      SignEd25519(kPrimary, message) + mldsa87,
                                      anchor),
        Diag::kMlDsa87Invalid);

    // In a signature: the first, a middle and the last byte.
    for (const std::size_t index :
         { std::size_t{ 0 }, ed25519.size() / 2, ed25519.size() - 1 })
    {
        INFO(index);
        REQUIRE_FAILS(
            Tazelish::VerifyDualSignature(kMessage,
                                          flipped(ed25519, index) + mldsa87,
                                          anchor),
            Diag::kEd25519Invalid);
    }
    // The commitment hash, the response and the hint.
    for (const std::size_t index :
         { std::size_t{ 0 }, mldsa87.size() / 2, mldsa87.size() - 1 })
    {
        INFO(index);
        REQUIRE_FAILS(
            Tazelish::VerifyDualSignature(kMessage,
                                          ed25519 + flipped(mldsa87, index),
                                          anchor),
            Diag::kMlDsa87Invalid);
    }

    // In a public key.
    for (const std::size_t index : { 0U, 16U, 31U })
    {
        INFO(index);
        auto altered = anchor;
        altered.ed25519[index]
            = static_cast<unsigned char>(altered.ed25519[index] ^ 0x01U);
        REQUIRE_FAILS(
            Tazelish::VerifyDualSignature(kMessage, ed25519 + mldsa87, altered),
            Diag::kEd25519Invalid);
    }
    for (const std::size_t index : { 0U, 1296U, 2591U })
    {
        INFO(index);
        auto altered = anchor;
        altered.mldsa87[index]
            = static_cast<unsigned char>(altered.mldsa87[index] ^ 0x01U);
        REQUIRE_FAILS(
            Tazelish::VerifyDualSignature(kMessage, ed25519 + mldsa87, altered),
            Diag::kMlDsa87Invalid);
    }
}

TEST_CASE("a signature made before LibreSSL still verifies", "[crypto]")
{
    // What an earlier Tazelish accepted, this one accepts.
    const std::string message(Tazelish::kSignatureFixture[0].View());
    const std::string signature(Tazelish::kSignatureFixture[1].View());
    REQUIRE_OK(
        Tazelish::VerifyDualSignature(message, signature, AnchorOf(kPrimary)));
    // Ed25519 is deterministic: the test signer must arrive at the same bytes.
    CHECK(SignEd25519(kPrimary, message)
          == signature.substr(0, Tazelish::kEd25519SignatureSize));
}

TEST_CASE("a key rotation needs a statement signed by the current keys",
          "[crypto]")
{
    const auto current = AnchorOf(kPrimary);
    const auto next = AnchorOf(kRotated);
    const std::string statement = Rotation(next);

    auto accepted
        = Tazelish::AuthenticateRotation(current,
                                         statement,
                                         DualSign(kPrimary, statement));
    REQUIRE_OK(accepted);
    CHECK(accepted->ed25519 == next.ed25519);
    CHECK(accepted->mldsa87 == next.mldsa87);

    // The new key cannot vouch for itself, and neither can a stranger.
    CHECK_FALSE(static_cast<bool>(
        Tazelish::AuthenticateRotation(current,
                                       statement,
                                       DualSign(kRotated, statement))));
    CHECK_FALSE(static_cast<bool>(
        Tazelish::AuthenticateRotation(current,
                                       Rotation(AnchorOf(kAttacker)),
                                       DualSign(kAttacker, statement))));
    CHECK_FALSE(static_cast<bool>(Tazelish::AuthenticateRotation(
        current,
        statement,
        SignEd25519(kPrimary, statement) + SignMlDsa87(kAttacker, statement))));

    // A signed statement without the purpose prefix, or of another length, is
    // not a rotation.
    const std::string bare
        = statement.substr(Tazelish::kRotationStatementPrefix.size());
    REQUIRE_FAILS(
        Tazelish::AuthenticateRotation(current, bare, DualSign(kPrimary, bare)),
        Diag::kRotationUnauthenticated);
    // A public key one byte short.
    const std::string shorter = statement.substr(0, statement.size() - 1);
    REQUIRE_FAILS(Tazelish::AuthenticateRotation(current,
                                                 shorter,
                                                 DualSign(kPrimary, shorter)),
                  Diag::kRotationUnauthenticated);
    const std::string longer = statement + "x";
    REQUIRE_FAILS(Tazelish::AuthenticateRotation(current,
                                                 longer,
                                                 DualSign(kPrimary, longer)),
                  Diag::kRotationUnauthenticated);
}

TEST_CASE("SHA-256 of bytes and files", "[crypto]")
{
    const std::string abc
        = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    auto digest = Tazelish::Sha256Hex("abc");
    REQUIRE_OK(digest);
    CHECK(*digest == abc);

    const TempDirectory directory;
    WriteText(directory / "file", "abc");
    auto file = Tazelish::DigestFile(directory / "file");
    REQUIRE_OK(file);
    CHECK(file->sha256 == abc);
    CHECK(file->size == 3);
    CHECK_FALSE(static_cast<bool>(Tazelish::DigestFile(directory / "absent")));
}
