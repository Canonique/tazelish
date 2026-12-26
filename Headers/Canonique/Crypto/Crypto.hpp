// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish
{
    /// One trust anchor: the Ed25519 and ML-DSA-87 public keys of one key pair,
    /// rotated together (Architecture.md §13.1).
    struct TrustAnchor
    {
        std::array<unsigned char, 32> ed25519{};
        std::array<unsigned char, 2592> mldsa87{};
    };

    inline constexpr std::size_t kEd25519SignatureSize = 64;
    inline constexpr std::size_t kMlDsa87SignatureSize = 4627;
    /// The fixed `.sig` layout: Ed25519 signature, then ML-DSA-87 signature, no
    /// header (Architecture.md §13.1).
    inline constexpr std::size_t kSignatureFileSize
        = kEd25519SignatureSize + kMlDsa87SignatureSize;

    /// Verifies both signatures of `.sig` over the exact bytes of `message`
    /// with the anchor's keys. Both must be valid: a wrong length is E4001, an
    /// invalid Ed25519 signature E4002, an invalid ML-DSA-87 signature E4003.
    /// Both signatures are always checked; there is no single-algorithm path.
    Status
    VerifyDualSignature(std::string_view message,
                        std::string_view signature,
                        const TrustAnchor &anchor);

    /// The domain-separation prefix of a key rotation statement.
    inline constexpr std::string_view kRotationStatementPrefix
        = "tazelish key rotation v1\n";

    /// Authenticates a replacement trust anchor (Architecture.md §13.1, key
    /// rotation). The statement is kRotationStatementPrefix followed by the new
    /// 32-byte Ed25519 and 2592-byte ML-DSA-87 public keys; `signature` is a
    /// 4691-byte dual signature over the statement by the currently trusted
    /// anchor. A key is never accepted only because it was downloaded.
    Result<TrustAnchor>
    AuthenticateRotation(const TrustAnchor &current,
                         std::string_view statement,
                         std::string_view signature);

    /// The lowercase hexadecimal SHA-256 of bytes.
    Result<std::string>
    Sha256Hex(std::string_view data);

    /// Incremental SHA-256.
    class Sha256
    {
    public:
        static Result<Sha256>
        Create();
        Sha256(Sha256 &&other) noexcept;
        Sha256 &
        operator=(Sha256 &&other) noexcept;
        Sha256(const Sha256 &) = delete;
        Sha256 &
        operator=(const Sha256 &) = delete;
        ~Sha256();

        Status
        Update(const void *data, std::size_t size);
        /// Finishes and returns the lowercase hexadecimal digest.
        Result<std::string>
        FinishHex();

    private:
        Sha256() = default;
        void *state_ = nullptr;
    };

    /// The SHA-256 and size of a file.
    struct FileDigest
    {
        std::string sha256;
        std::uint64_t size = 0;
    };
    Result<FileDigest>
    DigestFile(const fs::path &path);

} // namespace Canonique::Tazelish
