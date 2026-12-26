// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <cstring>
#include <fmt/format.h>
#include <fstream>
#include <openssl/curve25519.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "Canonique/Crypto/Crypto.hpp"
#include "Canonique/Text/Text.hpp"
#include "mldsa_native.h"

namespace Canonique::Tazelish
{
    namespace
    {
        static_assert(kEd25519SignatureSize == ED25519_SIGNATURE_LENGTH);
        static_assert(sizeof(TrustAnchor::ed25519)
                      == ED25519_PUBLIC_KEY_LENGTH);
        static_assert(kMlDsa87SignatureSize == MLDSA87_BYTES);
        static_assert(sizeof(TrustAnchor::mldsa87) == MLDSA87_PUBLICKEYBYTES);

        const unsigned char *
        Bytes(std::string_view text)
        {
            return reinterpret_cast<const unsigned char *>(text.data());
        }

        /// True only on a definite success.
        bool
        VerifyEd25519(std::string_view message,
                      std::string_view signature,
                      const std::array<unsigned char, 32> &publicKey)
        {
            return signature.size() == kEd25519SignatureSize
                   && ED25519_verify(Bytes(message),
                                     message.size(),
                                     Bytes(signature),
                                     publicKey.data())
                          == 1;
        }

        /// Pure ML-DSA-87 (FIPS 204) with an empty context string. True only
        /// on a definite success.
        bool
        VerifyMlDsa87(std::string_view message,
                      std::string_view signature,
                      const std::array<unsigned char, 2592> &publicKey)
        {
            return signature.size() == kMlDsa87SignatureSize
                   && PQCP_MLDSA_NATIVE_MLDSA87_verify(Bytes(signature),
                                                       Bytes(message),
                                                       message.size(),
                                                       nullptr,
                                                       0,
                                                       publicKey.data())
                          == 0;
        }

        Error
        HashFailure(std::string_view what)
        {
            const char *reason = ERR_reason_error_string(ERR_get_error());
            return Error{ Diag::kCryptoFailure,
                          fmt::format("{}: {}",
                                      what,
                                      reason != nullptr ? reason
                                                        : "unknown error"),
                          {} };
        }
    } // namespace

    Status
    VerifyDualSignature(std::string_view message,
                        std::string_view signature,
                        const TrustAnchor &anchor)
    {
        if (signature.size() != kSignatureFileSize)
        {
            return Fail(
                Diag::kSignatureLength,
                fmt::format(
                    "the signature file has {} bytes; exactly {} are required",
                    signature.size(),
                    kSignatureFileSize));
        }
        // Check both signatures before deciding, so that neither result can
        // short-circuit the other.
        const bool ed25519
            = VerifyEd25519(message,
                            signature.substr(0, kEd25519SignatureSize),
                            anchor.ed25519);
        const bool mldsa87
            = VerifyMlDsa87(message,
                            signature.substr(kEd25519SignatureSize),
                            anchor.mldsa87);
        if (!ed25519)
        {
            return Fail(Diag::kEd25519Invalid,
                        "the Ed25519 signature is invalid");
        }
        if (!mldsa87)
        {
            return Fail(Diag::kMlDsa87Invalid,
                        "the ML-DSA-87 signature is invalid");
        }
        return {};
    }

    Result<TrustAnchor>
    AuthenticateRotation(const TrustAnchor &current,
                         std::string_view statement,
                         std::string_view signature)
    {
        TrustAnchor next;
        const std::size_t expected = kRotationStatementPrefix.size()
                                     + next.ed25519.size()
                                     + next.mldsa87.size();
        if (statement.size() != expected
            || !StartsWith(statement, kRotationStatementPrefix))
        {
            return Fail(Diag::kRotationUnauthenticated,
                        "the key rotation statement is malformed");
        }
        if (auto verified = VerifyDualSignature(statement, signature, current);
            !verified)
        {
            return Fail(Error{ Diag::kRotationUnauthenticated,
                               fmt::format("the key rotation statement is not "
                                           "signed by the trusted key pair: {}",
                                           verified.error().message),
                               {} });
        }
        const char *keys = statement.data() + kRotationStatementPrefix.size();
        std::memcpy(next.ed25519.data(), keys, next.ed25519.size());
        std::memcpy(next.mldsa87.data(),
                    keys + next.ed25519.size(),
                    next.mldsa87.size());
        return next;
    }

    Result<Sha256>
    Sha256::Create()
    {
        Sha256 hash;
        hash.state_ = EVP_MD_CTX_new();
        if (hash.state_ == nullptr
            || EVP_DigestInit_ex(static_cast<EVP_MD_CTX *>(hash.state_),
                                 EVP_sha256(),
                                 nullptr)
                   != 1)
        {
            return Fail(HashFailure("could not start SHA-256"));
        }
        return hash;
    }

    Sha256::Sha256(Sha256 &&other) noexcept
        : state_(other.state_)
    {
        other.state_ = nullptr;
    }

    Sha256 &
    Sha256::operator=(Sha256 &&other) noexcept
    {
        if (this != &other)
        {
            EVP_MD_CTX_free(static_cast<EVP_MD_CTX *>(state_));
            state_ = other.state_;
            other.state_ = nullptr;
        }
        return *this;
    }

    Sha256::~Sha256()
    {
        EVP_MD_CTX_free(static_cast<EVP_MD_CTX *>(state_));
    }

    Status
    Sha256::Update(const void *data, std::size_t size)
    {
        if (EVP_DigestUpdate(static_cast<EVP_MD_CTX *>(state_), data, size)
            != 1)
        {
            return Fail(HashFailure("SHA-256 failed"));
        }
        return {};
    }

    Result<std::string>
    Sha256::FinishHex()
    {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int size = 0;
        if (EVP_DigestFinal_ex(static_cast<EVP_MD_CTX *>(state_), digest, &size)
                != 1
            || size != 32)
        {
            return Fail(HashFailure("SHA-256 failed"));
        }
        return HexEncode(digest, size);
    }

    Result<std::string>
    Sha256Hex(std::string_view data)
    {
        auto hash = Sha256::Create();
        if (!hash)
        {
            return Fail(hash.error());
        }
        if (auto updated = hash->Update(data.data(), data.size()); !updated)
        {
            return Fail(updated.error());
        }
        return hash->FinishHex();
    }

    Result<FileDigest>
    DigestFile(const fs::path &path)
    {
        std::ifstream file(path, std::ios::binary);
        if (!file)
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not open {}", PathText(path)));
        }
        auto hash = Sha256::Create();
        if (!hash)
        {
            return Fail(hash.error());
        }
        FileDigest digest;
        char buffer[1U << 16U];
        while (file)
        {
            file.read(buffer, sizeof buffer);
            const auto count = static_cast<std::size_t>(file.gcount());
            if (count > 0)
            {
                if (auto updated = hash->Update(buffer, count); !updated)
                {
                    return Fail(updated.error());
                }
                digest.size += count;
            }
        }
        if (file.bad())
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not read {}", PathText(path)));
        }
        auto hex = hash->FinishHex();
        if (!hex)
        {
            return Fail(hex.error());
        }
        digest.sha256 = *hex;
        return digest;
    }

} // namespace Canonique::Tazelish
