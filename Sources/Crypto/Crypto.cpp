// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <cstring>
#include <fmt/format.h>
#include <fstream>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>

#include "Canonique/Crypto/Crypto.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        gnutls_datum_t
        Datum(const void *data, std::size_t size)
        {
            return gnutls_datum_t{ static_cast<unsigned char *>(
                                       const_cast<void *>(data)),
                                   static_cast<unsigned int>(size) };
        }

        /// The DER of a SubjectPublicKeyInfo of ML-DSA-87 (RFC 9881,
        /// 2.16.840.1.101.3.4.3.19) up to the 2592 bytes of the raw key.
        constexpr std::string_view kMlDsa87KeyInfoPrefix{
            "\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04"
            "\x03\x13\x03\x82\x0a\x21\x00",
            22
        };

        struct PublicKey
        {
            gnutls_pubkey_t key = nullptr;
            PublicKey()
            {
                gnutls_pubkey_init(&key);
            }
            ~PublicKey()
            {
                if (key != nullptr)
                {
                    gnutls_pubkey_deinit(key);
                }
            }
            PublicKey(const PublicKey &) = delete;
            PublicKey &
            operator=(const PublicKey &) = delete;
        };

        /// Verifies one signature; returns true only on a definite success.
        Result<bool>
        VerifyEd25519(std::string_view message,
                      std::string_view signature,
                      const std::array<unsigned char, 32> &publicKey)
        {
            PublicKey key;
            const gnutls_datum_t x = Datum(publicKey.data(), publicKey.size());
            int result = gnutls_pubkey_import_ecc_raw(key.key,
                                                      GNUTLS_ECC_CURVE_ED25519,
                                                      &x,
                                                      nullptr);
            if (result < 0)
            {
                return Fail(Diag::kCryptoFailure,
                            fmt::format("could not import the Ed25519 key: {}",
                                        gnutls_strerror(result)));
            }
            const gnutls_datum_t data = Datum(message.data(), message.size());
            const gnutls_datum_t sig
                = Datum(signature.data(), signature.size());
            result = gnutls_pubkey_verify_data2(key.key,
                                                GNUTLS_SIGN_EDDSA_ED25519,
                                                0,
                                                &data,
                                                &sig);
            return result >= 0;
        }

        Result<bool>
        VerifyMlDsa87(std::string_view message,
                      std::string_view signature,
                      const std::array<unsigned char, 2592> &publicKey)
        {
            // gnutls_pubkey_import_mldsa_raw is newer than the GnuTLS of
            // Ubuntu 26.04 (3.8.12), so the raw key goes in as what every
            // version with ML-DSA reads.
            std::string info(kMlDsa87KeyInfoPrefix);
            info.append(publicKey.begin(), publicKey.end());
            PublicKey key;
            const gnutls_datum_t der = Datum(info.data(), info.size());
            int result
                = gnutls_pubkey_import(key.key, &der, GNUTLS_X509_FMT_DER);
            if (result < 0)
            {
                return Fail(
                    Diag::kCryptoFailure,
                    fmt::format("could not import the ML-DSA-87 key: {}",
                                gnutls_strerror(result)));
            }
            const gnutls_datum_t data = Datum(message.data(), message.size());
            const gnutls_datum_t sig
                = Datum(signature.data(), signature.size());
            // Pure ML-DSA (FIPS 204) with an empty context string, GnuTLS's
            // default for GNUTLS_SIGN_MLDSA87.
            result = gnutls_pubkey_verify_data2(key.key,
                                                GNUTLS_SIGN_MLDSA87,
                                                0,
                                                &data,
                                                &sig);
            return result >= 0;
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
        const auto ed25519
            = VerifyEd25519(message,
                            signature.substr(0, kEd25519SignatureSize),
                            anchor.ed25519);
        const auto mldsa87
            = VerifyMlDsa87(message,
                            signature.substr(kEd25519SignatureSize),
                            anchor.mldsa87);
        if (!ed25519)
        {
            return Fail(ed25519.error());
        }
        if (!mldsa87)
        {
            return Fail(mldsa87.error());
        }
        if (!*ed25519)
        {
            return Fail(Diag::kEd25519Invalid,
                        "the Ed25519 signature is invalid");
        }
        if (!*mldsa87)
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
        gnutls_hash_hd_t handle = nullptr;
        const int result = gnutls_hash_init(&handle, GNUTLS_DIG_SHA256);
        if (result < 0)
        {
            return Fail(Diag::kCryptoFailure,
                        fmt::format("could not start SHA-256: {}",
                                    gnutls_strerror(result)));
        }
        Sha256 hash;
        hash.state_ = handle;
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
            if (state_ != nullptr)
            {
                gnutls_hash_deinit(static_cast<gnutls_hash_hd_t>(state_),
                                   nullptr);
            }
            state_ = other.state_;
            other.state_ = nullptr;
        }
        return *this;
    }

    Sha256::~Sha256()
    {
        if (state_ != nullptr)
        {
            gnutls_hash_deinit(static_cast<gnutls_hash_hd_t>(state_), nullptr);
        }
    }

    Status
    Sha256::Update(const void *data, std::size_t size)
    {
        const int result
            = gnutls_hash(static_cast<gnutls_hash_hd_t>(state_), data, size);
        if (result < 0)
        {
            return Fail(
                Diag::kCryptoFailure,
                fmt::format("SHA-256 failed: {}", gnutls_strerror(result)));
        }
        return {};
    }

    std::string
    Sha256::FinishHex()
    {
        unsigned char digest[32];
        gnutls_hash_output(static_cast<gnutls_hash_hd_t>(state_), digest);
        return HexEncode(digest, sizeof digest);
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
                        fmt::format("could not open {}", path.string()));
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
                        fmt::format("could not read {}", path.string()));
        }
        digest.sha256 = hash->FinishHex();
        return digest;
    }

} // namespace Canonique::Tazelish
