// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <array>
#include <cstdlib>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "Canonique/Embed/Embedded.hpp"
#include "Tests/Support/Check.hpp"
#include "Tests/Support/Keys.hpp"
#include "mldsa_native.h"

namespace Canonique::Tazelish
{
    extern const EmbeddedFile kTestKeys[];
    extern const std::size_t kTestKeysCount;
} // namespace Canonique::Tazelish

namespace Canonique::Tazelish::Testing
{
    namespace
    {
        std::string_view
        KeyFile(std::string_view keySet, std::string_view suffix)
        {
            const std::string name = std::string(keySet) + std::string(suffix);
            for (std::size_t i = 0; i < kTestKeysCount; ++i)
            {
                if (kTestKeys[i].name == name)
                {
                    return kTestKeys[i].View();
                }
            }
            Die("unknown test key " + name);
        }

        const unsigned char *
        Bytes(std::string_view text)
        {
            return reinterpret_cast<const unsigned char *>(text.data());
        }

        /// The DER of the PKCS #8 structure in a PEM file.
        std::string
        DerOf(std::string_view pem)
        {
            BIO *input
                = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
            char *name = nullptr;
            char *header = nullptr;
            unsigned char *data = nullptr;
            long size = 0;
            Check(input != nullptr
                      && PEM_read_bio(input, &name, &header, &data, &size) == 1,
                  "could not read a test private key");
            std::string der(reinterpret_cast<const char *>(data),
                            static_cast<std::size_t>(size));
            std::free(name);
            std::free(header);
            std::free(data);
            BIO_free(input);
            return der;
        }

        /// The expanded private key in the "both" form of RFC 9881: seed and
        /// key, after fixed DER headers.
        std::string
        MlDsa87PrivateKey(std::string_view pem)
        {
            const std::string der = DerOf(pem);
            constexpr std::size_t kSeedHeader = 28;
            constexpr std::size_t kKeyHeader = kSeedHeader + 2 + 32;
            constexpr std::size_t kKey = kKeyHeader + 4;
            Check(der.size() == kKey + MLDSA87_SECRETKEYBYTES
                      && der.compare(kSeedHeader, 2, "\x04\x20", 2) == 0
                      && der.compare(kKeyHeader, 4, "\x04\x82\x13\x20", 4) == 0,
                  "an ML-DSA-87 test key of an unexpected form");
            return der.substr(kKey);
        }
    } // namespace

    TrustAnchor
    AnchorOf(std::string_view keySet)
    {
        TrustAnchor anchor;
        const std::string_view ed = KeyFile(keySet, "-ed25519.pub");
        const std::string_view ml = KeyFile(keySet, "-mldsa87.pub");
        Check(ed.size() == anchor.ed25519.size()
                  && ml.size() == anchor.mldsa87.size(),
              "test public key sizes");
        std::copy(ed.begin(), ed.end(), anchor.ed25519.begin());
        std::copy(ml.begin(), ml.end(), anchor.mldsa87.begin());
        return anchor;
    }

    std::string
    SignEd25519(std::string_view keySet, std::string_view message)
    {
        const std::string_view pem = KeyFile(keySet, "-ed25519.pem");
        BIO *input = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        Check(input != nullptr, "BIO_new_mem_buf");
        EVP_PKEY *key
            = PEM_read_bio_PrivateKey(input, nullptr, nullptr, nullptr);
        EVP_MD_CTX *context = EVP_MD_CTX_new();
        std::array<unsigned char, kEd25519SignatureSize> signature{};
        std::size_t size = signature.size();
        Check(key != nullptr && context != nullptr
                  && EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key)
                         == 1
                  && EVP_DigestSign(context,
                                    signature.data(),
                                    &size,
                                    Bytes(message),
                                    message.size())
                         == 1
                  && size == signature.size(),
              "could not sign with a test key");
        EVP_MD_CTX_free(context);
        EVP_PKEY_free(key);
        BIO_free(input);
        return std::string(reinterpret_cast<const char *>(signature.data()),
                           size);
    }

    std::string
    SignMlDsa87(std::string_view keySet, std::string_view message)
    {
        const std::string key
            = MlDsa87PrivateKey(KeyFile(keySet, "-mldsa87.pem"));
        // M' of pure ML-DSA with an empty context (FIPS 204, Algorithm 2), and
        // the deterministic variant, so that a test signs the same each time.
        const std::array<unsigned char, 2> prefix{ 0, 0 };
        const std::array<unsigned char, MLDSA_RNDBYTES> randomness{};
        std::array<unsigned char, MLDSA87_BYTES> signature{};
        Check(tazelish_test_mldsa87_signature_internal(signature.data(),
                                                       Bytes(message),
                                                       message.size(),
                                                       prefix.data(),
                                                       prefix.size(),
                                                       randomness.data(),
                                                       Bytes(key),
                                                       0)
                  == 0,
              "could not sign with a test key");
        return std::string(reinterpret_cast<const char *>(signature.data()),
                           signature.size());
    }

    std::string
    DualSign(std::string_view keySet, std::string_view message)
    {
        return SignEd25519(keySet, message) + SignMlDsa87(keySet, message);
    }

} // namespace Canonique::Tazelish::Testing
