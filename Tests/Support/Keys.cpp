// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <cstdlib>
#include <gnutls/abstract.h>
#include <gnutls/gnutls.h>

#include "Canonique/Embed/Embedded.hpp"
#include "Tests/Support/Check.hpp"
#include "Tests/Support/Keys.hpp"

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

        std::string
        Sign(std::string_view pem,
             gnutls_sign_algorithm_t algorithm,
             std::string_view message)
        {
            gnutls_privkey_t key = nullptr;
            Check(gnutls_privkey_init(&key) == 0, "gnutls_privkey_init");
            const gnutls_datum_t encoded{ reinterpret_cast<unsigned char *>(
                                              const_cast<char *>(pem.data())),
                                          static_cast<unsigned>(pem.size()) };
            Check(gnutls_privkey_import_x509_raw(key,
                                                 &encoded,
                                                 GNUTLS_X509_FMT_PEM,
                                                 nullptr,
                                                 0)
                      == 0,
                  "could not read a test private key");
            const gnutls_datum_t data{ reinterpret_cast<unsigned char *>(
                                           const_cast<char *>(message.data())),
                                       static_cast<unsigned>(message.size()) };
            gnutls_datum_t signature{ nullptr, 0 };
            Check(
                gnutls_privkey_sign_data2(key, algorithm, 0, &data, &signature)
                    == 0,
                "could not sign with a test key");
            std::string result(reinterpret_cast<const char *>(signature.data),
                               signature.size);
            gnutls_free(signature.data);
            gnutls_privkey_deinit(key);
            return result;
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
        return Sign(KeyFile(keySet, "-ed25519.pem"),
                    GNUTLS_SIGN_EDDSA_ED25519,
                    message);
    }

    std::string
    SignMlDsa87(std::string_view keySet, std::string_view message)
    {
        return Sign(KeyFile(keySet, "-mldsa87.pem"),
                    GNUTLS_SIGN_MLDSA87,
                    message);
    }

    std::string
    DualSign(std::string_view keySet, std::string_view message)
    {
        return SignEd25519(keySet, message) + SignMlDsa87(keySet, message);
    }

} // namespace Canonique::Tazelish::Testing
