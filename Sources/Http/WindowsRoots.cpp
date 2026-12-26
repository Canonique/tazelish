// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// Apart from Http.cpp because wincrypt.h and LibreSSL use the same names.

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "Canonique/Http/Http.hpp"

#ifndef NOMINMAX
#    define NOMINMAX // std::max below
#endif
// clang-format off: wincrypt.h needs what windows.h declares.
#include <windows.h>
#include <wincrypt.h>
// clang-format on

namespace Canonique::Tazelish
{
    namespace
    {
        /// Whether Windows lets this root vouch for a TLS server: its extended
        /// key usage, from the certificate and from the store's own settings.
        bool
        ServesTls(PCCERT_CONTEXT certificate)
        {
            const auto unrestricted = [] {
                return GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND);
            };
            DWORD size = 0;
            if (CertGetEnhancedKeyUsage(certificate, 0, nullptr, &size)
                == FALSE)
            {
                return unrestricted();
            }
            std::vector<unsigned char> buffer(
                std::max<std::size_t>(size, sizeof(CERT_ENHKEY_USAGE)));
            auto *usage = reinterpret_cast<CERT_ENHKEY_USAGE *>(buffer.data());
            if (CertGetEnhancedKeyUsage(certificate, 0, usage, &size) == FALSE)
            {
                return unrestricted();
            }
            if (usage->cUsageIdentifier == 0)
            {
                // Good for every use, or for none.
                return unrestricted();
            }
            for (DWORD i = 0; i < usage->cUsageIdentifier; ++i)
            {
                if (std::strcmp(usage->rgpszUsageIdentifier[i],
                                szOID_PKIX_KP_SERVER_AUTH)
                    == 0)
                {
                    return true;
                }
            }
            return false;
        }
    } // namespace

    std::vector<std::string>
    WindowsRootCertificates()
    {
        std::vector<std::string> certificates;
        const HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
        if (store == nullptr)
        {
            return certificates; // TrustRoots() reports that there are none.
        }
        // Each call frees the certificate of the one before.
        for (PCCERT_CONTEXT certificate
             = CertEnumCertificatesInStore(store, nullptr);
             certificate != nullptr;
             certificate = CertEnumCertificatesInStore(store, certificate))
        {
            if ((certificate->dwCertEncodingType & X509_ASN_ENCODING) != 0
                && ServesTls(certificate))
            {
                certificates.emplace_back(
                    reinterpret_cast<const char *>(certificate->pbCertEncoded),
                    certificate->cbCertEncoded);
            }
        }
        CertCloseStore(store, 0);
        return certificates;
    }
} // namespace Canonique::Tazelish
