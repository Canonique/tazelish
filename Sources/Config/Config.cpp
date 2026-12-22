// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include "Canonique/Config/Config.hpp"

namespace Canonique::Tazelish
{
    Config
    ProductionConfig()
    {
        Config config;
        config.storageBaseUrl = "https://storage.canoniqueapis.com/";
        config.authorizedHosts = { "storage.canoniqueapis.com" };
        // The production Ed25519 and ML-DSA-87 key pair has not been generated
        // yet; its private keys will be created and kept offline
        // (Architecture.md §13.1). Until the public keys are embedded here, the
        // executable verifies nothing and therefore downloads nothing: every
        // metadata check fails closed with E4004.
        config.trustAnchor = std::nullopt;
        return config;
    }

    Result<HostInfo>
    HostFor(const Config &config)
    {
        if (config.hostOverride)
        {
            return *config.hostOverride;
        }
        return DetectHost();
    }

} // namespace Canonique::Tazelish
