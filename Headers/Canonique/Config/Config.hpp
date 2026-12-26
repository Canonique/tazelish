// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <optional>
#include <string>
#include <vector>

#include "Canonique/Crypto/Crypto.hpp"
#include "Canonique/Host/Host.hpp"
#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish
{
    /// Everything that is fixed for the production executable and replaced by
    /// the test suite. It is a value passed in by `main`, so the production
    /// executable holds no code that reads an override from the environment;
    /// the testing executable under Tests/ builds its own value.
    struct Config
    {
        /// The metadata and package origin, ending with a slash.
        std::string storageBaseUrl;
        /// Hosts that downloads and redirects may use.
        std::vector<std::string> authorizedHosts;
        /// The embedded trust anchor; without one every download fails closed.
        std::optional<TrustAnchor> trustAnchor;
        /// An additional CA bundle for TLS.
        std::optional<std::string> extraCaFile;
        /// Replaces host detection.
        std::optional<HostInfo> hostOverride;
        /// Replace the machine state root and executable directory.
        std::optional<fs::path> machineStateRoot;
        std::optional<fs::path> machineBinDirectory;
        bool requireAdministratorForMachine = true;
        /// Whether there is a machine scope. Without one it is neither written
        /// nor read.
        bool machineScope = true;
    };

    /// The configuration of the distributed executable.
    Config
    ProductionConfig();

    /// The host to install for: the override, or the detected host.
    Result<HostInfo>
    HostFor(const Config &config);

} // namespace Canonique::Tazelish
