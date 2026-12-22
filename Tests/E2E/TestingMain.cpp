// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The Tazelish of the end-to-end tests. It is the production program with
// another configuration: the storage origin, the certificate authority, the
// trusted test keys, a fixed host and, optionally, a machine scope below a
// temporary directory all come from the environment. Only this executable reads
// those variables.

#include <cstdlib>
#include <string>

#include "Canonique/Cli/Commands.hpp"
#include "Canonique/Config/Config.hpp"
#include "Canonique/Self/Self.hpp"
#include "Tests/Support/Keys.hpp"

namespace Tazelish = Canonique::Tazelish;

namespace
{
    std::string
    Variable(const char *name)
    {
        const char *value = std::getenv(name);
        return value != nullptr ? value : "";
    }
} // namespace

int
main(int argc, char **argv)
{
    Tazelish::Config config;
    config.storageBaseUrl = Variable("TAZELISH_TEST_STORAGE_URL");
    config.authorizedHosts = { "localhost" };
    config.extraCaFile = Variable("TAZELISH_TEST_CA_FILE");
    config.trustAnchor
        = Tazelish::Testing::AnchorOf(Tazelish::Testing::kPrimary);
    config.hostOverride = Tazelish::HostInfo{ { Tazelish::OsKind::kLinux,
                                                Tazelish::Arch::kX64,
                                                Tazelish::Libc::kGlibc },
                                              { 2, 36, 0 } };
    // Without a directory of its own the machine scope is somewhere that cannot
    // exist, never the real one.
    const std::string machine = Variable("TAZELISH_TEST_MACHINE_ROOT");
    config.machineStateRoot = Tazelish::fs::path(
        machine.empty() ? "/nonexistent/tazelish-machine" : machine);
    config.machineBinDirectory = *config.machineStateRoot / "bin";
    config.requireAdministratorForMachine = machine.empty();
    return Tazelish::RunTazelish(config,
                                 argc,
                                 argv,
                                 Tazelish::RegisterSelfCommands());
}
