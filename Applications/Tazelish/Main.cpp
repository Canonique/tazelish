// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include "Canonique/Cli/Commands.hpp"
#include "Canonique/Config/Config.hpp"
#include "Canonique/Self/Self.hpp"

namespace Tazelish = Canonique::Tazelish;

int
main(int argc, char **argv)
{
    return Tazelish::RunTazelish(Tazelish::ProductionConfig(),
                                 argc,
                                 argv,
                                 Tazelish::RegisterSelfCommands());
}
