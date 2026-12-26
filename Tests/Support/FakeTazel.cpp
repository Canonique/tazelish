// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The Tazel of the test packages: it names the version that stands in
// tazel.version beside it, prints its arguments and exits with
// $FAKE_TAZEL_EXIT. A program, not a script, so that it runs on every system.

#include <cstdio>
#include <cstdlib>
#include <string>

#include "Canonique/Platform/Platform.hpp"

namespace Tazelish = Canonique::Tazelish;

int
main(int argc, char **argv)
{
    Tazelish::PrepareConsole();
    const auto arguments = Tazelish::ProgramArguments(argc, argv);
    const auto self = Tazelish::CurrentExecutable();
    if (!arguments || !self)
    {
        return 125;
    }
    const auto version
        = Tazelish::ReadFileLimited(self->parent_path() / "tazel.version", 128);
    if (!version)
    {
        return 125;
    }
    std::printf("tazel %s\n", version->c_str());
    for (std::size_t i = 1; i < arguments->size(); ++i)
    {
        std::printf("argument: %s\n", (*arguments)[i].c_str());
    }
    const auto status = Tazelish::GetEnvironment("FAKE_TAZEL_EXIT");
    return status ? std::atoi(status->c_str()) : 0;
}
