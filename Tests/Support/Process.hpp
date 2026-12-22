// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <map>
#include <string>
#include <sys/types.h>
#include <vector>

#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish::Testing
{
    struct ProcessResult
    {
        /// The exit code, or 128 plus the signal that killed the process.
        int status = -1;
        std::string out;
        std::string err;
    };

    /// A child process with exactly the given environment and both outputs
    /// captured.
    class Process
    {
    public:
        Process(const fs::path &program,
                const std::vector<std::string> &arguments,
                const std::map<std::string, std::string> &environment,
                const fs::path &directory);
        ~Process();
        Process(const Process &) = delete;
        Process &
        operator=(const Process &) = delete;

        void
        Signal(int number) const;
        /// Collects the output and waits for the end; a process that outlives
        /// the limit is killed.
        ProcessResult
        Wait(int seconds = 60);

    private:
        pid_t child_ = -1;
        int out_ = -1;
        int err_ = -1;
    };

} // namespace Canonique::Tazelish::Testing
