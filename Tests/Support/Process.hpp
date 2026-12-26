// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <map>
#include <string>
#include <thread>
#include <vector>

#include "Canonique/Platform/Platform.hpp"

#if !defined(_WIN32)
#    include <sys/types.h>
#endif

namespace Canonique::Tazelish::Testing
{
    struct ProcessResult
    {
        /// The exit code; on Unix 128 plus the signal that killed the process.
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

#if !defined(_WIN32)
        void
        Signal(int number) const;
#endif
        /// Collects the output and waits for the end; a process that outlives
        /// the limit is killed.
        ProcessResult
        Wait(int seconds = 60);

    private:
#if defined(_WIN32)
        void
        End();

        void *process_ = nullptr;
        void *outPipe_ = nullptr;
        void *errPipe_ = nullptr;
        ProcessResult result_;
        std::thread outReader_;
        std::thread errReader_;
#else
        pid_t child_ = -1;
        int out_ = -1;
        int err_ = -1;
#endif
    };

} // namespace Canonique::Tazelish::Testing
