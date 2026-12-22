// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include "Tests/Support/Check.hpp"
#include "Tests/Support/Process.hpp"

namespace Canonique::Tazelish::Testing
{
    Process::Process(const fs::path &program,
                     const std::vector<std::string> &arguments,
                     const std::map<std::string, std::string> &environment,
                     const fs::path &directory)
    {
        int out[2];
        int err[2];
        Check(pipe2(out, O_CLOEXEC) == 0 && pipe2(err, O_CLOEXEC) == 0, "pipe");

        // Everything the child needs is prepared before fork: the test process
        // has other threads.
        std::vector<std::string> argumentText = { program.string() };
        argumentText.insert(argumentText.end(),
                            arguments.begin(),
                            arguments.end());
        std::vector<std::string> environmentText;
        for (const auto &[name, value] : environment)
        {
            environmentText.push_back(name + "=" + value);
        }
        std::vector<char *> argv;
        for (auto &argument : argumentText)
        {
            argv.push_back(argument.data());
        }
        argv.push_back(nullptr);
        std::vector<char *> envp;
        for (auto &entry : environmentText)
        {
            envp.push_back(entry.data());
        }
        envp.push_back(nullptr);
        const std::string path = program.string();
        const std::string working = directory.string();

        child_ = fork();
        Check(child_ >= 0, "fork");
        if (child_ == 0)
        {
            const int input = open("/dev/null", O_RDONLY);
            if (input < 0 || dup2(input, 0) < 0 || dup2(out[1], 1) < 0
                || dup2(err[1], 2) < 0 || chdir(working.c_str()) != 0)
            {
                _exit(126);
            }
            signal(SIGINT, SIG_DFL);
            signal(SIGTERM, SIG_DFL);
            execve(path.c_str(), argv.data(), envp.data());
            _exit(127);
        }
        close(out[1]);
        close(err[1]);
        out_ = out[0];
        err_ = err[0];
    }

    Process::~Process()
    {
        if (child_ > 0)
        {
            kill(child_, SIGKILL);
            waitpid(child_, nullptr, 0);
        }
        close(out_);
        close(err_);
    }

    void
    Process::Signal(int number) const
    {
        kill(child_, number);
    }

    ProcessResult
    Process::Wait(int seconds)
    {
        ProcessResult result;
        const auto deadline
            = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        pollfd streams[2] = { { out_, POLLIN, 0 }, { err_, POLLIN, 0 } };
        std::string *targets[2] = { &result.out, &result.err };
        int open = 2;
        while (open > 0)
        {
            if (std::chrono::steady_clock::now() > deadline)
            {
                Die("a child process did not finish in time");
            }
            if (poll(streams, 2, 100) <= 0)
            {
                continue;
            }
            for (int i = 0; i < 2; ++i)
            {
                if ((streams[i].revents & (POLLIN | POLLHUP | POLLERR)) == 0)
                {
                    continue;
                }
                char buffer[4096];
                const ssize_t count
                    = read(streams[i].fd, buffer, sizeof(buffer));
                if (count > 0)
                {
                    targets[i]->append(buffer, static_cast<std::size_t>(count));
                }
                else
                {
                    streams[i].fd = -1;
                    --open;
                }
            }
        }
        int status = 0;
        Check(waitpid(child_, &status, 0) == child_, "waitpid");
        child_ = -1;
        result.status
            = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
        return result;
    }

} // namespace Canonique::Tazelish::Testing
