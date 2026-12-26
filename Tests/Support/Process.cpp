// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#if defined(_WIN32)
#    ifndef WIN32_LEAN_AND_MEAN
#        define WIN32_LEAN_AND_MEAN
#    endif
#    include <functional>
#    include <windows.h>
#else
#    include <chrono>
#    include <fcntl.h>
#    include <poll.h>
#    include <signal.h>
#    include <sys/wait.h>
#    include <unistd.h>
#endif

#include "Tests/Support/Check.hpp"
#include "Tests/Support/Process.hpp"

namespace Canonique::Tazelish::Testing
{
#if defined(_WIN32)
    namespace
    {
        std::wstring
        Wide(const std::string &text)
        {
            return PathFromText(text).native();
        }

        void
        ReadAll(HANDLE pipe, std::string &text)
        {
            char buffer[4096];
            DWORD count = 0;
            while (ReadFile(pipe, buffer, sizeof buffer, &count, nullptr)
                   && count > 0)
            {
                text.append(buffer, count);
            }
        }
    } // namespace

    Process::Process(const fs::path &program,
                     const std::vector<std::string> &arguments,
                     const std::map<std::string, std::string> &environment,
                     const fs::path &directory)
    {
        SECURITY_ATTRIBUTES inherited{ sizeof(SECURITY_ATTRIBUTES),
                                       nullptr,
                                       TRUE };
        HANDLE out = nullptr;
        HANDLE outWrite = nullptr;
        HANDLE err = nullptr;
        HANDLE errWrite = nullptr;
        Check(CreatePipe(&out, &outWrite, &inherited, 0)
                  && CreatePipe(&err, &errWrite, &inherited, 0)
                  && SetHandleInformation(out, HANDLE_FLAG_INHERIT, 0)
                  && SetHandleInformation(err, HANDLE_FLAG_INHERIT, 0),
              "pipe");
        const HANDLE input = CreateFileW(L"NUL",
                                         GENERIC_READ,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         &inherited,
                                         OPEN_EXISTING,
                                         0,
                                         nullptr);
        Check(input != INVALID_HANDLE_VALUE, "NUL");

        std::wstring commandLine
            = Wide(QuoteWindowsArgument(PathText(program)));
        for (const auto &argument : arguments)
        {
            commandLine += L' ';
            commandLine += Wide(QuoteWindowsArgument(argument));
        }
        std::wstring block;
        for (const auto &[name, value] : environment)
        {
            block += Wide(name + "=" + value);
            block += L'\0';
        }
        block += L'\0';

        STARTUPINFOW startup{};
        startup.cb = sizeof startup;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = input;
        startup.hStdOutput = outWrite;
        startup.hStdError = errWrite;
        PROCESS_INFORMATION process{};
        Check(CreateProcessW(program.c_str(),
                             commandLine.data(),
                             nullptr,
                             nullptr,
                             TRUE,
                             CREATE_UNICODE_ENVIRONMENT,
                             block.data(),
                             directory.c_str(),
                             &startup,
                             &process)
                  != 0,
              "could not run " + PathText(program));
        CloseHandle(process.hThread);
        CloseHandle(input);
        CloseHandle(outWrite);
        CloseHandle(errWrite);
        process_ = process.hProcess;
        outPipe_ = out;
        errPipe_ = err;
        outReader_ = std::thread(ReadAll, out, std::ref(result_.out));
        errReader_ = std::thread(ReadAll, err, std::ref(result_.err));
    }

    void
    Process::End()
    {
        if (process_ == nullptr)
        {
            return;
        }
        outReader_.join();
        errReader_.join();
        CloseHandle(outPipe_);
        CloseHandle(errPipe_);
        CloseHandle(process_);
        process_ = nullptr;
    }

    Process::~Process()
    {
        if (process_ != nullptr)
        {
            TerminateProcess(process_, 1);
            WaitForSingleObject(process_, INFINITE);
            End();
        }
    }

    ProcessResult
    Process::Wait(int seconds)
    {
        Check(WaitForSingleObject(process_, static_cast<DWORD>(seconds) * 1000U)
                  == WAIT_OBJECT_0,
              "a child process did not finish in time");
        DWORD status = 0;
        Check(GetExitCodeProcess(process_, &status) != 0, "exit code");
        End();
        result_.status = static_cast<int>(status);
        return result_;
    }
#else
    Process::Process(const fs::path &program,
                     const std::vector<std::string> &arguments,
                     const std::map<std::string, std::string> &environment,
                     const fs::path &directory)
    {
        int out[2];
        int err[2];
        // Not pipe2(), which macOS has only from version 27.
        Check(pipe(out) == 0 && pipe(err) == 0, "pipe");
        for (const int end : { out[0], out[1], err[0], err[1] })
        {
            Check(fcntl(end, F_SETFD, FD_CLOEXEC) == 0, "fcntl");
        }

        // Everything the child needs is prepared before fork: the test process
        // has other threads.
        std::vector<std::string> argumentText = { program.native() };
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
        const std::string path = program.native();
        const std::string working = directory.native();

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
#endif

} // namespace Canonique::Tazelish::Testing
