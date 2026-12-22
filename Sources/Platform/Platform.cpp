// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fmt/format.h>
#include <fstream>
#include <random>

#include "Canonique/Platform/Platform.hpp"
#include "Canonique/Text/Text.hpp"

#if defined(_WIN32)
#    include <io.h>
#    include <windows.h>
#else
#    include <cerrno>
#    include <fcntl.h>
#    include <pwd.h>
#    include <spawn.h>
#    include <sys/file.h>
#    include <sys/stat.h>
#    include <sys/types.h>
#    include <sys/wait.h>
#    include <unistd.h>
#    if defined(__APPLE__)
#        include <mach-o/dyld.h>
#    endif
#    if defined(__APPLE__)
// glibc and musl declare it in <unistd.h>; Apple's C library does not.
extern char **environ;
#    endif
#endif

namespace Canonique::Tazelish
{
    namespace
    {
        std::atomic<int> g_cancelSignal{ 0 };

#if defined(_WIN32)
        std::wstring
        Widen(std::string_view text)
        {
            if (text.empty())
            {
                return {};
            }
            const int size = MultiByteToWideChar(CP_UTF8,
                                                 0,
                                                 text.data(),
                                                 static_cast<int>(text.size()),
                                                 nullptr,
                                                 0);
            std::wstring result(static_cast<std::size_t>(size), L'\0');
            MultiByteToWideChar(CP_UTF8,
                                0,
                                text.data(),
                                static_cast<int>(text.size()),
                                result.data(),
                                size);
            return result;
        }

        /// Quotes one argument for CreateProcessW following the
        /// CommandLineToArgvW rules.
        std::wstring
        QuoteArgument(const std::wstring &argument)
        {
            if (!argument.empty()
                && argument.find_first_of(L" \t\n\v\"") == std::wstring::npos)
            {
                return argument;
            }
            std::wstring quoted = L"\"";
            for (auto it = argument.begin();; ++it)
            {
                std::size_t backslashes = 0;
                while (it != argument.end() && *it == L'\\')
                {
                    ++it;
                    ++backslashes;
                }
                if (it == argument.end())
                {
                    quoted.append(backslashes * 2, L'\\');
                    break;
                }
                if (*it == L'"')
                {
                    quoted.append(backslashes * 2 + 1, L'\\');
                    quoted.push_back(*it);
                }
                else
                {
                    quoted.append(backslashes, L'\\');
                    quoted.push_back(*it);
                }
            }
            quoted.push_back(L'"');
            return quoted;
        }

        BOOL WINAPI
        ConsoleHandler(DWORD type)
        {
            if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT
                || type == CTRL_CLOSE_EVENT)
            {
                g_cancelSignal.store(2);
                return TRUE;
            }
            return FALSE;
        }
#else
        void
        SignalHandler(int signalNumber)
        {
            g_cancelSignal.store(signalNumber);
        }

        /// The dispositions this process inherited, to be handed on to the
        /// program the proxy launches.
        struct InheritedSignal
        {
            int number;
            bool replaced = false;
            struct sigaction previous{};
        };
        InheritedSignal g_inherited[] = { { SIGINT }, { SIGTERM } };
#endif
    } // namespace

    std::optional<std::string>
    GetEnvironment(const char *name)
    {
#if defined(_WIN32)
        const DWORD size = GetEnvironmentVariableA(name, nullptr, 0);
        if (size == 0)
        {
            return GetLastError() == ERROR_ENVVAR_NOT_FOUND
                       ? std::nullopt
                       : std::optional<std::string>("");
        }
        std::string value(size, '\0');
        const DWORD written = GetEnvironmentVariableA(name, value.data(), size);
        value.resize(written);
        return value;
#else
        // Tazelish never changes its environment, so nothing can invalidate the
        // returned pointer while it is copied.
        const char *value = std::getenv(name); // NOLINT(concurrency-mt-unsafe)
        if (value == nullptr)
        {
            return std::nullopt;
        }
        return std::string(value);
#endif
    }

    Result<fs::path>
    HomeDirectory()
    {
#if defined(_WIN32)
        if (const auto profile = GetEnvironment("USERPROFILE");
            profile && !profile->empty())
        {
            return fs::path(*profile);
        }
        return Fail(Diag::kFilesystemError, "USERPROFILE is not set");
#else
        if (const auto home = GetEnvironment("HOME"); home && !home->empty())
        {
            // A relative HOME would make the state root, and so the executables
            // to run, depend on the current directory.
            if (!fs::path(*home).is_absolute())
            {
                return Fail(Diag::kFilesystemError,
                            "HOME is not an absolute path");
            }
            return fs::path(*home);
        }
        passwd record{};
        passwd *entry = nullptr;
        std::vector<char> buffer(1U << 16U);
        if (getpwuid_r(getuid(), &record, buffer.data(), buffer.size(), &entry)
                == 0
            && entry != nullptr && entry->pw_dir != nullptr)
        {
            return fs::path(entry->pw_dir);
        }
        return Fail(Diag::kFilesystemError,
                    "the home directory is unknown: HOME is not set");
#endif
    }

    Result<fs::path>
    CurrentExecutable()
    {
#if defined(_WIN32)
        std::wstring buffer(32768, L'\0');
        const DWORD size
            = GetModuleFileNameW(nullptr,
                                 buffer.data(),
                                 static_cast<DWORD>(buffer.size()));
        if (size == 0 || size >= buffer.size())
        {
            return Fail(
                Diag::kFilesystemError,
                "could not determine the path of the running executable");
        }
        buffer.resize(size);
        return fs::path(buffer);
#elif defined(__APPLE__)
        std::uint32_t size = 0;
        _NSGetExecutablePath(nullptr, &size);
        std::string buffer(size, '\0');
        if (_NSGetExecutablePath(buffer.data(), &size) != 0)
        {
            return Fail(
                Diag::kFilesystemError,
                "could not determine the path of the running executable");
        }
        buffer.resize(std::strlen(buffer.c_str()));
        std::error_code error;
        auto canonical = fs::canonical(buffer, error);
        return error ? fs::path(buffer) : canonical;
#else
        std::error_code error;
        auto path = fs::read_symlink("/proc/self/exe", error);
        if (error)
        {
            return Fail(
                FilesystemFailure("could not determine the running executable",
                                  "/proc/self/exe",
                                  error));
        }
        return path;
#endif
    }

    Result<fs::path>
    CurrentDirectory()
    {
        std::error_code error;
        auto path = fs::current_path(error);
        if (error)
        {
            return Fail(
                FilesystemFailure("could not read the current directory",
                                  ".",
                                  error));
        }
        return path;
    }

    Result<std::string>
    ReadFileLimited(const fs::path &path, std::size_t maximum)
    {
        std::ifstream file(path, std::ios::binary);
        if (!file)
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not open {}", path.string()));
        }
        std::string content;
        char buffer[65536];
        while (file)
        {
            file.read(buffer, sizeof buffer);
            const auto count = static_cast<std::size_t>(file.gcount());
            if (content.size() + count > maximum)
            {
                return Fail(Diag::kFilesystemError,
                            fmt::format("{} is larger than {} bytes",
                                        path.string(),
                                        maximum));
            }
            content.append(buffer, count);
        }
        if (file.bad())
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not read {}", path.string()));
        }
        return content;
    }

    Status
    WriteFileAtomic(const fs::path &path,
                    std::string_view content,
                    bool privateFile)
    {
        const fs::path temporary
            = path.parent_path()
              / (".tmp-" + path.filename().string() + "-" + UniqueSuffix());
#if defined(_WIN32)
        (void)privateFile;
        {
            std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
            if (!file)
            {
                return Fail(
                    Diag::kFilesystemError,
                    fmt::format("could not create {}", temporary.string()));
            }
            file.write(content.data(),
                       static_cast<std::streamsize>(content.size()));
            file.flush();
            if (!file)
            {
                std::error_code ignored;
                fs::remove(temporary, ignored);
                return Fail(
                    Diag::kFilesystemError,
                    fmt::format("could not write {}", temporary.string()));
            }
        }
#else
        const int fd = ::open(temporary.c_str(),
                              O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                              privateFile ? 0600 : 0644);
        if (fd < 0)
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not create {}: {}",
                                    temporary.string(),
                                    SystemErrorMessage(errno)));
        }
        std::size_t written = 0;
        while (written < content.size())
        {
            const auto result = ::write(fd,
                                        content.data() + written,
                                        content.size() - written);
            if (result < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                const int saved = errno;
                ::close(fd);
                ::unlink(temporary.c_str());
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not write {}: {}",
                                        temporary.string(),
                                        SystemErrorMessage(saved)));
            }
            written += static_cast<std::size_t>(result);
        }
        if (::fsync(fd) != 0 || ::close(fd) != 0)
        {
            const int saved = errno;
            ::unlink(temporary.c_str());
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not flush {}: {}",
                                    temporary.string(),
                                    SystemErrorMessage(saved)));
        }
#endif
        if (auto renamed = RenameAtomic(temporary, path); !renamed)
        {
            std::error_code ignored;
            fs::remove(temporary, ignored);
            return renamed;
        }
        return {};
    }

    Status
    CreateFileExclusive(const fs::path &path,
                        std::string_view content,
                        bool privateFile)
    {
        const fs::path temporary
            = path.parent_path()
              / (".tmp-" + path.filename().string() + "-" + UniqueSuffix());
        if (auto written = WriteFileAtomic(temporary, content, privateFile);
            !written)
        {
            return written;
        }
        // Linking fails when the destination exists, so a file created
        // meanwhile is never replaced.
        std::error_code linked;
        fs::create_hard_link(temporary, path, linked);
        std::error_code ignored;
        fs::remove(temporary, ignored);
        if (linked == std::errc::file_exists)
        {
            return Fail(
                Diag::kDestinationExists,
                fmt::format("{} already exists; use --force to replace it",
                            path.string()));
        }
        if (linked)
        {
            return Fail(FilesystemFailure("could not create", path, linked));
        }
        return {};
    }

    Status
    CreateDirectories(const fs::path &path, bool privateMode)
    {
        std::error_code error;
        if (fs::is_directory(path, error))
        {
#if !defined(_WIN32)
            if (privateMode)
            {
                ::chmod(path.c_str(), 0700);
            }
#endif
            return {};
        }
        // Create missing components one by one so that each new directory gets
        // the right mode.
        std::vector<fs::path> missing;
        for (fs::path current = path;
             !current.empty() && !fs::exists(current, error);
             current = current.parent_path())
        {
            missing.push_back(current);
            if (current == current.parent_path())
            {
                break;
            }
        }
        for (auto it = missing.rbegin(); it != missing.rend(); ++it)
        {
#if defined(_WIN32)
            fs::create_directory(*it, error);
            std::error_code inspected;
            if (error && !fs::is_directory(*it, inspected))
            {
                return Fail(FilesystemFailure("could not create the directory",
                                              *it,
                                              error));
            }
#else
            if (::mkdir(it->c_str(), privateMode ? 0700 : 0755) != 0
                && errno != EEXIST)
            {
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not create the directory {}: {}",
                                        it->string(),
                                        SystemErrorMessage(errno)));
            }
            if (!privateMode)
            {
                ::chmod(it->c_str(), 0755);
            }
#endif
        }
        if (!fs::is_directory(path, error))
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("{} is not a directory", path.string()));
        }
        return {};
    }

    Status
    RemoveAll(const fs::path &path)
    {
        std::error_code error;
        fs::remove_all(path, error);
        if (error)
        {
            return Fail(FilesystemFailure("could not remove", path, error));
        }
        return {};
    }

    Status
    RemoveFile(const fs::path &path)
    {
        std::error_code error;
        fs::remove(path, error);
        if (error)
        {
            return Fail(FilesystemFailure("could not remove", path, error));
        }
        return {};
    }

    Status
    RenameAtomic(const fs::path &from, const fs::path &to)
    {
#if defined(_WIN32)
        if (!MoveFileExW(from.c_str(),
                         to.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not rename {} to {}: {}",
                                    from.string(),
                                    to.string(),
                                    SystemErrorMessage(
                                        static_cast<int>(GetLastError()))));
        }
        return {};
#else
        if (::rename(from.c_str(), to.c_str()) != 0)
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not rename {} to {}: {}",
                                    from.string(),
                                    to.string(),
                                    SystemErrorMessage(errno)));
        }
        return {};
#endif
    }

    bool
    PathExists(const fs::path &path)
    {
        std::error_code error;
        return fs::exists(fs::symlink_status(path, error));
    }

    bool
    IsDirectory(const fs::path &path)
    {
        std::error_code error;
        return fs::is_directory(path, error);
    }

    bool
    IsExecutableFile(const fs::path &path)
    {
        std::error_code error;
        if (!fs::is_regular_file(path, error))
        {
            return false;
        }
#if defined(_WIN32)
        std::ifstream file(path, std::ios::binary);
        return static_cast<bool>(file);
#else
        return ::access(path.c_str(), X_OK | R_OK) == 0;
#endif
    }

    Status
    MakeExecutable(const fs::path &path)
    {
#if defined(_WIN32)
        (void)path;
        return {};
#else
        if (::chmod(path.c_str(), 0755) != 0)
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not make {} executable: {}",
                                    path.string(),
                                    SystemErrorMessage(errno)));
        }
        return {};
#endif
    }

    bool
    SameFile(const fs::path &left, const fs::path &right)
    {
        std::error_code error;
        const bool same = fs::equivalent(left, right, error);
        return !error && same;
    }

    Result<LinkKind>
    LinkEntryPoint(const fs::path &target, const fs::path &link)
    {
        std::error_code hardError;
        fs::create_hard_link(target, link, hardError);
        if (!hardError)
        {
            return LinkKind::kHard;
        }
        std::error_code symbolicError;
        fs::create_symlink(target, link, symbolicError);
        if (!symbolicError)
        {
            return LinkKind::kSymbolic;
        }
        return Fail(Error{
            Diag::kEntryPointLinkFailed,
            fmt::format(
                "could not link {} to {}: hard link: {}; symbolic link: {}",
                link.string(),
                target.string(),
                hardError.message(),
                symbolicError.message()),
            {} });
    }

    Result<FileLock>
    FileLock::Acquire(const fs::path &path)
    {
        FileLock lock;
#if defined(_WIN32)
        HANDLE handle = CreateFileW(path.c_str(),
                                    GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr,
                                    OPEN_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
        if (handle == INVALID_HANDLE_VALUE)
        {
            return Fail(Diag::kLockFailed,
                        fmt::format("could not open the lock file {}: {}",
                                    path.string(),
                                    SystemErrorMessage(
                                        static_cast<int>(GetLastError()))));
        }
        OVERLAPPED overlapped{};
        if (!LockFileEx(handle,
                        LOCKFILE_EXCLUSIVE_LOCK,
                        0,
                        MAXDWORD,
                        MAXDWORD,
                        &overlapped))
        {
            const auto error = GetLastError();
            CloseHandle(handle);
            return Fail(
                Diag::kLockFailed,
                fmt::format("could not lock {}: {}",
                            path.string(),
                            SystemErrorMessage(static_cast<int>(error))));
        }
        lock.handle_ = handle;
#else
        const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0)
        {
            return Fail(Diag::kLockFailed,
                        fmt::format("could not open the lock file {}: {}",
                                    path.string(),
                                    SystemErrorMessage(errno)));
        }
        while (::flock(fd, LOCK_EX) != 0)
        {
            if (errno == EINTR)
            {
                if (CancellationRequested())
                {
                    ::close(fd);
                    return Fail(Diag::kInterrupted,
                                "interrupted while waiting for the lock");
                }
                continue;
            }
            const int saved = errno;
            ::close(fd);
            return Fail(Diag::kLockFailed,
                        fmt::format("could not lock {}: {}",
                                    path.string(),
                                    SystemErrorMessage(saved)));
        }
        lock.fd_ = fd;
#endif
        return lock;
    }

    FileLock::FileLock(FileLock &&other) noexcept
    {
#if defined(_WIN32)
        handle_ = other.handle_;
        other.handle_ = nullptr;
#else
        fd_ = other.fd_;
        other.fd_ = -1;
#endif
    }

    FileLock &
    FileLock::operator=(FileLock &&other) noexcept
    {
        if (this != &other)
        {
            this->~FileLock();
#if defined(_WIN32)
            handle_ = other.handle_;
            other.handle_ = nullptr;
#else
            fd_ = other.fd_;
            other.fd_ = -1;
#endif
        }
        return *this;
    }

    FileLock::~FileLock()
    {
#if defined(_WIN32)
        if (handle_ != nullptr)
        {
            OVERLAPPED overlapped{};
            UnlockFileEx(static_cast<HANDLE>(handle_),
                         0,
                         MAXDWORD,
                         MAXDWORD,
                         &overlapped);
            CloseHandle(static_cast<HANDLE>(handle_));
            handle_ = nullptr;
        }
#else
        if (fd_ >= 0)
        {
            ::flock(fd_, LOCK_UN);
            ::close(fd_);
            fd_ = -1;
        }
#endif
    }

    Result<std::string>
    RunAndCapture(const std::string &program,
                  const std::vector<std::string> &arguments)
    {
#if defined(_WIN32)
        (void)program;
        (void)arguments;
        return Fail(Diag::kInternal,
                    "RunAndCapture is not available on Windows");
#else
        int pipeFds[2];
        if (::pipe(pipeFds) != 0)
        {
            return Fail(Diag::kInternal, "pipe failed");
        }
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, pipeFds[1], 1);
        posix_spawn_file_actions_adddup2(&actions, pipeFds[1], 2);
        posix_spawn_file_actions_addclose(&actions, pipeFds[0]);
        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(program.c_str()));
        for (const auto &argument : arguments)
        {
            argv.push_back(const_cast<char *>(argument.c_str()));
        }
        argv.push_back(nullptr);
        pid_t pid = 0;
        const int spawned = posix_spawn(&pid,
                                        program.c_str(),
                                        &actions,
                                        nullptr,
                                        argv.data(),
                                        environ);
        posix_spawn_file_actions_destroy(&actions);
        ::close(pipeFds[1]);
        if (spawned != 0)
        {
            ::close(pipeFds[0]);
            return Fail(Diag::kInternal,
                        fmt::format("could not run {}: {}",
                                    program,
                                    SystemErrorMessage(spawned)));
        }
        std::string output;
        char buffer[4096];
        for (;;)
        {
            const auto count = ::read(pipeFds[0], buffer, sizeof buffer);
            if (count < 0 && errno == EINTR)
            {
                continue;
            }
            if (count <= 0 || output.size() > 65536)
            {
                break;
            }
            output.append(buffer, static_cast<std::size_t>(count));
        }
        ::close(pipeFds[0]);
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR)
        {
        }
        return output;
#endif
    }

    Result<int>
    ExecuteProgram(const fs::path &program,
                   const std::vector<std::string> &arguments)
    {
#if defined(_WIN32)
        std::wstring commandLine = QuoteArgument(program.wstring());
        for (const auto &argument : arguments)
        {
            commandLine += L' ';
            commandLine += QuoteArgument(Widen(argument));
        }
        STARTUPINFOW startup{};
        startup.cb = sizeof startup;
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(program.c_str(),
                            commandLine.data(),
                            nullptr,
                            nullptr,
                            TRUE,
                            0,
                            nullptr,
                            nullptr,
                            &startup,
                            &process))
        {
            return Fail(Diag::kLaunchFailed,
                        fmt::format("could not launch {}: {}",
                                    program.string(),
                                    SystemErrorMessage(
                                        static_cast<int>(GetLastError()))));
        }
        // The child receives console control events itself; the proxy only
        // waits for it.
        SetConsoleCtrlHandler(nullptr, TRUE);
        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD exitCode = 1;
        GetExitCodeProcess(process.hProcess, &exitCode);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return static_cast<int>(exitCode);
#else
        std::vector<std::string> storage;
        storage.reserve(arguments.size() + 1);
        storage.push_back(program.string());
        for (const auto &argument : arguments)
        {
            storage.push_back(argument);
        }
        std::vector<char *> argv;
        argv.reserve(storage.size() + 1);
        for (auto &argument : storage)
        {
            argv.push_back(argument.data());
        }
        argv.push_back(nullptr);
        RestoreSignalHandlers();
        ::execv(program.c_str(), argv.data());
        return Fail(Diag::kLaunchFailed,
                    fmt::format("could not launch {}: {}",
                                program.string(),
                                SystemErrorMessage(errno)));
#endif
    }

    void
    InstallCancellationHandlers()
    {
#if defined(_WIN32)
        SetConsoleCtrlHandler(ConsoleHandler, TRUE);
#else
        struct sigaction action{};
        action.sa_handler = SignalHandler;
        sigemptyset(&action.sa_mask);
        action.sa_flags = 0; // No SA_RESTART: blocking calls return EINTR so
                             // the operation can stop promptly.
        for (auto &inherited : g_inherited)
        {
            // A signal that the caller ignored (nohup, a background job) stays
            // ignored.
            if (!inherited.replaced
                && sigaction(inherited.number, nullptr, &inherited.previous)
                       == 0
                && inherited.previous.sa_handler != SIG_IGN)
            {
                inherited.replaced
                    = sigaction(inherited.number, &action, nullptr) == 0;
            }
        }
#endif
    }

    void
    RestoreSignalHandlers()
    {
#if defined(_WIN32)
        SetConsoleCtrlHandler(ConsoleHandler, FALSE);
#else
        for (auto &inherited : g_inherited)
        {
            if (inherited.replaced)
            {
                sigaction(inherited.number, &inherited.previous, nullptr);
                inherited.replaced = false;
            }
        }
#endif
    }

    bool
    CancellationRequested()
    {
        return g_cancelSignal.load() != 0;
    }

    int
    CancellationExitStatus()
    {
        const int signalNumber = g_cancelSignal.load();
#if defined(_WIN32)
        (void)signalNumber;
        return 130;
#else
        return signalNumber == SIGTERM ? 143 : 130;
#endif
    }

    void
    RequestCancellation(int signalNumber)
    {
        g_cancelSignal.store(signalNumber);
    }

    bool
    IsAdministrator()
    {
#if defined(_WIN32)
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        {
            return false;
        }
        TOKEN_ELEVATION elevation{};
        DWORD size = 0;
        const bool elevated = GetTokenInformation(token,
                                                  TokenElevation,
                                                  &elevation,
                                                  sizeof elevation,
                                                  &size)
                              && elevation.TokenIsElevated;
        CloseHandle(token);
        return elevated;
#else
        return ::geteuid() == 0;
#endif
    }

    bool
    IsTerminal(int fd)
    {
#if defined(_WIN32)
        return _isatty(fd) != 0;
#else
        return ::isatty(fd) != 0;
#endif
    }

    std::string
    UniqueSuffix()
    {
        std::random_device device;
        unsigned char bytes[8];
        for (auto &byte : bytes)
        {
            byte = static_cast<unsigned char>(device() & 0xffU);
        }
        return HexEncode(bytes, sizeof bytes);
    }

    std::string
    SystemErrorMessage(int error)
    {
        return std::system_category().message(error);
    }

    Error
    FilesystemFailure(const std::string &what,
                      const fs::path &path,
                      const std::error_code &error,
                      Diag code)
    {
        return Error{
            code,
            fmt::format("{} {}: {}", what, path.string(), error.message()),
            {}
        };
    }

} // namespace Canonique::Tazelish
