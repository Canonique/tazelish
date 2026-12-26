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
#    ifndef WIN32_LEAN_AND_MEAN
#        define WIN32_LEAN_AND_MEAN
#    endif
#    include <windows.h>
// The others need the types of <windows.h>.
#    include <fcntl.h>
#    include <io.h>
#    include <sddl.h>
#    include <shellapi.h>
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

        /// UTF-8 of a wide string. With `flags` 0, an unpaired surrogate
        /// becomes U+FFFD; with WC_ERR_INVALID_CHARS it gives std::nullopt.
        std::optional<std::string>
        Narrow(std::wstring_view text, DWORD flags = 0)
        {
            if (text.empty())
            {
                return std::string();
            }
            const int size = WideCharToMultiByte(CP_UTF8,
                                                 flags,
                                                 text.data(),
                                                 static_cast<int>(text.size()),
                                                 nullptr,
                                                 0,
                                                 nullptr,
                                                 nullptr);
            if (size <= 0)
            {
                return std::nullopt;
            }
            std::string result(static_cast<std::size_t>(size), '\0');
            WideCharToMultiByte(CP_UTF8,
                                flags,
                                text.data(),
                                static_cast<int>(text.size()),
                                result.data(),
                                size,
                                nullptr,
                                nullptr);
            return result;
        }

        std::string
        LastError()
        {
            return SystemErrorMessage(static_cast<int>(GetLastError()));
        }

        /// The access list of private files and directories: full control for
        /// the user, SYSTEM and the administrators, nothing inherited from
        /// above, and passed on to what is created inside.
        class PrivateSecurity
        {
        public:
            PrivateSecurity()
            {
                HANDLE token = nullptr;
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
                {
                    return;
                }
                alignas(TOKEN_USER) unsigned char buffer[512];
                DWORD size = 0;
                LPWSTR sid = nullptr;
                if (GetTokenInformation(token,
                                        TokenUser,
                                        buffer,
                                        sizeof buffer,
                                        &size)
                    && ConvertSidToStringSidW(
                        reinterpret_cast<TOKEN_USER *>(buffer)->User.Sid,
                        &sid))
                {
                    const std::wstring descriptor
                        = std::wstring(L"D:P(A;OICI;FA;;;") + sid
                          + L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        descriptor.c_str(),
                        SDDL_REVISION_1,
                        &descriptor_,
                        nullptr);
                    LocalFree(sid);
                }
                CloseHandle(token);
                attributes_.nLength = sizeof attributes_;
                attributes_.lpSecurityDescriptor = descriptor_;
                attributes_.bInheritHandle = FALSE;
            }
            PrivateSecurity(const PrivateSecurity &) = delete;
            PrivateSecurity &
            operator=(const PrivateSecurity &) = delete;
            ~PrivateSecurity()
            {
                if (descriptor_ != nullptr)
                {
                    LocalFree(descriptor_);
                }
            }

            /// Null when the access list could not be made; a private file must
            /// not be created then.
            SECURITY_ATTRIBUTES *
            Attributes()
            {
                return descriptor_ == nullptr ? nullptr : &attributes_;
            }
            PSECURITY_DESCRIPTOR
            Descriptor() const
            {
                return descriptor_;
            }

        private:
            PSECURITY_DESCRIPTOR descriptor_ = nullptr;
            SECURITY_ATTRIBUTES attributes_{};
        };

        /// What PrepareConsole() changed.
        struct ConsoleState
        {
            UINT outputPage = 0;
            struct Stream
            {
                DWORD handle;
                DWORD mode = 0;
                bool changed = false;
            };
            Stream streams[2] = { { STD_OUTPUT_HANDLE }, { STD_ERROR_HANDLE } };
        };
        ConsoleState g_console;

        BOOL WINAPI
        ConsoleHandler(DWORD type)
        {
            if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT)
            {
                g_cancelSignal.store(2);
                return TRUE;
            }
            if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT
                || type == CTRL_SHUTDOWN_EVENT)
            {
                // Windows ends the process when the handler returns, so the
                // handler waits while the program reaches its safe point and
                // exits; Windows allows it some seconds.
                g_cancelSignal.store(2);
                Sleep(10000);
                return TRUE;
            }
            return FALSE;
        }

        /// While Tazel runs under the proxy, Ctrl+C is Tazel's to handle.
        BOOL WINAPI
        LeaveInterruptsToTheChild(DWORD type)
        {
            return type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT ? TRUE
                                                                    : FALSE;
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

        fs::path
        TemporaryBeside(const fs::path &path)
        {
            fs::path name = PathFromText(".tmp-");
            name += path.filename();
            name += PathFromText("-" + UniqueSuffix());
            return path.parent_path() / name;
        }

        /// Writes a file that does not exist yet and flushes it to the disk.
        Status
        WriteNewFile(const fs::path &path,
                     std::string_view content,
                     bool privateFile)
        {
#if defined(_WIN32)
            PrivateSecurity security;
            if (privateFile && security.Attributes() == nullptr)
            {
                return Fail(
                    Diag::kFilesystemError,
                    fmt::format("could not create {} for this user alone",
                                PathText(path)));
            }
            HANDLE file
                = CreateFileW(path.c_str(),
                              GENERIC_WRITE,
                              0,
                              privateFile ? security.Attributes() : nullptr,
                              CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL,
                              nullptr);
            if (file == INVALID_HANDLE_VALUE)
            {
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not create {}: {}",
                                        PathText(path),
                                        LastError()));
            }
            std::size_t written = 0;
            bool done = true;
            while (done && written < content.size())
            {
                const auto left = content.size() - written;
                DWORD count = 0;
                done = WriteFile(file,
                                 content.data() + written,
                                 left > (1U << 30U) ? (1U << 30U)
                                                    : static_cast<DWORD>(left),
                                 &count,
                                 nullptr)
                       != 0;
                written += count;
            }
            done = done && FlushFileBuffers(file) != 0;
            const std::string reason = done ? std::string() : LastError();
            if (!CloseHandle(file) || !done)
            {
                DeleteFileW(path.c_str());
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not write {}: {}",
                                        PathText(path),
                                        reason));
            }
#else
            const int fd = ::open(path.c_str(),
                                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                                  privateFile ? 0600 : 0644);
            if (fd < 0)
            {
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not create {}: {}",
                                        PathText(path),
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
                    ::unlink(path.c_str());
                    return Fail(Diag::kFilesystemError,
                                fmt::format("could not write {}: {}",
                                            PathText(path),
                                            SystemErrorMessage(saved)));
                }
                written += static_cast<std::size_t>(result);
            }
            if (::fsync(fd) != 0 || ::close(fd) != 0)
            {
                const int saved = errno;
                ::unlink(path.c_str());
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not flush {}: {}",
                                        PathText(path),
                                        SystemErrorMessage(saved)));
            }
#endif
            return {};
        }
    } // namespace

    std::string
    PathText(const fs::path &path)
    {
#if defined(_WIN32)
        return Narrow(path.native()).value_or(std::string());
#else
        return path.native();
#endif
    }

    fs::path
    PathFromText(std::string_view text)
    {
#if defined(_WIN32)
        return fs::path(Widen(text));
#else
        return fs::path(std::string(text));
#endif
    }

    std::string
    QuoteWindowsArgument(std::string_view argument)
    {
        if (!argument.empty()
            && argument.find_first_of(" \t\n\v\"") == std::string_view::npos)
        {
            return std::string(argument);
        }
        // Backslashes are literal except before a quote, where each counts
        // twice; so those at the end do too, before the closing quote.
        std::string quoted = "\"";
        std::size_t backslashes = 0;
        for (const char c : argument)
        {
            if (c == '\\')
            {
                ++backslashes;
                continue;
            }
            quoted.append(c == '"' ? backslashes * 2 + 1 : backslashes, '\\');
            backslashes = 0;
            quoted.push_back(c);
        }
        quoted.append(backslashes * 2, '\\');
        quoted.push_back('"');
        return quoted;
    }

    Result<std::vector<std::string>>
    ProgramArguments(int argc, char **argv)
    {
#if defined(_WIN32)
        (void)argc;
        (void)argv;
        int count = 0;
        LPWSTR *wide = CommandLineToArgvW(GetCommandLineW(), &count);
        if (wide == nullptr)
        {
            return Fail(Diag::kInternal,
                        fmt::format("could not read the command line: {}",
                                    LastError()));
        }
        std::vector<std::string> arguments;
        for (int index = 0; index < count; ++index)
        {
            auto argument = Narrow(wide[index], WC_ERR_INVALID_CHARS);
            if (!argument)
            {
                LocalFree(wide);
                return Fail(Diag::kInvalidOptionValue,
                            "an argument is not valid Unicode");
            }
            arguments.push_back(std::move(*argument));
        }
        LocalFree(wide);
        return arguments;
#else
        return std::vector<std::string>(argv, argv + (argc > 0 ? argc : 0));
#endif
    }

    void
    PrepareConsole()
    {
#if defined(_WIN32)
        // Text mode would turn every line feed, also those of documents and of
        // completion scripts, into two characters.
        _setmode(_fileno(stdout), _O_BINARY);
        _setmode(_fileno(stderr), _O_BINARY);
        g_console.outputPage = GetConsoleOutputCP();
        if (g_console.outputPage != 0)
        {
            SetConsoleOutputCP(CP_UTF8);
        }
        for (auto &stream : g_console.streams)
        {
            HANDLE handle = GetStdHandle(stream.handle);
            if (GetConsoleMode(handle, &stream.mode)
                && (stream.mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0)
            {
                stream.changed
                    = SetConsoleMode(handle,
                                     stream.mode | ENABLE_PROCESSED_OUTPUT
                                         | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
                      != 0;
            }
        }
#endif
    }

    void
    RestoreConsole()
    {
#if defined(_WIN32)
        std::fflush(stdout);
        std::fflush(stderr);
        if (g_console.outputPage != 0)
        {
            SetConsoleOutputCP(g_console.outputPage);
            g_console.outputPage = 0;
        }
        for (auto &stream : g_console.streams)
        {
            if (stream.changed)
            {
                SetConsoleMode(GetStdHandle(stream.handle), stream.mode);
                stream.changed = false;
            }
        }
#endif
    }

    std::optional<std::string>
    GetEnvironment(const char *name)
    {
#if defined(_WIN32)
        const std::wstring wide = Widen(name);
        std::wstring value(256, L'\0');
        for (;;)
        {
            SetLastError(ERROR_SUCCESS);
            const DWORD size
                = GetEnvironmentVariableW(wide.c_str(),
                                          value.data(),
                                          static_cast<DWORD>(value.size()));
            if (size == 0)
            {
                return GetLastError() == ERROR_ENVVAR_NOT_FOUND
                           ? std::nullopt
                           : std::optional<std::string>("");
            }
            // Too small: `size` is what is needed, with the terminator.
            if (size >= value.size())
            {
                value.resize(size);
                continue;
            }
            value.resize(size);
            return Narrow(value);
        }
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
            // As HOME on Unix: the state root must not depend on the current
            // directory.
            if (!PathFromText(*profile).is_absolute())
            {
                return Fail(Diag::kFilesystemError,
                            "USERPROFILE is not an absolute path");
            }
            return PathFromText(*profile);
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
                        fmt::format("could not open {}", PathText(path)));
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
                                        PathText(path),
                                        maximum));
            }
            content.append(buffer, count);
        }
        if (file.bad())
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not read {}", PathText(path)));
        }
        return content;
    }

    Status
    WriteFileAtomic(const fs::path &path,
                    std::string_view content,
                    bool privateFile)
    {
        const fs::path temporary = TemporaryBeside(path);
        if (auto written = WriteNewFile(temporary, content, privateFile);
            !written)
        {
            return written;
        }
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
        const fs::path temporary = TemporaryBeside(path);
        if (auto written = WriteNewFile(temporary, content, privateFile);
            !written)
        {
            return written;
        }
        std::error_code failed;
#if defined(_WIN32)
        // A move that does not replace; unlike a hard link it works on every
        // file system.
        if (!MoveFileExW(temporary.c_str(),
                         path.c_str(),
                         MOVEFILE_WRITE_THROUGH))
        {
            const DWORD error = GetLastError();
            failed = error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS
                         ? std::make_error_code(std::errc::file_exists)
                         : std::error_code(static_cast<int>(error),
                                           std::system_category());
        }
#else
        // Linking fails when the destination exists, so a file created
        // meanwhile is never replaced.
        fs::create_hard_link(temporary, path, failed);
#endif
        std::error_code ignored;
        fs::remove(temporary, ignored);
        if (failed == std::errc::file_exists)
        {
            return Fail(
                Diag::kDestinationExists,
                fmt::format("{} already exists; use --force to replace it",
                            PathText(path)));
        }
        if (failed)
        {
            return Fail(FilesystemFailure("could not create", path, failed));
        }
        return {};
    }

    Status
    CreateDirectories(const fs::path &path, bool privateMode)
    {
#if defined(_WIN32)
        PrivateSecurity security;
        if (privateMode && security.Attributes() == nullptr)
        {
            return Fail(Diag::kFilesystemError,
                        fmt::format("could not create {} for this user alone",
                                    PathText(path)));
        }
#endif
        std::error_code error;
        if (fs::is_directory(path, error))
        {
            if (privateMode)
            {
#if defined(_WIN32)
                // Not passed on to what is there already, which would walk the
                // whole tree at every command.
                SetFileSecurityW(path.c_str(),
                                 DACL_SECURITY_INFORMATION
                                     | PROTECTED_DACL_SECURITY_INFORMATION,
                                 security.Descriptor());
#else
                ::chmod(path.c_str(), 0700);
#endif
            }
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
            if (!CreateDirectoryW(it->c_str(),
                                  privateMode ? security.Attributes() : nullptr)
                && GetLastError() != ERROR_ALREADY_EXISTS)
            {
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not create the directory {}: {}",
                                        PathText(*it),
                                        LastError()));
            }
#else
            if (::mkdir(it->c_str(), privateMode ? 0700 : 0755) != 0
                && errno != EEXIST)
            {
                return Fail(Diag::kFilesystemError,
                            fmt::format("could not create the directory {}: {}",
                                        PathText(*it),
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
                        fmt::format("{} is not a directory", PathText(path)));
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
        std::string reason;
#if defined(_WIN32)
        // A virus scanner or a reader holds a file open for a moment.
        for (int attempt = 0;; ++attempt)
        {
            if (MoveFileExW(from.c_str(),
                            to.c_str(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            {
                return {};
            }
            const DWORD error = GetLastError();
            if ((error != ERROR_ACCESS_DENIED
                 && error != ERROR_SHARING_VIOLATION
                 && error != ERROR_LOCK_VIOLATION)
                || attempt >= 100 || CancellationRequested())
            {
                reason = SystemErrorMessage(static_cast<int>(error));
                break;
            }
            Sleep(50);
        }
#else
        if (::rename(from.c_str(), to.c_str()) == 0)
        {
            return {};
        }
        reason = SystemErrorMessage(errno);
#endif
        return Fail(Diag::kFilesystemError,
                    fmt::format("could not rename {} to {}: {}",
                                PathText(from),
                                PathText(to),
                                reason));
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
                                    PathText(path),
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
                PathText(link),
                PathText(target),
                hardError.message(),
                symbolicError.message()),
            {} });
    }

    Result<FileLock>
    FileLock::Acquire(const fs::path &path)
    {
        FileLock lock;
#if defined(_WIN32)
        PrivateSecurity security;
        HANDLE handle = CreateFileW(path.c_str(),
                                    GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    security.Attributes(),
                                    OPEN_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
        if (handle == INVALID_HANDLE_VALUE)
        {
            return Fail(Diag::kLockFailed,
                        fmt::format("could not open the lock file {}: {}",
                                    PathText(path),
                                    LastError()));
        }
        // Not a blocking wait, which Ctrl+C would not end.
        for (;;)
        {
            OVERLAPPED overlapped{};
            if (LockFileEx(handle,
                           LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                           0,
                           MAXDWORD,
                           MAXDWORD,
                           &overlapped))
            {
                break;
            }
            const DWORD error = GetLastError();
            if (error != ERROR_LOCK_VIOLATION && error != ERROR_IO_PENDING)
            {
                CloseHandle(handle);
                return Fail(
                    Diag::kLockFailed,
                    fmt::format("could not lock {}: {}",
                                PathText(path),
                                SystemErrorMessage(static_cast<int>(error))));
            }
            if (CancellationRequested())
            {
                CloseHandle(handle);
                return Fail(Diag::kInterrupted,
                            "interrupted while waiting for the lock");
            }
            Sleep(100);
        }
        lock.handle_ = handle;
#else
        const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0)
        {
            return Fail(Diag::kLockFailed,
                        fmt::format("could not open the lock file {}: {}",
                                    PathText(path),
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
                                    PathText(path),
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
        std::string quoted = QuoteWindowsArgument(PathText(program));
        for (const auto &argument : arguments)
        {
            quoted += ' ';
            quoted += QuoteWindowsArgument(argument);
        }
        std::wstring commandLine = Widen(quoted);
        STARTUPINFOW startup{};
        startup.cb = sizeof startup;
        PROCESS_INFORMATION process{};
        // Tazel finds the console as it was before Tazelish.
        RestoreConsole();
        SetConsoleCtrlHandler(LeaveInterruptsToTheChild, TRUE);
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
            const std::string reason = LastError();
            SetConsoleCtrlHandler(LeaveInterruptsToTheChild, FALSE);
            return Fail(Diag::kLaunchFailed,
                        fmt::format("could not launch {}: {}",
                                    PathText(program),
                                    reason));
        }
        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD exitCode = 1;
        GetExitCodeProcess(process.hProcess, &exitCode);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        SetConsoleCtrlHandler(LeaveInterruptsToTheChild, FALSE);
        return static_cast<int>(exitCode);
#else
        std::vector<std::string> storage;
        storage.reserve(arguments.size() + 1);
        storage.push_back(program.native());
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
                                PathText(program),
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
        // _isatty() is true for NUL as well.
        DWORD mode = 0;
        return GetConsoleMode(GetStdHandle(fd == 0   ? STD_INPUT_HANDLE
                                           : fd == 2 ? STD_ERROR_HANDLE
                                                     : STD_OUTPUT_HANDLE),
                              &mode)
               != 0;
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
#if defined(_WIN32)
        // The standard library gives the message in the code page of the
        // system.
        wchar_t *text = nullptr;
        const DWORD size = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER
                                              | FORMAT_MESSAGE_FROM_SYSTEM
                                              | FORMAT_MESSAGE_IGNORE_INSERTS,
                                          nullptr,
                                          static_cast<DWORD>(error),
                                          0,
                                          reinterpret_cast<wchar_t *>(&text),
                                          0,
                                          nullptr);
        if (size == 0)
        {
            return fmt::format("Windows error {}", error);
        }
        std::wstring_view message(text, size);
        while (!message.empty()
               && (message.back() == L'\r' || message.back() == L'\n'
                   || message.back() == L' '))
        {
            message.remove_suffix(1);
        }
        std::string result = Narrow(message).value_or(std::string());
        LocalFree(text);
        return result;
#else
        return std::system_category().message(error);
#endif
    }

    Error
    FilesystemFailure(const std::string &what,
                      const fs::path &path,
                      const std::error_code &error,
                      Diag code)
    {
#if defined(_WIN32)
        const std::string reason = error.category() == std::system_category()
                                       ? SystemErrorMessage(error.value())
                                       : error.message();
#else
        const std::string reason = error.message();
#endif
        return Error{ code,
                      fmt::format("{} {}: {}", what, PathText(path), reason),
                      {} };
    }

} // namespace Canonique::Tazelish
