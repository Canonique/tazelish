// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "Canonique/Error/Error.hpp"

namespace Canonique::Tazelish
{
    namespace fs = std::filesystem;

    /// A path as UTF-8 text, for messages, JSON and files. On Windows,
    /// path::string() converts to the code page of the system and can fail;
    /// code of Tazelish uses this instead.
    std::string
    PathText(const fs::path &path);
    /// The path that UTF-8 text names (on Unix, the bytes as they are).
    fs::path
    PathFromText(std::string_view text);
    /// One argument of a Windows command line, quoted as CommandLineToArgvW and
    /// the Microsoft C runtime undo it.
    std::string
    QuoteWindowsArgument(std::string_view argument);
    /// The arguments of the program as UTF-8. On Windows they are taken from
    /// the wide command line, not from `argv`; an argument that is not valid
    /// Unicode is refused.
    Result<std::vector<std::string>>
    ProgramArguments(int argc, char **argv);
    /// Windows: lets the console show UTF-8 and escape sequences, and keeps
    /// the line endings of stdout and stderr as written. Unix: nothing.
    void
    PrepareConsole();
    /// Puts the console back as PrepareConsole() found it.
    void
    RestoreConsole();

    /// The value of an environment variable; an unset variable is std::nullopt,
    /// an empty one is "".
    std::optional<std::string>
    GetEnvironment(const char *name);

    Result<fs::path>
    HomeDirectory();
    Result<fs::path>
    CurrentExecutable();
    Result<fs::path>
    CurrentDirectory();

    /// Reads a whole file, refusing files larger than `maximum` bytes.
    Result<std::string>
    ReadFileLimited(const fs::path &path, std::size_t maximum);
    /// Writes a file atomically: a temporary file in the same directory,
    /// flushed, then renamed over the destination. Private files get mode 0600
    /// on Unix; on Windows an access list for the user, SYSTEM and the
    /// administrators alone.
    Status
    WriteFileAtomic(const fs::path &path,
                    std::string_view content,
                    bool privateFile);
    /// Writes a new file that must not exist yet (mode as for WriteFileAtomic);
    /// fails with E1006 when it does.
    Status
    CreateFileExclusive(const fs::path &path,
                        std::string_view content,
                        bool privateFile);
    /// Creates a directory and its parents. With `privateMode`, directories
    /// this call creates get mode 0700 on Unix and an existing leaf directory
    /// is restricted to 0700 as well; on Windows they get the access list of a
    /// private file, inherited by what is created in them.
    Status
    CreateDirectories(const fs::path &path, bool privateMode);
    Status
    RemoveAll(const fs::path &path);
    Status
    RemoveFile(const fs::path &path);
    /// Renames atomically, replacing a file destination (not a non-empty
    /// directory). Windows refuses while another process has the file open
    /// without sharing it, so it is tried again for a few seconds there.
    Status
    RenameAtomic(const fs::path &from, const fs::path &to);
    bool
    PathExists(const fs::path &path);
    bool
    IsDirectory(const fs::path &path);
    bool
    IsExecutableFile(const fs::path &path);
    Status
    MakeExecutable(const fs::path &path);
    bool
    SameFile(const fs::path &left, const fs::path &right);

    enum class LinkKind : std::uint8_t
    {
        kHard,
        kSymbolic,
    };

    /// Creates `link` pointing at `target`: a hard link, or a symbolic link if
    /// the hard link fails. Never copies. `link` must not exist. Fails with
    /// E8003 when both link types fail.
    Result<LinkKind>
    LinkEntryPoint(const fs::path &target, const fs::path &link);

    /// An OS-backed exclusive interprocess lock (flock on Unix, LockFileEx on
    /// Windows), released on destruction.
    class FileLock
    {
    public:
        static Result<FileLock>
        Acquire(const fs::path &path);
        FileLock(FileLock &&other) noexcept;
        FileLock &
        operator=(FileLock &&other) noexcept;
        FileLock(const FileLock &) = delete;
        FileLock &
        operator=(const FileLock &) = delete;
        ~FileLock();

    private:
        FileLock() = default;
#if defined(_WIN32)
        void *handle_ = nullptr;
#else
        int fd_ = -1;
#endif
    };

    /// Runs a program and returns its standard output and standard error
    /// together (POSIX only; used for host probing).
    Result<std::string>
    RunAndCapture(const std::string &program,
                  const std::vector<std::string> &arguments);

    /// Runs `program` with `arguments` (argv[1..]) and the current environment,
    /// working directory and standard streams. On Unix the current process is
    /// replaced (execv) so the exit status and signals are Tazel's own; the
    /// function returns only on failure. On Windows the child is awaited and
    /// its exit code returned; Ctrl+C and Ctrl+Break go to the child, which
    /// decides what they mean.
    Result<int>
    ExecuteProgram(const fs::path &program,
                   const std::vector<std::string> &arguments);

    /// Installs SIGINT/SIGTERM (CTRL_C_EVENT on Windows) handlers that only
    /// record the request, so that long operations can stop at a safe point.
    void
    InstallCancellationHandlers();
    /// Puts the inherited dispositions back.
    void
    RestoreSignalHandlers();
    bool
    CancellationRequested();
    /// The conventional exit status for the received signal: 130 for SIGINT,
    /// 143 for SIGTERM.
    int
    CancellationExitStatus();
    /// Test hook: marks cancellation as requested.
    void
    RequestCancellation(int signalNumber);

    bool
    IsAdministrator();
    /// Whether the standard stream (1 = stdout, 2 = stderr) is a terminal.
    bool
    IsTerminal(int fd);
    /// 16 random hexadecimal characters for temporary names.
    std::string
    UniqueSuffix();
    std::string
    SystemErrorMessage(int error);
    /// Error helper for std::error_code failures (E6001 by default).
    Error
    FilesystemFailure(const std::string &what,
                      const fs::path &path,
                      const std::error_code &error,
                      Diag code = Diag::kFilesystemError);

} // namespace Canonique::Tazelish
