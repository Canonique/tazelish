// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <cstring>
#include <fmt/format.h>
#include <fstream>
#include <vector>

#include "Canonique/Host/Host.hpp"
#include "Canonique/Platform/Platform.hpp"
#include "Canonique/Text/Text.hpp"

#if defined(_WIN32)
#    include <windows.h>
#elif defined(__APPLE__)
#    include <sys/sysctl.h>
#    include <sys/utsname.h>
#else
#    include <sys/utsname.h>
#    if defined(__GLIBC__)
#        include <gnu/libc-version.h>
#    endif
#endif

namespace Canonique::Tazelish
{
    namespace
    {
        struct PlatformNames
        {
            HostPlatform platform;
            std::string_view rid;
            std::string_view triple;
        };

        constexpr std::array<PlatformNames, 8> kNames = { {
            { { OsKind::kLinux, Arch::kX64, Libc::kGlibc },
              "linux-x64",
              "x86_64-unknown-linux-gnu" },
            { { OsKind::kLinux, Arch::kArm64, Libc::kGlibc },
              "linux-arm64",
              "aarch64-unknown-linux-gnu" },
            { { OsKind::kLinux, Arch::kX64, Libc::kMusl },
              "linux-musl-x64",
              "x86_64-unknown-linux-musl" },
            { { OsKind::kLinux, Arch::kArm64, Libc::kMusl },
              "linux-musl-arm64",
              "aarch64-unknown-linux-musl" },
            { { OsKind::kMacOs, Arch::kX64, Libc::kNone },
              "osx-x64",
              "x86_64-apple-darwin" },
            { { OsKind::kMacOs, Arch::kArm64, Libc::kNone },
              "osx-arm64",
              "arm64-apple-darwin" },
            { { OsKind::kWindows, Arch::kX64, Libc::kNone },
              "win-x64",
              "x86_64-pc-windows-msvc" },
            { { OsKind::kWindows, Arch::kArm64, Libc::kNone },
              "win-arm64",
              "aarch64-pc-windows-msvc" },
        } };

        const PlatformNames *
        FindNames(const HostPlatform &platform)
        {
            for (const auto &names : kNames)
            {
                if (names.platform == platform)
                {
                    return &names;
                }
            }
            return nullptr;
        }

        bool
        AtLeast(const HostVersion &value, const HostVersion &minimum)
        {
            if (value.major != minimum.major)
            {
                return value.major > minimum.major;
            }
            if (value.minor != minimum.minor)
            {
                return value.minor > minimum.minor;
            }
            return value.patch >= minimum.patch;
        }

#if !defined(_WIN32) && !defined(__APPLE__)
        /// Reads the PT_INTERP of an ELF executable: the dynamic loader of the
        /// host's C library.
        std::optional<std::string>
        ElfInterpreter(const std::filesystem::path &path)
        {
            std::ifstream file(path, std::ios::binary);
            if (!file)
            {
                return std::nullopt;
            }
            std::vector<char> data(1U << 16U);
            file.read(data.data(), static_cast<std::streamsize>(data.size()));
            const auto size = static_cast<std::size_t>(file.gcount());
            data.resize(size);
            if (size < 64
                || std::memcmp(data.data(),
                               "\x7f"
                               "ELF",
                               4)
                       != 0
                || data[4] != 2 || data[5] != 1)
            {
                return std::nullopt; // Only 64-bit little-endian ELF: every
                                     // supported Linux host.
            }
            const auto read64 = [&](std::size_t offset) {
                std::uint64_t value = 0;
                std::memcpy(&value, data.data() + offset, sizeof value);
                return value;
            };
            const auto read16 = [&](std::size_t offset) {
                std::uint16_t value = 0;
                std::memcpy(&value, data.data() + offset, sizeof value);
                return value;
            };
            const auto read32 = [&](std::size_t offset) {
                std::uint32_t value = 0;
                std::memcpy(&value, data.data() + offset, sizeof value);
                return value;
            };
            const std::uint64_t phoff = read64(32);
            const std::uint16_t phentsize = read16(54);
            const std::uint16_t phnum = read16(56);
            for (std::uint16_t i = 0; i < phnum; ++i)
            {
                const std::uint64_t entry
                    = phoff + static_cast<std::uint64_t>(i) * phentsize;
                if (entry + 56 > size)
                {
                    return std::nullopt;
                }
                if (read32(static_cast<std::size_t>(entry)) == 3) // PT_INTERP
                {
                    const std::uint64_t offset
                        = read64(static_cast<std::size_t>(entry) + 8);
                    const std::uint64_t length
                        = read64(static_cast<std::size_t>(entry) + 32);
                    if (offset + length > size || length == 0 || length > 4096)
                    {
                        return std::nullopt;
                    }
                    std::string interpreter(data.data() + offset,
                                            static_cast<std::size_t>(length));
                    while (!interpreter.empty() && interpreter.back() == '\0')
                    {
                        interpreter.pop_back();
                    }
                    return interpreter;
                }
            }
            return std::nullopt;
        }

        Result<HostInfo>
        DetectLinux()
        {
            struct utsname names{};
            if (uname(&names) != 0)
            {
                return Fail(Diag::kHostDetectionFailed, "uname failed");
            }
            HostInfo host;
            host.platform.os = OsKind::kLinux;
            const std::string_view machine = names.machine;
            if (machine == "x86_64" || machine == "amd64")
            {
                host.platform.arch = Arch::kX64;
            }
            else if (machine == "aarch64" || machine == "arm64")
            {
                host.platform.arch = Arch::kArm64;
            }
            else
            {
                return Fail(
                    Diag::kUnsupportedHost,
                    fmt::format("the Linux architecture '{}' is not supported",
                                machine));
            }

            // The host's C library is the one its shell is linked against,
            // whatever this executable was linked with.
            auto interpreter = ElfInterpreter("/bin/sh");
            if (!interpreter)
            {
                return Fail(Diag::kHostDetectionFailed,
                            "could not read the dynamic loader of /bin/sh");
            }
            if (interpreter->find("ld-musl") != std::string::npos)
            {
                host.platform.libc = Libc::kMusl;
                auto output = RunAndCapture(*interpreter, {});
                const auto version
                    = output ? ParseMuslLoaderOutput(*output) : std::nullopt;
                if (!version)
                {
                    return Fail(
                        Diag::kHostDetectionFailed,
                        fmt::format("could not read the musl version from {}",
                                    *interpreter));
                }
                host.version = *version;
            }
            else if (interpreter->find("ld-linux") != std::string::npos)
            {
                host.platform.libc = Libc::kGlibc;
#    if defined(__GLIBC__)
                const auto version = ParseHostVersion(gnu_get_libc_version());
#    else
                auto output = RunAndCapture(*interpreter, { "--version" });
                const auto version
                    = output ? ParseGlibcLoaderOutput(*output) : std::nullopt;
#    endif
                if (!version)
                {
                    return Fail(Diag::kHostDetectionFailed,
                                "could not read the glibc version");
                }
                host.version = *version;
            }
            else
            {
                return Fail(Diag::kUnsupportedHost,
                            fmt::format("the host's C library (loader {}) is "
                                        "neither glibc nor musl",
                                        *interpreter));
            }
            return host;
        }
#endif

#if defined(__APPLE__)
        Result<HostInfo>
        DetectMac()
        {
            HostInfo host;
            host.platform.os = OsKind::kMacOs;
            host.platform.libc = Libc::kNone;
            struct utsname names{};
            if (uname(&names) != 0)
            {
                return Fail(Diag::kHostDetectionFailed, "uname failed");
            }
            const std::string_view machine = names.machine;
            host.platform.arch = machine == "arm64" ? Arch::kArm64 : Arch::kX64;
            int translated = 0;
            std::size_t size = sizeof translated;
            if (sysctlbyname("sysctl.proc_translated",
                             &translated,
                             &size,
                             nullptr,
                             0)
                    == 0
                && translated == 1)
            {
                host.platform.arch = Arch::kArm64; // An x64 build under Rosetta
                                                   // 2 on an ARM64 Mac.
            }
            char product[64] = {};
            size = sizeof product;
            if (sysctlbyname("kern.osproductversion",
                             product,
                             &size,
                             nullptr,
                             0)
                != 0)
            {
                return Fail(Diag::kHostDetectionFailed,
                            "could not read the macOS version");
            }
            const auto version = ParseHostVersion(product);
            if (!version)
            {
                return Fail(
                    Diag::kHostDetectionFailed,
                    fmt::format("could not parse the macOS version '{}'",
                                product));
            }
            host.version = *version;
            return host;
        }
#endif

#if defined(_WIN32)
        Result<HostInfo>
        DetectWindows()
        {
            HostInfo host;
            host.platform.os = OsKind::kWindows;
            host.platform.libc = Libc::kNone;
            USHORT processMachine = 0;
            USHORT nativeMachine = 0;
            using IsWow64Process2Function
                = BOOL(WINAPI *)(HANDLE, USHORT *, USHORT *);
            const auto isWow64Process2
                = reinterpret_cast<IsWow64Process2Function>(
                    reinterpret_cast<void *>(
                        GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                       "IsWow64Process2")));
            if (isWow64Process2 != nullptr
                && isWow64Process2(GetCurrentProcess(),
                                   &processMachine,
                                   &nativeMachine))
            {
                if (nativeMachine == IMAGE_FILE_MACHINE_ARM64)
                {
                    host.platform.arch = Arch::kArm64;
                }
                else if (nativeMachine == IMAGE_FILE_MACHINE_AMD64)
                {
                    host.platform.arch = Arch::kX64;
                }
                else
                {
                    return Fail(
                        Diag::kUnsupportedHost,
                        "the Windows architecture is neither x64 nor ARM64");
                }
            }
            else
            {
                return Fail(Diag::kHostBelowMinimum,
                            "this Windows lacks IsWow64Process2; Windows 10 "
                            "version 1809 is the minimum");
            }
            using RtlGetVersionFunction = LONG(WINAPI *)(PRTL_OSVERSIONINFOW);
            const auto rtlGetVersion = reinterpret_cast<RtlGetVersionFunction>(
                reinterpret_cast<void *>(
                    GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                   "RtlGetVersion")));
            RTL_OSVERSIONINFOW info{};
            info.dwOSVersionInfoSize = sizeof info;
            if (rtlGetVersion == nullptr || rtlGetVersion(&info) != 0)
            {
                return Fail(Diag::kHostDetectionFailed,
                            "could not read the Windows version");
            }
            host.version
                = HostVersion{ static_cast<unsigned>(info.dwMajorVersion),
                               static_cast<unsigned>(info.dwMinorVersion),
                               static_cast<unsigned>(info.dwBuildNumber) };
            return host;
        }
#endif
    } // namespace

    std::string_view
    Rid(const HostPlatform &platform)
    {
        const auto *names = FindNames(platform);
        return names != nullptr ? names->rid : std::string_view{};
    }

    std::string_view
    Triple(const HostPlatform &platform)
    {
        const auto *names = FindNames(platform);
        return names != nullptr ? names->triple : std::string_view{};
    }

    std::optional<HostPlatform>
    PlatformFromRid(std::string_view rid)
    {
        for (const auto &names : kNames)
        {
            if (names.rid == rid)
            {
                return names.platform;
            }
        }
        return std::nullopt;
    }

    std::optional<HostPlatform>
    PlatformFromTriple(std::string_view triple)
    {
        for (const auto &names : kNames)
        {
            if (names.triple == triple)
            {
                return names.platform;
            }
        }
        return std::nullopt;
    }

    std::optional<HostVersion>
    ParseHostVersion(std::string_view text)
    {
        const auto parts = Split(text, '.');
        if (parts.empty() || parts.size() > 3)
        {
            return std::nullopt;
        }
        HostVersion version;
        unsigned *fields[] = { &version.major, &version.minor, &version.patch };
        for (std::size_t i = 0; i < parts.size(); ++i)
        {
            // Host versions may have leading zeros in theory; accept plain
            // digits.
            if (parts[i].empty() || parts[i].size() > 9)
            {
                return std::nullopt;
            }
            unsigned value = 0;
            for (const char c : parts[i])
            {
                if (c < '0' || c > '9')
                {
                    return std::nullopt;
                }
                value = value * 10 + static_cast<unsigned>(c - '0');
            }
            *fields[i] = value;
        }
        return version;
    }

    std::string
    ToString(const HostVersion &version)
    {
        return fmt::format("{}.{}.{}",
                           version.major,
                           version.minor,
                           version.patch);
    }

    HostVersion
    MinimumVersion(const HostPlatform &platform)
    {
        switch (platform.os)
        {
            case OsKind::kLinux:
                return platform.libc == Libc::kMusl ? HostVersion{ 1, 2, 3 }
                                                    : HostVersion{ 2, 28, 0 };
            case OsKind::kMacOs:
                return HostVersion{ 15, 0, 0 };
            case OsKind::kWindows:
                return HostVersion{ 10, 0, 17763 };
        }
        return HostVersion{};
    }

    std::string_view
    VersionSubject(const HostPlatform &platform)
    {
        switch (platform.os)
        {
            case OsKind::kLinux:
                return platform.libc == Libc::kMusl ? "musl" : "glibc";
            case OsKind::kMacOs:
                return "macOS";
            case OsKind::kWindows:
                return "Windows";
        }
        return "host";
    }

    Status
    CheckMinimum(const HostInfo &host)
    {
        const auto minimum = MinimumVersion(host.platform);
        if (AtLeast(host.version, minimum))
        {
            return {};
        }
        const auto subject = VersionSubject(host.platform);
        std::string found = ToString(host.version);
        std::string required = ToString(minimum);
        if (host.platform.os == OsKind::kWindows)
        {
            found = fmt::format("build {}", host.version.patch);
            required = "Windows 10 version 1809 (build 17763)";
            return Fail(
                Error{ Diag::kHostBelowMinimum,
                       fmt::format("this host runs Windows {}, below the "
                                   "minimum {}; nothing was installed",
                                   found,
                                   required),
                       { { "found", ToString(host.version) },
                         { "minimum", ToString(minimum) } } });
        }
        return Fail(Error{ Diag::kHostBelowMinimum,
                           fmt::format("this host has {} {}, below the minimum "
                                       "{} {}; nothing was installed",
                                       subject,
                                       found,
                                       subject,
                                       required),
                           { { "found", found }, { "minimum", required } } });
    }

    std::optional<HostVersion>
    ParseGlibcLoaderOutput(std::string_view text)
    {
        // "ld.so (GNU libc) stable release version 2.28." or "... release
        // version 2.39"
        const auto position = text.find("version ");
        if (position == std::string_view::npos)
        {
            return std::nullopt;
        }
        auto rest = text.substr(position + 8);
        std::size_t end = 0;
        while (end < rest.size()
               && ((rest[end] >= '0' && rest[end] <= '9') || rest[end] == '.'))
        {
            ++end;
        }
        auto number = rest.substr(0, end);
        while (!number.empty() && number.back() == '.')
        {
            number.remove_suffix(1);
        }
        return ParseHostVersion(number);
    }

    std::optional<HostVersion>
    ParseMuslLoaderOutput(std::string_view text)
    {
        const auto position = text.find("Version ");
        if (position == std::string_view::npos)
        {
            return std::nullopt;
        }
        auto rest = text.substr(position + 8);
        std::size_t end = 0;
        while (end < rest.size()
               && ((rest[end] >= '0' && rest[end] <= '9') || rest[end] == '.'))
        {
            ++end;
        }
        return ParseHostVersion(rest.substr(0, end));
    }

    Result<HostInfo>
    DetectHost()
    {
#if defined(_WIN32)
        return DetectWindows();
#elif defined(__APPLE__)
        return DetectMac();
#elif defined(__linux__)
        return DetectLinux();
#else
        return Fail(Diag::kUnsupportedHost,
                    "this operating system is not supported");
#endif
    }

    std::optional<HostPlatform>
    CompiledPlatform()
    {
#if defined(_WIN32) && (defined(_M_ARM64) || defined(__aarch64__))
        return HostPlatform{ OsKind::kWindows, Arch::kArm64, Libc::kNone };
#elif defined(_WIN32)
        return HostPlatform{ OsKind::kWindows, Arch::kX64, Libc::kNone };
#elif defined(__APPLE__) && defined(__aarch64__)
        return HostPlatform{ OsKind::kMacOs, Arch::kArm64, Libc::kNone };
#elif defined(__APPLE__)
        return HostPlatform{ OsKind::kMacOs, Arch::kX64, Libc::kNone };
#elif defined(__linux__) && defined(__GLIBC__) && defined(__aarch64__)
        return HostPlatform{ OsKind::kLinux, Arch::kArm64, Libc::kGlibc };
#elif defined(__linux__) && defined(__GLIBC__) && defined(__x86_64__)
        return HostPlatform{ OsKind::kLinux, Arch::kX64, Libc::kGlibc };
#elif defined(__linux__) && defined(__aarch64__)
        return HostPlatform{ OsKind::kLinux, Arch::kArm64, Libc::kMusl };
#elif defined(__linux__) && defined(__x86_64__)
        return HostPlatform{ OsKind::kLinux, Arch::kX64, Libc::kMusl };
#else
        return std::nullopt;
#endif
    }

} // namespace Canonique::Tazelish
