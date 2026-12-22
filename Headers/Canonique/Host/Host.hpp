// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "Canonique/Error/Error.hpp"

namespace Canonique::Tazelish
{
    enum class OsKind : std::uint8_t
    {
        kLinux,
        kMacOs,
        kWindows,
    };

    enum class Arch : std::uint8_t
    {
        kX64,
        kArm64,
    };

    enum class Libc : std::uint8_t
    {
        kNone,
        kGlibc,
        kMusl,
    };

    /// One of the eight supported host combinations (Architecture.md §2).
    struct HostPlatform
    {
        OsKind os = OsKind::kLinux;
        Arch arch = Arch::kX64;
        Libc libc = Libc::kGlibc;

        bool
        operator==(const HostPlatform &other) const
        {
            return os == other.os && arch == other.arch && libc == other.libc;
        }
    };

    inline constexpr std::array<HostPlatform, 8> kSupportedPlatforms = { {
        { OsKind::kLinux, Arch::kX64, Libc::kGlibc },
        { OsKind::kLinux, Arch::kArm64, Libc::kGlibc },
        { OsKind::kLinux, Arch::kX64, Libc::kMusl },
        { OsKind::kLinux, Arch::kArm64, Libc::kMusl },
        { OsKind::kMacOs, Arch::kX64, Libc::kNone },
        { OsKind::kMacOs, Arch::kArm64, Libc::kNone },
        { OsKind::kWindows, Arch::kX64, Libc::kNone },
        { OsKind::kWindows, Arch::kArm64, Libc::kNone },
    } };

    /// The Tazel runtime identifier, such as linux-musl-arm64.
    std::string_view
    Rid(const HostPlatform &platform);
    /// The Tazelish Clang target triple, such as aarch64-unknown-linux-musl.
    std::string_view
    Triple(const HostPlatform &platform);
    std::optional<HostPlatform>
    PlatformFromRid(std::string_view rid);
    std::optional<HostPlatform>
    PlatformFromTriple(std::string_view triple);

    /// A dotted version of the OS or C library (up to three numbers; missing
    /// numbers are zero).
    struct HostVersion
    {
        unsigned major = 0;
        unsigned minor = 0;
        unsigned patch = 0;
    };

    std::optional<HostVersion>
    ParseHostVersion(std::string_view text);
    std::string
    ToString(const HostVersion &version);

    struct HostInfo
    {
        HostPlatform platform;
        /// glibc or musl version on Linux, the product version on macOS,
        /// and 10.0.<build> on Windows.
        HostVersion version;
    };

    /// The minimum of Architecture.md §2.1 for the platform: glibc 2.28,
    /// musl 1.2.3, macOS 15, Windows 10.0.17763.
    HostVersion
    MinimumVersion(const HostPlatform &platform);
    /// A human-readable name of what the version measures: "glibc", "musl",
    /// "macOS" or "Windows".
    std::string_view
    VersionSubject(const HostPlatform &platform);

    /// Refuses a host below the minimum (E0101), naming the version found and
    /// the minimum.
    Status
    CheckMinimum(const HostInfo &host);

    /// Parses the version in what the glibc dynamic loader prints for --version
    /// ("... release version 2.28.").
    std::optional<HostVersion>
    ParseGlibcLoaderOutput(std::string_view text);

    /// Parses the version line that the musl dynamic loader prints
    /// ("Version 1.2.3").
    std::optional<HostVersion>
    ParseMuslLoaderOutput(std::string_view text);

    /// Detects the actual host: architecture (also under emulation), Linux C
    /// library and version. Unsupported hosts are E0100; failures to probe are
    /// E0102.
    Result<HostInfo>
    DetectHost();

    /// The platform this executable was compiled for.
    std::optional<HostPlatform>
    CompiledPlatform();

} // namespace Canonique::Tazelish
