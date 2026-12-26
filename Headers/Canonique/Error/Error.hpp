// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <tl/expected.hpp>
#include <utility>
#include <vector>

namespace Canonique::Tazelish
{
    /// Persistent diagnostic codes (Architecture.md §8.5). The numeric value is
    /// the four digits after the E. A retired code is never reused for an
    /// unrelated error.
    enum class Diag : std::uint16_t
    {
        // E0000-E0999: CLI and general errors.
        kUnknownCommand = 1,
        kUnknownOption = 2,
        kMissingArgument = 3,
        kUnexpectedArgument = 4,
        kInvalidOptionValue = 5,
        kConflictingOptions = 6,
        kOptionNotAllowed = 7,
        kNonRichAlways = 8,
        kUnknownHelpTopic = 10,
        kUnknownDocSubject = 11,
        kMalformedDiagnosticCode = 12,
        kUnknownDiagnosticCode = 13,
        kUnsupportedHost = 100,
        kHostBelowMinimum = 101,
        kHostDetectionFailed = 102,
        kAdministratorRequired = 103,
        kMachineScopeUnsupported = 104,

        // E1000-E1999: configuration and version resolution.
        kInvalidVersion = 1001,
        kInvalidVersionEnvironment = 1002,
        kInvalidSelectionFile = 1003,
        kUnreadableSelectionFile = 1004,
        kNoSelection = 1005,
        kDestinationExists = 1006,
        kInvalidAutoInstall = 1007,
        kVersionNotPublished = 1008,
        kSelectorUnresolved = 1009,
        kVersionNotInstalled = 1010,
        kInvalidSelectorState = 1011,
        kSelectorRequiresVersion = 1012,

        // E2000-E2999: network and downloads.
        kInvalidUrl = 2001,
        kConnectionFailed = 2002,
        kTlsFailure = 2003,
        kHttpStatus = 2004,
        kUnauthorizedRedirect = 2005,
        kTooManyRedirects = 2006,
        kResponseTooLarge = 2007,
        kMalformedHttp = 2008,
        kInterrupted = 2009,
        kNetworkTimeout = 2010,

        // E3000-E3999: metadata and JSON.
        kMalformedJson = 3001,
        kSchemaMismatch = 3002,
        kInvalidMetadataField = 3003,
        kInconsistentMetadata = 3004,
        kExpiredIndex = 3005,
        kManifestMismatch = 3006,
        kPackageUnavailable = 3007,

        // E4000-E4999: cryptography and integrity.
        kSignatureLength = 4001,
        kEd25519Invalid = 4002,
        kMlDsa87Invalid = 4003,
        kNoTrustAnchor = 4004,
        kIndexRollback = 4005,
        kIndexSequenceReuse = 4006,
        kDigestMismatch = 4007,
        kSizeMismatch = 4008,
        kManifestDigestMismatch = 4009,
        kRotationUnauthenticated = 4010,
        kCryptoFailure = 4011,

        // E5000-E5999: installation and archives.
        kArchiveFailure = 5001,
        kUnsafeArchiveEntry = 5002,
        kInvalidPackageLayout = 5003,
        kCorruptInstallation = 5004,
        kPublishFailed = 5005,

        // E6000-E6999: filesystem and cache.
        kFilesystemError = 6001,
        kLockFailed = 6002,
        kCorruptCacheEntry = 6003,

        // E7000-E7999: proxy and process execution.
        kLaunchFailed = 7001,
        kAutoInstallDisabled = 7002,
        kAutoInstallFailed = 7003,

        // E8000-E8999: Tazelish self-management.
        kNotManagedInstallation = 8001,
        kSelfUpdateUnsupported = 8002,
        kEntryPointLinkFailed = 8003,
        kSelfUpdateFailed = 8004,

        // E9000-E9999: internal errors.
        kInternal = 9001,
    };

    /// The text form of a code: an uppercase E and four digits.
    std::string
    FormatDiag(Diag code);

    /// An application error. Tazelish reports errors as values, never as
    /// exceptions.
    struct Error
    {
        Diag code = Diag::kInternal;
        std::string message;
        /// Additional structured context, written to JSONL records as extra
        /// string fields.
        std::vector<std::pair<std::string, std::string>> context;

        Error &
        With(std::string key, std::string value) &
        {
            context.emplace_back(std::move(key), std::move(value));
            return *this;
        }
        Error &&
        With(std::string key, std::string value) &&
        {
            context.emplace_back(std::move(key), std::move(value));
            return std::move(*this);
        }
    };

    template<class T>
    using Result = tl::expected<T, Error>;
    using Status = tl::expected<void, Error>;

    inline tl::unexpected<Error>
    Fail(Diag code, std::string message)
    {
        return tl::unexpected<Error>(Error{ code, std::move(message), {} });
    }

    inline tl::unexpected<Error>
    Fail(Error error)
    {
        return tl::unexpected<Error>(std::move(error));
    }

    /// The embedded explanation of a diagnostic code (`tazelish explain`).
    struct DiagnosticInfo
    {
        Diag code;
        std::string_view title;
        std::string_view description;
        std::string_view remedy;
    };

    /// Every diagnostic Tazelish can emit, in ascending code order.
    const std::vector<DiagnosticInfo> &
    AllDiagnostics();
    const DiagnosticInfo *
    FindDiagnostic(std::string_view text);

    /// Exit codes in management mode (Architecture.md §8.6).
    enum class ExitCode : std::uint8_t
    {
        kSuccess = 0,
        kFailure = 1,
        kUsage = 2,
    };

    /// Whether an error is a usage error (exit code 2) rather than an execution
    /// failure (exit code 1).
    bool
    IsUsageError(Diag code);

} // namespace Canonique::Tazelish
