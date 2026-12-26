// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>

#include "Canonique/Error/Error.hpp"

namespace Canonique::Tazelish
{
    std::string
    FormatDiag(Diag code)
    {
        return fmt::format("E{:04}", static_cast<unsigned>(code));
    }

    const std::vector<DiagnosticInfo> &
    AllDiagnostics()
    {
        static const std::vector<DiagnosticInfo> diagnostics = {
            { Diag::kUnknownCommand,
              "Unknown command",
              "The command line names a command that Tazelish does not have. "
              "Tazelish never forwards an unknown "
              "command to Tazel: `tazelish build //...` is invalid.",
              "Run `tazelish help` for the list of commands. To run Tazel, "
              "invoke the `tazel` entry point, for "
              "example `tazel build //...`." },
            { Diag::kUnknownOption,
              "Unknown option",
              "An argument that starts with `-` is not an option of the "
              "command, or not an option of Tazelish at all.",
              "Run `tazelish help <command>` to see the options of the "
              "command. Option names are case-sensitive." },
            { Diag::kMissingArgument,
              "Missing argument",
              "The command needs an argument, or an option needs a value, that "
              "the command line does not give.",
              "Run `tazelish help <command>` for the syntax of the command." },
            { Diag::kUnexpectedArgument,
              "Unexpected argument",
              "The command line gives more arguments than the command accepts.",
              "Remove the extra arguments; `tazelish help <command>` shows the "
              "syntax." },
            { Diag::kInvalidOptionValue,
              "Invalid option value",
              "An option was given a value outside its allowed set. Option "
              "values are case-sensitive.",
              "Use one of the values listed by `tazelish help <command>`." },
            { Diag::kConflictingOptions,
              "Conflicting options",
              "Two options that exclude each other were given together, for "
              "example `--quiet` with `--verbose` or "
              "`--short` with `--long`.",
              "Keep only one of the conflicting options." },
            { Diag::kOptionNotAllowed,
              "Option not allowed here",
              "The option exists, but not for this command.",
              "Run `tazelish help <command>` to see which options the command "
              "takes." },
            { Diag::kNonRichAlways,
              "`always` requires the rich format",
              "`--color always` and `--progress always` are only valid with "
              "`--message-format rich-stdio`; the "
              "script-friendly and JSONL formats never show color or "
              "interactive progress.",
              "Use `auto` or `never`, or select the rich format." },
            { Diag::kUnknownHelpTopic,
              "Unknown help topic",
              "`tazelish help` was asked about a command that does not exist.",
              "Run `tazelish help` for the list of commands." },
            { Diag::kUnknownDocSubject,
              "Unknown documentation subject",
              "`tazelish doc` was asked for a subject or subtopic that is not "
              "embedded in this executable.",
              "Run `tazelish doc` for the index of subjects." },
            { Diag::kMalformedDiagnosticCode,
              "Malformed diagnostic code",
              "`tazelish explain` needs a code of the form E followed by four "
              "digits, such as E1001.",
              "Write the code with an uppercase E and exactly four digits." },
            { Diag::kUnknownDiagnosticCode,
              "Unknown diagnostic code",
              "The code has the right form but Tazelish does not define it.",
              "Check the code in the message you received; `tazelish doc "
              "diagnostics` lists the ranges." },
            { Diag::kUnsupportedHost,
              "Unsupported host",
              "Tazel and Tazelish support exactly eight hosts: Linux x64 and "
              "ARM64 with glibc or musl, macOS x64 and "
              "ARM64, and Windows x64 and ARM64. This host is none of them, so "
              "nothing is downloaded or installed.",
              "Use a supported host. Tazelish never installs a package built "
              "for another host." },
            { Diag::kHostBelowMinimum,
              "Host version below the minimum",
              "The host's operating system or C library is older than the "
              "minimum that Tazel and Tazelish support: "
              "glibc 2.28, musl 1.2.3, macOS 15 or Windows 10 version 1809.",
              "Upgrade the host. The message names the version found and the "
              "minimum required." },
            { Diag::kHostDetectionFailed,
              "Host detection failed",
              "Tazelish could not determine the host's architecture, C library "
              "or operating system version, so it "
              "cannot choose a package safely.",
              "Run with `--verbose` to see what was probed and report the "
              "problem if the host is supported." },
            { Diag::kAdministratorRequired,
              "Administrator privileges required",
              "Machine-scope changes need administrative privileges (root on "
              "Linux and macOS, an elevated process on "
              "Windows).",
              "Run the command as an administrator, for example with `sudo`, "
              "or use the user scope." },
            { Diag::kMachineScopeUnsupported,
              "Machine scope not supported",
              "Tazelish has no machine scope on this operating system yet. On "
              "Windows, ordinary users may create directories under "
              "%ProgramData%, so one user could put a program there that "
              "another user's `tazel` would run.",
              "Use the user scope: leave out `machine`." },

            { Diag::kInvalidVersion,
              "Invalid version or selector",
              "The value is neither a supported version (MAJOR.MINOR.PATCH, "
              "optionally -alpha.N, -beta.N or -rc.N, "
              "without leading zeros, each number at most 65535) nor one of "
              "the selectors rolling, lts, elts, stable, "
              "alpha, beta and rc. Selectors are case-sensitive.",
              "Write a version such as 1.2.0 or 1.3.0-rc.1, or a selector such "
              "as lts." },
            { Diag::kInvalidVersionEnvironment,
              "Invalid TAZELISH_TAZEL_VERSION",
              "TAZELISH_TAZEL_VERSION is set but does not hold a valid version "
              "or selector. Tazelish does not fall back "
              "to a selection file when the environment variable is invalid.",
              "Fix or unset TAZELISH_TAZEL_VERSION." },
            { Diag::kInvalidSelectionFile,
              "Invalid selection file",
              "A tazelish.txt or config.txt exists but does not contain "
              "exactly one valid version or selector. "
              "Tazelish does not fall back to a lower-priority source.",
              "Rewrite the file with `tazelish use --force <version>` or "
              "`tazelish default --force <version>`." },
            { Diag::kUnreadableSelectionFile,
              "Unreadable selection file",
              "A tazelish.txt or config.txt exists but cannot be read.",
              "Check the file's permissions." },
            { Diag::kNoSelection,
              "No Tazel version selected",
              "None of the selection sources gives a version: no `+<version>` "
              "argument, no TAZELISH_TAZEL_VERSION, no "
              "tazelish.txt in this directory or its parents, and no user "
              "config.txt.",
              "Run `tazelish use <version>` in the project or `tazelish "
              "default <version>` for the user." },
            { Diag::kDestinationExists,
              "Selection file already exists",
              "`tazelish use` and `tazelish default` do not overwrite an "
              "existing file without `--force`.",
              "Add `--force` to replace the file." },
            { Diag::kInvalidAutoInstall,
              "Invalid TAZELISH_AUTO_INSTALL",
              "TAZELISH_AUTO_INSTALL accepts 1, true, 0 or false "
              "(case-insensitive), or must be unset. Any other value "
              "fails closed on every proxy invocation, even when the selected "
              "Tazel is installed.",
              "Set TAZELISH_AUTO_INSTALL to 0 or false to disable automatic "
              "installation, or unset it." },
            { Diag::kVersionNotPublished,
              "Version not published",
              "The verified index does not list the requested version. "
              "Tazelish never substitutes another version.",
              "Run `tazelish remote list` for the published versions." },
            { Diag::kSelectorUnresolved,
              "Selector resolves to no version",
              "The verified index has no eligible version for the selector, "
              "for example no supported LTS release or no "
              "current release candidate.",
              "Choose another selector or a concrete version." },
            { Diag::kVersionNotInstalled,
              "Version not installed",
              "The version is not installed in the selected scope.",
              "Run `tazelish list` (or `tazelish machine list`) to see what is "
              "installed." },
            { Diag::kInvalidSelectorState,
              "Invalid selectors.json",
              "The local selectors.json is not a JSON object that maps "
              "selectors to valid versions.",
              "Remove the damaged file; Tazelish recreates it on the next "
              "installation." },
            { Diag::kSelectorRequiresVersion,
              "A concrete version is required",
              "This command needs a concrete version, not a selector.",
              "Write the exact version, as shown by `tazelish list`." },

            { Diag::kInvalidUrl,
              "Invalid or insecure URL",
              "Tazelish only downloads over HTTPS with certificate "
              "verification. The URL is malformed or not HTTPS.",
              "Nothing to configure: the storage origin is built in. Report "
              "the problem if it persists." },
            { Diag::kConnectionFailed,
              "Connection failed",
              "Tazelish could not connect to the storage server.",
              "Check the network connection. Installed Tazel versions keep "
              "working offline." },
            { Diag::kTlsFailure,
              "TLS failure",
              "The TLS handshake failed or the server certificate could not be "
              "verified for the host name. Tazelish "
              "never bypasses certificate verification.",
              "Check the system's trusted certificate store and the system "
              "clock." },
            { Diag::kHttpStatus,
              "Unexpected HTTP status",
              "The server answered with a status other than success.",
              "Retry later; the message gives the status and URL." },
            { Diag::kUnauthorizedRedirect,
              "Unauthorized redirect",
              "The server redirected to a URL that is not HTTPS or not on an "
              "authorized host. Tazelish does not follow "
              "it.",
              "Report the problem; this may indicate a misconfigured or "
              "hostile network." },
            { Diag::kTooManyRedirects,
              "Too many redirects",
              "The server redirected more than five times.",
              "Report the problem." },
            { Diag::kResponseTooLarge,
              "Response too large",
              "A response exceeded the size Tazelish accepts for it, or the "
              "size the verified metadata declares.",
              "Report the problem; this may indicate a hostile server." },
            { Diag::kMalformedHttp,
              "Malformed HTTP response",
              "The server's response does not follow HTTP/1.1, or the "
              "connection ended before the body was complete.",
              "Retry; report the problem if it persists." },
            { Diag::kInterrupted,
              "Interrupted",
              "The operation was interrupted by a signal before it completed. "
              "Partial downloads and staging "
              "directories were removed; existing installations and "
              "selectors.json are untouched.",
              "Run the command again." },
            { Diag::kNetworkTimeout,
              "Network timeout",
              "The server did not respond in time.",
              "Retry later." },

            { Diag::kMalformedJson,
              "Malformed JSON",
              "A metadata document or local state file is not valid JSON, or "
              "has duplicate keys.",
              "For remote metadata, report the problem; for local state, "
              "remove the damaged file." },
            { Diag::kSchemaMismatch,
              "Schema mismatch",
              "A metadata document names a different `$schema` or an "
              "unsupported `schema_version`.",
              "Update Tazelish if the storage uses a newer schema." },
            { Diag::kInvalidMetadataField,
              "Invalid metadata field",
              "A metadata field is missing, has the wrong type, or holds an "
              "invalid value (version, timestamp, SHA-256, "
              "file name or platform identifier). Malformed metadata is never "
              "treated as a valid release.",
              "Report the problem." },
            { Diag::kInconsistentMetadata,
              "Inconsistent metadata",
              "The metadata contradicts itself or the request: for example a "
              "selector that does not match the "
              "versions, a release family with differing support dates, or a "
              "manifest for another version.",
              "Report the problem." },
            { Diag::kExpiredIndex,
              "Expired index",
              "The signed index is past its `expires_at` time and cannot be "
              "used for online selection.",
              "Retry later; check the system clock." },
            { Diag::kManifestMismatch,
              "Manifest does not match the request",
              "The verified manifest describes another product or version than "
              "the one requested.",
              "Report the problem." },
            { Diag::kPackageUnavailable,
              "No package for this host",
              "The release has no package for this host's platform. Tazelish "
              "does not install a package built for "
              "another host and does not substitute another version.",
              "Choose a version that has a package for this host (`tazelish "
              "remote get <version>`)." },

            { Diag::kSignatureLength,
              "Signature file has the wrong length",
              "A `.sig` file must be exactly 4691 bytes: the 64-byte Ed25519 "
              "signature followed by the 4627-byte "
              "ML-DSA-87 signature.",
              "Retry; if the error persists, report it. Tazelish never accepts "
              "a single signature." },
            { Diag::kEd25519Invalid,
              "Ed25519 signature invalid",
              "The Ed25519 signature does not verify with the embedded trusted "
              "key. Both signatures must be valid; "
              "Tazelish fails closed.",
              "Retry once (the index and its signature may have been fetched "
              "across a publication); otherwise report "
              "it." },
            { Diag::kMlDsa87Invalid,
              "ML-DSA-87 signature invalid",
              "The ML-DSA-87 signature does not verify with the embedded "
              "trusted key. Both signatures must be valid; "
              "Tazelish fails closed.",
              "Retry once; otherwise report it." },
            { Diag::kNoTrustAnchor,
              "No trusted key pair embedded",
              "This executable embeds no trusted Ed25519 and ML-DSA-87 key "
              "pair, so it cannot verify any metadata and "
              "refuses every download.",
              "Use an official Tazelish release, which embeds the production "
              "key pair." },
            { Diag::kIndexRollback,
              "Index rollback rejected",
              "The index's sequence is lower than the last sequence this state "
              "root accepted. Tazelish rejects rolled "
              "back metadata.",
              "Retry later; report the problem if it persists." },
            { Diag::kIndexSequenceReuse,
              "Index sequence reused",
              "The index has the same sequence as the last accepted index but "
              "different content.",
              "Report the problem." },
            { Diag::kDigestMismatch,
              "SHA-256 mismatch",
              "Downloaded or cached bytes do not have the SHA-256 that the "
              "verified metadata declares. They were "
              "deleted and never extracted.",
              "Retry; report the problem if it persists." },
            { Diag::kSizeMismatch,
              "Size mismatch",
              "Downloaded or cached bytes do not have the size that the "
              "verified metadata declares.",
              "Retry; report the problem if it persists." },
            { Diag::kManifestDigestMismatch,
              "Manifest digest mismatch",
              "The manifest's SHA-256 differs from the digest that the signed "
              "index records for the version.",
              "Retry; report the problem if it persists." },
            { Diag::kRotationUnauthenticated,
              "Key rotation not authenticated",
              "A replacement key pair must be signed by both keys of an "
              "already trusted pair.",
              "Report the problem." },
            { Diag::kCryptoFailure,
              "Cryptographic library failure",
              "LibreSSL failed to initialize or to compute a hash.",
              "Retry; report the problem if it persists." },

            { Diag::kArchiveFailure,
              "Archive failure",
              "The package archive could not be read or extracted.",
              "Retry; report the problem if it persists." },
            { Diag::kUnsafeArchiveEntry,
              "Unsafe archive entry",
              "The archive contains an absolute path, a `..` component, a link "
              "that escapes the package, a hard link, "
              "a device file or another entry Tazelish refuses. Nothing was "
              "installed.",
              "Report the problem." },
            { Diag::kInvalidPackageLayout,
              "Invalid package layout",
              "The archive does not have the expected single top-level "
              "directory named after the package, with the "
              "executable under `bin/`.",
              "Report the problem." },
            { Diag::kCorruptInstallation,
              "Corrupt installation",
              "The version directory exists but its executable is missing, "
              "unreadable or not executable. Tazelish does "
              "not overwrite it.",
              "Repair it with `tazelish remove <version>` and `tazelish "
              "install <version>` (or the `machine` "
              "equivalents)." },
            { Diag::kPublishFailed,
              "Installation could not be published",
              "The verified staging directory could not be moved into place. "
              "The previous state is unchanged.",
              "Check free space and permissions of the state root." },

            { Diag::kFilesystemError,
              "Filesystem error",
              "A file or directory operation failed.",
              "The message names the path and the system error." },
            { Diag::kLockFailed,
              "Lock failed",
              "Tazelish could not acquire the interprocess lock of the state "
              "root.",
              "Check the permissions of the state root's tmp directory." },
            { Diag::kCorruptCacheEntry,
              "Corrupt cache entry",
              "A cached download no longer matches its digest. It was deleted "
              "and downloaded again.",
              "Nothing to do; this is a warning." },

            { Diag::kLaunchFailed,
              "Tazel could not be launched",
              "The selected Tazel executable exists but could not be started.",
              "The message gives the system error." },
            { Diag::kAutoInstallDisabled,
              "Selected Tazel not installed",
              "The selected Tazel version is not installed and "
              "TAZELISH_AUTO_INSTALL disables automatic installation.",
              "Run `tazelish install <version>` or unset "
              "TAZELISH_AUTO_INSTALL." },
            { Diag::kAutoInstallFailed,
              "Automatic installation failed",
              "The `tazel` proxy could not install the selected version. "
              "Tazelish never runs another version instead.",
              "See the preceding diagnostic for the cause." },

            { Diag::kNotManagedInstallation,
              "Not a managed Tazelish installation",
              "The running Tazelish is not installed under a Tazelish state "
              "root, so `self` commands cannot tell which "
              "installation to manage.",
              "Install Tazelish with a bootstrap script, or manage it with the "
              "tool that installed it." },
            { Diag::kSelfUpdateUnsupported,
              "Self-management not available",
              "This release of Tazelish cannot yet update or remove itself.",
              "Update or remove Tazelish the way it was installed." },
            { Diag::kEntryPointLinkFailed,
              "Entry point could not be linked",
              "Neither a hard link nor a symbolic link to the Tazelish "
              "executable could be created. Tazelish never "
              "copies the binary instead.",
              "Check the permissions and filesystem of the executable "
              "directory." },
            { Diag::kSelfUpdateFailed,
              "Self-update failed",
              "The new Tazelish could not be published; the previous "
              "installation and entry points were kept.",
              "See the preceding diagnostic for the cause." },

            { Diag::kInternal,
              "Internal error",
              "Tazelish reached a state it does not expect.",
              "Report the problem with the output of `--verbose`." },
        };
        return diagnostics;
    }

    const DiagnosticInfo *
    FindDiagnostic(std::string_view text)
    {
        for (const auto &info : AllDiagnostics())
        {
            if (FormatDiag(info.code) == text)
            {
                return &info;
            }
        }
        return nullptr;
    }

    bool
    IsUsageError(Diag code)
    {
        // Everything about the command line itself, including a version
        // argument that cannot be one.
        return static_cast<unsigned>(code) < 100
               || code == Diag::kInvalidVersion
               || code == Diag::kSelectorRequiresVersion;
    }

} // namespace Canonique::Tazelish
