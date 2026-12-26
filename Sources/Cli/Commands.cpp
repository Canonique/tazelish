// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The commands of the management command line. They hold no engine of their
// own: they call the components and report what comes back.

#include <algorithm>
#include <cstdio>
#include <fmt/format.h>
#include <fmt/ranges.h>

#include "Canonique/Cli/CommandLine.hpp"
#include "Canonique/Cli/Commands.hpp"
#include "Canonique/Cli/Documents.hpp"
#include "Canonique/Host/Host.hpp"
#include "Canonique/Json/Json.hpp"
#include "Canonique/Output/Output.hpp"
#include "Canonique/Paths/Paths.hpp"
#include "Canonique/Platform/Platform.hpp"
#include "Canonique/Proxy/Proxy.hpp"
#include "Canonique/Remote/Remote.hpp"
#include "Canonique/Selection/Selection.hpp"
#include "Canonique/Store/Selectors.hpp"
#include "Canonique/Store/Store.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        /// The members of a finished writer without the braces, as Reporter
        /// wants them.
        std::string
        Members(const JsonObjectWriter &writer)
        {
            std::string object = writer.Finish();
            return object.substr(1, object.size() - 2);
        }

        std::string
        JsonArray(const std::vector<std::string> &objects)
        {
            return fmt::format("[{}]", fmt::join(objects, ","));
        }

        /// Writes raw bytes to stdout, for output that must not be wrapped or
        /// filtered: documentation and scripts.
        void
        WriteRaw(std::string_view text)
        {
            std::fwrite(text.data(), 1, text.size(), stdout);
            std::fflush(stdout);
        }

        struct Runner
        {
            const Config &config;
            Reporter &reporter;
            const SelfCommands &self;

            Result<Store>
            OpenStore(Scope scope) const
            {
                auto paths = GetScopePaths(scope, config);
                if (!paths)
                {
                    return Fail(paths.error());
                }
                auto host = HostFor(config);
                if (!host)
                {
                    return Fail(host.error());
                }
                InstallCancellationHandlers();
                return Store(config, std::move(*paths), *host, reporter);
            }

            Status
            operator()(const InstallCommand &command) const
            {
                auto store = OpenStore(command.scope);
                if (!store)
                {
                    return Fail(store.error());
                }
                auto outcome = store->Install(command.request);
                if (!outcome)
                {
                    return Fail(outcome.error());
                }
                const std::string version
                    = ToString(outcome->installation.version);
                JsonObjectWriter writer;
                writer.Add("version", version)
                    .Add("scope", ScopeName(command.scope));
                reporter.Success(
                    outcome->alreadyInstalled
                        ? fmt::format(
                              "Tazel {} is already installed ({} scope)",
                              version,
                              ScopeName(command.scope))
                        : fmt::format("Installed Tazel {} ({} scope)",
                                      version,
                                      ScopeName(command.scope)),
                    Members(writer));
                return {};
            }

            Status
            operator()(const UpdateCommand &command) const
            {
                auto store = OpenStore(command.scope);
                if (!store)
                {
                    return Fail(store.error());
                }
                return store->Update(command.request);
            }

            Status
            operator()(const RemoveCommand &command) const
            {
                auto store = OpenStore(command.scope);
                if (!store)
                {
                    return Fail(store.error());
                }
                if (auto removed = store->Remove(command.version); !removed)
                {
                    return removed;
                }
                const std::string version = ToString(command.version);
                JsonObjectWriter writer;
                writer.Add("version", version)
                    .Add("scope", ScopeName(command.scope));
                reporter.Success(fmt::format("Removed Tazel {} ({} scope)",
                                             version,
                                             ScopeName(command.scope)),
                                 Members(writer));
                return {};
            }

            Status
            operator()(const ListCommand &command) const
            {
                auto paths = GetScopePaths(command.scope, config);
                if (!paths)
                {
                    return Fail(paths.error());
                }
                auto host = HostFor(config);
                if (!host)
                {
                    return Fail(host.error());
                }
                auto installations = ListInstallations(*paths, host->platform);
                if (!installations)
                {
                    return Fail(installations.error());
                }
                auto selectors = ReadSelectors(*paths);
                if (!selectors)
                {
                    return Fail(selectors.error());
                }
                ResultTable table;
                table.headers = { "Version", "RID", "Selectors", "Status" };
                std::vector<std::string> objects;
                for (const auto &installation : *installations)
                {
                    std::vector<std::string> names;
                    for (const auto &[selector, version] : *selectors)
                    {
                        if (version == installation.version)
                        {
                            names.emplace_back(SelectorName(selector));
                        }
                    }
                    const std::string version = ToString(installation.version);
                    const std::string rid(Rid(host->platform));
                    const std::string status
                        = installation.healthy ? "ok" : "corrupt";
                    table.rows.push_back(
                        { version,
                          rid,
                          fmt::format("{}", fmt::join(names, ",")),
                          status });
                    JsonObjectWriter writer;
                    writer.Add("version", version)
                        .Add("rid", rid)
                        .AddStrings("selectors", names)
                        .Add("status", status)
                        .Add("path", PathText(installation.directory));
                    objects.push_back(writer.Finish());
                }
                JsonObjectWriter writer;
                writer.Add("scope", ScopeName(command.scope))
                    .AddRaw("versions", JsonArray(objects));
                reporter.ResultTable(
                    command.scope == Scope::kMachine ? "machine list" : "list",
                    table,
                    Members(writer));
                return {};
            }

            Result<TazelIndex>
            FetchIndex() const
            {
                auto paths = GetScopePaths(Scope::kUser, config);
                if (!paths)
                {
                    return Fail(paths.error());
                }
                InstallCancellationHandlers();
                return MetadataClient(config, *paths, reporter)
                    .FetchTazelIndex();
            }

            Status
            operator()(const RemoteListCommand &) const
            {
                auto index = FetchIndex();
                if (!index)
                {
                    return Fail(index.error());
                }
                auto entries = index->versions;
                std::sort(entries.begin(),
                          entries.end(),
                          [](const TazelIndexEntry &left,
                             const TazelIndexEntry &right) {
                              return left.version < right.version;
                          });
                ResultTable table;
                table.headers = { "Version",
                                  "Channel",
                                  "Status",
                                  "Released",
                                  "End of life" };
                std::vector<std::string> objects;
                for (const auto &entry : entries)
                {
                    const std::string version = ToString(entry.version);
                    const std::string channel
                        = entry.channel
                              ? std::string(ChannelName(*entry.channel))
                              : "-";
                    const std::string status
                        = entry.status ? std::string(StatusName(*entry.status))
                                       : "-";
                    const std::string released
                        = FormatRfc3339Utc(entry.releasedAt);
                    const std::string eol
                        = entry.eolAt ? FormatRfc3339Utc(*entry.eolAt) : "-";
                    table.rows.push_back(
                        { version, channel, status, released, eol });
                    JsonObjectWriter writer;
                    writer.Add("version", version);
                    entry.channel ? writer.Add("channel", channel)
                                  : writer.AddNull("channel");
                    entry.status ? writer.Add("status", status)
                                 : writer.AddNull("status");
                    writer.Add("released_at", released);
                    entry.eolAt ? writer.Add("eol_at", eol)
                                : writer.AddNull("eol_at");
                    objects.push_back(writer.Finish());
                }
                JsonObjectWriter writer;
                writer.AddRaw("versions", JsonArray(objects));
                reporter.ResultTable("remote list", table, Members(writer));
                return {};
            }

            Status
            operator()(const RemoteGetCommand &command) const
            {
                auto index = FetchIndex();
                if (!index)
                {
                    return Fail(index.error());
                }
                std::optional<Version> version;
                if (const auto *selector = command.request.AsSelector())
                {
                    version = ResolveSelector(*index, *selector);
                    if (!version)
                    {
                        return Fail(Diag::kSelectorUnresolved,
                                    fmt::format("no published Tazel version is "
                                                "eligible for '{}'",
                                                SelectorName(*selector)));
                    }
                }
                else
                {
                    version = *command.request.AsVersion();
                }
                const std::string text = ToString(*version);
                const TazelIndexEntry *entry = index->Find(*version);
                if (entry == nullptr)
                {
                    return Fail(Diag::kVersionNotPublished,
                                fmt::format("Tazel {} is not published", text));
                }
                auto paths = GetScopePaths(Scope::kUser, config);
                if (!paths)
                {
                    return Fail(paths.error());
                }
                auto manifest = MetadataClient(config, *paths, reporter)
                                    .FetchManifest(Product::kTazel,
                                                   *version,
                                                   entry->manifestSha256);
                if (!manifest)
                {
                    return Fail(manifest.error());
                }
                if (entry->IsEol())
                {
                    reporter.Warning(
                        fmt::format("Tazel {} has reached end of life", text));
                }
                std::vector<std::string> rids;
                for (const auto &artifact : manifest->artifacts)
                {
                    if (artifact.type == ArtifactType::kArchive
                        && artifact.platform)
                    {
                        rids.push_back(*artifact.platform);
                    }
                }
                std::sort(rids.begin(), rids.end());

                std::string lines = fmt::format("version: {}\n", text);
                JsonObjectWriter writer;
                writer.Add("version", text);
                const auto field
                    = [&](std::string_view key,
                          const std::optional<std::string> &value) {
                          lines += fmt::format("{}: {}\n",
                                               key,
                                               value.value_or("-"));
                          value ? writer.Add(key, *value) : writer.AddNull(key);
                      };
                const auto time = [](const std::optional<UnixTime> &value) {
                    return value ? std::optional<std::string>(
                                       FormatRfc3339Utc(*value))
                                 : std::nullopt;
                };
                field("channel",
                      entry->channel ? std::optional<std::string>(
                                           ChannelName(*entry->channel))
                                     : std::nullopt);
                field("status",
                      entry->status ? std::optional<std::string>(
                                          StatusName(*entry->status))
                                    : std::nullopt);
                field("release_family", entry->releaseFamily);
                field("released_at", time(entry->releasedAt));
                field("maintenance_since", time(entry->maintenanceSince));
                field("eol_at", time(entry->eolAt));
                lines += fmt::format("rids: {}\n", fmt::join(rids, " "));
                writer.AddStrings("rids", rids);
                reporter.Result("remote get", lines, Members(writer));
                return {};
            }

            Status
            operator()(const SelectCommand &command) const
            {
                fs::path file;
                if (command.userDefault)
                {
                    auto paths = GetScopePaths(Scope::kUser, config);
                    if (!paths)
                    {
                        return Fail(paths.error());
                    }
                    if (auto layout = EnsureStateLayout(*paths); !layout)
                    {
                        return layout;
                    }
                    file = paths->ConfigFile();
                }
                else
                {
                    auto directory = CurrentDirectory();
                    if (!directory)
                    {
                        return Fail(directory.error());
                    }
                    file = *directory / PathFromText(kSelectionFileName);
                }
                const std::string value = ToString(command.request);
                const std::string content = value + "\n";
                auto written
                    = command.force
                          ? WriteFileAtomic(file, content, command.userDefault)
                          : CreateFileExclusive(file,
                                                content,
                                                command.userDefault);
                if (!written)
                {
                    return written;
                }
                JsonObjectWriter writer;
                writer.Add("selection", value).Add("file", PathText(file));
                reporter.Success(
                    fmt::format("Selected {} in {}", value, PathText(file)),
                    Members(writer));
                return {};
            }

            Status
            operator()(const ValidateCommand &command) const
            {
                auto paths = GetScopePaths(Scope::kUser, config);
                if (!paths)
                {
                    return Fail(paths.error());
                }
                std::optional<Selection> selection;
                if (command.userOnly)
                {
                    auto request = ReadSelectionFile(paths->ConfigFile());
                    if (!request)
                    {
                        return Fail(request.error());
                    }
                    const std::optional<VersionRequest> &parsed = *request;
                    if (parsed)
                    {
                        selection = Selection{ *parsed,
                                               SelectionSource::kUserConfig,
                                               paths->ConfigFile() };
                    }
                }
                else
                {
                    auto directory = CurrentDirectory();
                    if (!directory)
                    {
                        return Fail(directory.error());
                    }
                    auto found = FindFileSelection(*directory, *paths);
                    if (!found)
                    {
                        return Fail(found.error());
                    }
                    selection = *found;
                }
                if (!selection)
                {
                    return Fail(Diag::kNoSelection,
                                command.userOnly ? "there is no user config.txt"
                                                 : "there is no tazelish.txt "
                                                   "or config.txt to validate");
                }
                const std::string value = ToString(selection->request);
                const std::string file
                    = PathText(selection->file.value_or(paths->ConfigFile()));
                JsonObjectWriter writer;
                writer.Add("valid", true)
                    .Add("selection", value)
                    .Add("file", file);
                reporter.Result("validate",
                                fmt::format("{}: {} is valid", file, value),
                                Members(writer));
                return {};
            }

            Status
            operator()(const ShowCommand &) const
            {
                auto user = GetScopePaths(Scope::kUser, config);
                if (!user)
                {
                    return Fail(user.error());
                }
                // Without a machine scope there is the user's alone to read.
                auto machine = GetScopePaths(
                    config.machineScope ? Scope::kMachine : Scope::kUser,
                    config);
                if (!machine)
                {
                    return Fail(machine.error());
                }
                auto directory = CurrentDirectory();
                if (!directory)
                {
                    return Fail(directory.error());
                }
                auto effective
                    = FindSelection(std::nullopt,
                                    GetEnvironment(kVersionEnvironment),
                                    *directory,
                                    *user);
                if (!effective)
                {
                    return Fail(effective.error());
                }
                const std::optional<Selection> &selection = *effective;
                if (!selection)
                {
                    return Fail(Diag::kNoSelection,
                                "no Tazel version is selected; run `tazelish "
                                "use <version>` in the project "
                                "or `tazelish default <version>`");
                }
                auto host = HostFor(config);
                if (!host)
                {
                    return Fail(host.error());
                }
                const VersionRequest &request = selection->request;
                std::optional<Version> version;
                if (const auto *fixed = request.AsVersion())
                {
                    version = *fixed;
                }
                else
                {
                    for (const ScopePaths *scope : { &*user, &*machine })
                    {
                        auto selectors = ReadSelectors(*scope);
                        if (!selectors)
                        {
                            return Fail(selectors.error());
                        }
                        if (const auto found
                            = selectors->find(*request.AsSelector());
                            found != selectors->end())
                        {
                            version = found->second;
                            break;
                        }
                    }
                }
                std::optional<Installation> installation;
                if (version)
                {
                    for (const ScopePaths *scope : { &*user, &*machine })
                    {
                        installation = FindInstallation(*scope,
                                                        host->platform,
                                                        *version);
                        if (installation)
                        {
                            break;
                        }
                    }
                }

                const std::string value = ToString(request);
                const std::string source(
                    SelectionSourceName(selection->source));
                const std::string status = !installation ? "not-installed"
                                           : installation->healthy ? "ok"
                                                                   : "corrupt";
                std::string lines
                    = fmt::format("selection: {}\nsource: {}\n", value, source);
                JsonObjectWriter writer;
                writer.Add("selection", value).Add("source", source);
                const auto field = [&](std::string_view key,
                                       const std::optional<std::string> &text,
                                       std::string_view absent) {
                    lines += fmt::format("{}: {}\n",
                                         key,
                                         text ? *text : std::string(absent));
                    text ? writer.Add(key, *text) : writer.AddNull(key);
                };
                field("file",
                      selection->file
                          ? std::optional(PathText(*selection->file))
                          : std::nullopt,
                      "-");
                field("version",
                      version ? std::optional(ToString(*version))
                              : std::nullopt,
                      "unresolved; `tazel` resolves and installs it");
                field("scope",
                      installation ? std::optional<std::string>(
                                         ScopeName(installation->scope))
                                   : std::nullopt,
                      "-");
                field("executable",
                      installation
                          ? std::optional(PathText(installation->executable))
                          : std::nullopt,
                      "not installed");
                lines += fmt::format("status: {}\n", status);
                writer.Add("status", status);
                reporter.Result("show", lines, Members(writer));
                return {};
            }

            Status
            operator()(const VersionCommand &) const
            {
                const auto platform = CompiledPlatform();
                const std::string_view triple
                    = platform ? Triple(*platform)
                               : std::string_view("unknown");
                JsonObjectWriter writer;
                writer.Add("version", kTazelishVersion).Add("triple", triple);
                reporter.Result(
                    "version",
                    fmt::format("tazelish {} ({})", kTazelishVersion, triple),
                    Members(writer));
                return {};
            }

            Status
            operator()(const HelpCommand &command) const
            {
                auto text = RenderHelp(AllCommands(self),
                                       command.topic,
                                       command.detail);
                if (!text)
                {
                    return Fail(text.error());
                }
                JsonObjectWriter writer;
                writer.Add("text", *text);
                reporter.Result("help", *text, Members(writer));
                return {};
            }

            Status
            operator()(const DocCommand &command) const
            {
                auto text = RenderDoc(AllCommands(self),
                                      command.subject,
                                      command.detail);
                if (!text)
                {
                    return Fail(text.error());
                }
                WriteRaw(*text);
                return {};
            }

            Status
            operator()(const LicenseCommand &command) const
            {
                const std::string text = RenderLicenses(command.format);
                if (reporter.Options().format == MessageFormat::kJsonl)
                {
                    JsonObjectWriter writer;
                    writer.Add("text", text);
                    reporter.Result("license", {}, Members(writer));
                    return {};
                }
                WriteRaw(text);
                return {};
            }

            Status
            operator()(const ExplainCommand &command) const
            {
                const std::string &code = command.code;
                const bool wellFormed
                    = code.size() == 5 && code.front() == 'E'
                      && std::all_of(code.begin() + 1, code.end(), [](char c) {
                             return c >= '0' && c <= '9';
                         });
                if (!wellFormed)
                {
                    return Fail(Diag::kMalformedDiagnosticCode,
                                fmt::format("'{}' is not a diagnostic code: "
                                            "write E and four digits",
                                            code));
                }
                const DiagnosticInfo *info = FindDiagnostic(code);
                if (info == nullptr)
                {
                    return Fail(
                        Diag::kUnknownDiagnosticCode,
                        fmt::format("{} is not a Tazelish diagnostic code",
                                    code));
                }
                std::string text = fmt::format("{}: {}", code, info->title);
                JsonObjectWriter writer;
                writer.Add("code", code).Add("title", info->title);
                if (command.detail != Detail::kShort)
                {
                    text += fmt::format("\n\n{}", info->description);
                    writer.Add("description", info->description);
                }
                if (command.detail == Detail::kLong)
                {
                    text += fmt::format("\n\nRemedy: {}", info->remedy);
                    writer.Add("remedy", info->remedy);
                }
                reporter.Result("explain", text, Members(writer));
                return {};
            }

            Status
            operator()(const CompletionCommand &command) const
            {
                const std::string script = RenderCompletion(AllCommands(self),
                                                            command.shell,
                                                            DocSubjects());
                if (reporter.Options().format == MessageFormat::kJsonl)
                {
                    JsonObjectWriter writer;
                    writer.Add("script", script);
                    reporter.Result("shell-completion", {}, Members(writer));
                    return {};
                }
                WriteRaw(script);
                return {};
            }

            Status
            operator()(const SelfCommand &command) const
            {
                return self.run(command.action);
            }
        };

        /// The console as Tazelish needs it, for as long as it runs.
        struct ConsoleSession
        {
            ConsoleSession()
            {
                PrepareConsole();
            }
            ConsoleSession(const ConsoleSession &) = delete;
            ConsoleSession &
            operator=(const ConsoleSession &) = delete;
            ~ConsoleSession()
            {
                RestoreConsole();
            }
        };
    } // namespace

    int
    RunManagement(const Config &config,
                  const std::vector<std::string> &arguments,
                  const SelfCommands &self)
    {
        const CommandLine line
            = ParseCommandLine(arguments, static_cast<bool>(self.run));
        Reporter reporter(line.output);
        Status status;
        const bool documentation
            = line.command && std::holds_alternative<DocCommand>(*line.command);
        if (!line.command)
        {
            status = Fail(line.command.error());
        }
        else
        {
            status
                = std::visit(Runner{ config, reporter, self }, *line.command);
        }
        if (status)
        {
            return CancellationRequested()
                       ? CancellationExitStatus()
                       : static_cast<int>(ExitCode::kSuccess);
        }
        if (documentation)
        {
            // Standard output of `doc` is Markdown only, so its errors go to
            // standard error in every format (Architecture.md §7.2).
            Reporter(line.output, true).Error(status.error());
        }
        else
        {
            reporter.Error(status.error());
        }
        if (status.error().code == Diag::kInterrupted
            || CancellationRequested())
        {
            return CancellationExitStatus();
        }
        return static_cast<int>(IsUsageError(status.error().code)
                                    ? ExitCode::kUsage
                                    : ExitCode::kFailure);
    }

    int
    RunTazelish(const Config &config,
                int argc,
                char **argv,
                const SelfCommands &self)
    {
        const ConsoleSession console;
        auto all = ProgramArguments(argc, argv);
        if (!all)
        {
            Reporter(OutputOptions{}, true).Error(all.error());
            return static_cast<int>(ExitCode::kUsage);
        }
        std::vector<std::string> arguments = std::move(*all);
        std::string name;
        if (!arguments.empty())
        {
            name = PathText(PathFromText(arguments.front()).filename());
            arguments.erase(arguments.begin());
        }
#if defined(_WIN32)
        // File names do not differ by case there.
        name = ToLowerAscii(name);
#endif
        if (EndsWith(ToLowerAscii(name), ".exe"))
        {
            name.resize(name.size() - 4);
        }
        if (name == "tazel")
        {
            return RunProxy(config, std::move(arguments));
        }
        return RunManagement(config, arguments, self);
    }

} // namespace Canonique::Tazelish
