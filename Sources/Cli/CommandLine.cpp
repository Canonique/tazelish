// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The hand-written parser of the management command line (Architecture.md §7,
// §8.1). Every accepted command line becomes one typed value; no later stage
// looks at argument text again.

#include <fmt/format.h>
#include <type_traits>

#include "Canonique/Cli/CommandLine.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        /// Command options, collected before the command is known.
        struct CommandOptions
        {
            bool force = false;
            bool user = false;
            bool shortForm = false;
            bool longForm = false;
            std::optional<std::string> output;
        };

        /// An option that takes a value, accepted as `--name value`,
        /// `--name=value` and `--name:value`.
        struct ValueMatch
        {
            bool matched = false;
            std::optional<std::string> value;
        };

        ValueMatch
        MatchValueOption(const std::vector<std::string> &arguments,
                         std::size_t &index,
                         std::string_view name)
        {
            const std::string_view argument = arguments[index];
            if (argument == name)
            {
                if (index + 1 >= arguments.size())
                {
                    return { true, std::nullopt };
                }
                return { true, arguments[++index] };
            }
            if (argument.size() > name.size() && StartsWith(argument, name)
                && (argument[name.size()] == '='
                    || argument[name.size()] == ':'))
            {
                return { true, std::string(argument.substr(name.size() + 1)) };
            }
            return {};
        }

        std::optional<Toggle>
        ParseToggle(std::string_view value)
        {
            if (value == "always")
            {
                return Toggle::kAlways;
            }
            if (value == "auto")
            {
                return Toggle::kAuto;
            }
            if (value == "never")
            {
                return Toggle::kNever;
            }
            return std::nullopt;
        }

        std::optional<MessageFormat>
        ParseFormat(std::string_view value)
        {
            for (const auto format : { MessageFormat::kRichStdio,
                                       MessageFormat::kScriptFriendlyStdio,
                                       MessageFormat::kJsonl })
            {
                if (MessageFormatName(format) == value)
                {
                    return format;
                }
            }
            return std::nullopt;
        }

        struct Scanned
        {
            OutputOptions output;
            CommandOptions options;
            std::vector<std::string> words;
            std::optional<Error> error;
        };

        /// Separates options from command words. Scanning goes on after an
        /// error so that a later --message-format still decides how the error
        /// is shown.
        Scanned
        Scan(const std::vector<std::string> &arguments)
        {
            Scanned scanned;
            bool quiet = false;
            bool verbose = false;
            const auto fail = [&](Diag code, std::string message) {
                if (!scanned.error)
                {
                    scanned.error = Error{ code, std::move(message), {} };
                }
            };
            const auto take = [&](const ValueMatch &match,
                                  std::string_view name,
                                  auto parse,
                                  auto &destination) {
                if (!match.value)
                {
                    fail(Diag::kMissingArgument,
                         fmt::format("{} needs a value", name));
                    return;
                }
                const auto parsed = parse(*match.value);
                if (!parsed)
                {
                    fail(Diag::kInvalidOptionValue,
                         fmt::format("'{}' is not a value of {}",
                                     *match.value,
                                     name));
                    return;
                }
                if constexpr (std::is_assignable_v<decltype(destination),
                                                   decltype(parsed)>)
                {
                    destination = parsed;
                }
                else
                {
                    destination = *parsed;
                }
            };
            for (std::size_t i = 0; i < arguments.size(); ++i)
            {
                const std::string &argument = arguments[i];
                if (argument.size() < 2 || argument.front() != '-')
                {
                    scanned.words.push_back(argument);
                    continue;
                }
                if (argument == "-q" || argument == "--quiet")
                {
                    quiet = true;
                }
                else if (argument == "-V" || argument == "--verbose")
                {
                    verbose = true;
                }
                else if (argument == "--force")
                {
                    scanned.options.force = true;
                }
                else if (argument == "--user")
                {
                    scanned.options.user = true;
                }
                else if (argument == "--short")
                {
                    scanned.options.shortForm = true;
                }
                else if (argument == "--long")
                {
                    scanned.options.longForm = true;
                }
                else if (auto format
                         = MatchValueOption(arguments, i, "--message-format");
                         format.matched)
                {
                    take(format,
                         "--message-format",
                         ParseFormat,
                         scanned.output.format);
                }
                else if (auto color = MatchValueOption(arguments, i, "--color");
                         color.matched)
                {
                    take(color, "--color", ParseToggle, scanned.output.color);
                }
                else if (auto progress
                         = MatchValueOption(arguments, i, "--progress");
                         progress.matched)
                {
                    take(progress,
                         "--progress",
                         ParseToggle,
                         scanned.output.progress);
                }
                else if (auto output
                         = MatchValueOption(arguments, i, "--output");
                         output.matched)
                {
                    if (!output.value)
                    {
                        fail(Diag::kMissingArgument, "--output needs a value");
                    }
                    scanned.options.output = output.value.value_or("");
                }
                else if (auto shortOutput
                         = MatchValueOption(arguments, i, "-o");
                         shortOutput.matched)
                {
                    if (!shortOutput.value)
                    {
                        fail(Diag::kMissingArgument, "-o needs a value");
                    }
                    scanned.options.output = shortOutput.value.value_or("");
                }
                else
                {
                    fail(Diag::kUnknownOption,
                         fmt::format("unknown option '{}'", argument));
                }
            }
            if (quiet && verbose)
            {
                fail(Diag::kConflictingOptions,
                     "--quiet and --verbose exclude each other");
            }
            else if (quiet)
            {
                scanned.output.verbosity = Verbosity::kQuiet;
            }
            else if (verbose)
            {
                scanned.output.verbosity = Verbosity::kVerbose;
            }
            if (scanned.output.format != MessageFormat::kRichStdio
                && (scanned.output.color == Toggle::kAlways
                    || scanned.output.progress == Toggle::kAlways))
            {
                fail(Diag::kNonRichAlways,
                     fmt::format(
                         "`always` is not available with --message-format {}",
                         MessageFormatName(scanned.output.format)));
            }
            return scanned;
        }

        /// Which command options a command takes.
        struct Allowed
        {
            bool force = false;
            bool user = false;
            bool detail = false;
            bool output = false;
        };

        class CommandParser
        {
        public:
            CommandParser(const Scanned &scanned, bool selfCommands)
                : scanned_(scanned)
                , selfCommands_(selfCommands)
            {}

            Result<Command>
            Parse()
            {
                const auto &words = scanned_.words;
                if (words.empty())
                {
                    return Finish(Allowed{},
                                  HelpCommand{ {}, Detail::kMedium });
                }
                const std::string &name = words.front();
                position_ = 1;
                if (name == "install" || name == "update" || name == "remove"
                    || name == "list")
                {
                    return Lifecycle(Scope::kUser, name);
                }
                if (name == "machine")
                {
                    auto sub = Next("machine needs a command: install, update, "
                                    "remove or list");
                    if (!sub)
                    {
                        return Fail(sub.error());
                    }
                    if (*sub != "install" && *sub != "update"
                        && *sub != "remove" && *sub != "list")
                    {
                        return Unknown("machine " + *sub);
                    }
                    return Lifecycle(Scope::kMachine, *sub);
                }
                if (name == "remote")
                {
                    return Remote();
                }
                if (name == "use" || name == "default")
                {
                    auto request = Request();
                    if (!request)
                    {
                        return Fail(request.error());
                    }
                    Allowed allowed;
                    allowed.force = true;
                    return Finish(allowed,
                                  SelectCommand{ name == "default",
                                                 *request,
                                                 scanned_.options.force });
                }
                if (name == "validate")
                {
                    Allowed allowed;
                    allowed.user = true;
                    return Finish(allowed,
                                  ValidateCommand{ scanned_.options.user });
                }
                if (name == "show")
                {
                    return Finish(Allowed{}, ShowCommand{});
                }
                if (name == "version")
                {
                    return Finish(Allowed{}, VersionCommand{});
                }
                if (name == "help" || name == "doc")
                {
                    std::vector<std::string> rest(words.begin() + 1,
                                                  words.end());
                    position_ = words.size();
                    Allowed allowed;
                    allowed.detail = true;
                    if (name == "help")
                    {
                        return Finish(
                            allowed,
                            HelpCommand{ std::move(rest), DetailLevel() });
                    }
                    return Finish(allowed,
                                  DocCommand{ std::move(rest), DetailLevel() });
                }
                if (name == "license")
                {
                    return License();
                }
                if (name == "explain")
                {
                    auto code
                        = Next("explain needs a diagnostic code such as E1001");
                    if (!code)
                    {
                        return Fail(code.error());
                    }
                    Allowed allowed;
                    allowed.detail = true;
                    return Finish(allowed,
                                  ExplainCommand{ *code, DetailLevel() });
                }
                if (name == "shell-completion")
                {
                    return Completion();
                }
                if (name == "self" && selfCommands_)
                {
                    return Self();
                }
                return Unknown(name);
            }

        private:
            static tl::unexpected<Error>
            Unknown(const std::string &name)
            {
                return Fail(
                    Diag::kUnknownCommand,
                    fmt::format("'{}' is not a tazelish command; run `tazelish "
                                "help`, or run Tazel as `tazel`",
                                name));
            }

            Result<std::string>
            Next(std::string_view missing)
            {
                if (position_ >= scanned_.words.size())
                {
                    return Fail(Diag::kMissingArgument, std::string(missing));
                }
                return scanned_.words[position_++];
            }

            Result<VersionRequest>
            Request()
            {
                auto text = Next("a version or selector is missing");
                if (!text)
                {
                    return Fail(text.error());
                }
                return ParseRequest(*text);
            }

            Detail
            DetailLevel() const
            {
                return scanned_.options.shortForm  ? Detail::kShort
                       : scanned_.options.longForm ? Detail::kLong
                                                   : Detail::kMedium;
            }

            /// Checks that nothing is left over and that every given option
            /// belongs to the command.
            Result<Command>
            Finish(const Allowed &allowed, Command command)
            {
                if (position_ < scanned_.words.size())
                {
                    return Fail(Diag::kUnexpectedArgument,
                                fmt::format("unexpected argument '{}'",
                                            scanned_.words[position_]));
                }
                const auto &options = scanned_.options;
                const char *extra
                    = options.force && !allowed.force        ? "--force"
                      : options.user && !allowed.user        ? "--user"
                      : options.shortForm && !allowed.detail ? "--short"
                      : options.longForm && !allowed.detail  ? "--long"
                      : options.output && !allowed.output    ? "--output"
                                                             : nullptr;
                if (extra != nullptr)
                {
                    return Fail(
                        Diag::kOptionNotAllowed,
                        fmt::format("{} is not an option of this command",
                                    extra));
                }
                if (options.shortForm && options.longForm)
                {
                    return Fail(Diag::kConflictingOptions,
                                "--short and --long exclude each other");
                }
                return command;
            }

            Result<Command>
            Lifecycle(Scope scope, const std::string &name)
            {
                if (name == "list")
                {
                    return Finish(Allowed{}, ListCommand{ scope });
                }
                if (name == "update" && position_ >= scanned_.words.size())
                {
                    return Finish(Allowed{},
                                  UpdateCommand{ scope, std::nullopt });
                }
                auto request = Request();
                if (!request)
                {
                    return Fail(request.error());
                }
                if (name == "install")
                {
                    return Finish(Allowed{}, InstallCommand{ scope, *request });
                }
                if (name == "update")
                {
                    return Finish(Allowed{}, UpdateCommand{ scope, *request });
                }
                // Removal is destructive, so it names exactly one version; a
                // selector could mean another one tomorrow.
                const Version *version = request->AsVersion();
                if (version == nullptr)
                {
                    return Fail(Diag::kSelectorRequiresVersion,
                                "remove needs a concrete version, as `tazelish "
                                "list` shows it, not a selector");
                }
                return Finish(Allowed{}, RemoveCommand{ scope, *version });
            }

            Result<Command>
            Remote()
            {
                auto sub = Next("remote needs a command: list or get");
                if (!sub)
                {
                    return Fail(sub.error());
                }
                if (*sub == "list")
                {
                    return Finish(Allowed{}, RemoteListCommand{});
                }
                if (*sub == "get")
                {
                    auto request = Request();
                    if (!request)
                    {
                        return Fail(request.error());
                    }
                    return Finish(Allowed{}, RemoteGetCommand{ *request });
                }
                return Unknown("remote " + *sub);
            }

            Result<Command>
            License()
            {
                LicenseFormat format = LicenseFormat::kText;
                if (const auto &value = scanned_.options.output)
                {
                    if (*value == "md" || *value == "markdown")
                    {
                        format = LicenseFormat::kMarkdown;
                    }
                    else if (*value == "rst")
                    {
                        format = LicenseFormat::kReStructuredText;
                    }
                    else if (*value != "text")
                    {
                        return Fail(
                            Diag::kInvalidOptionValue,
                            fmt::format("'{}' is not a value of --output "
                                        "(text, md, markdown, rst)",
                                        *value));
                    }
                }
                Allowed allowed;
                allowed.output = true;
                return Finish(allowed, LicenseCommand{ format });
            }

            Result<Command>
            Completion()
            {
                auto shell = Next(
                    "shell-completion needs bash, zsh, fish or powershell");
                if (!shell)
                {
                    return Fail(shell.error());
                }
                if (*shell == "bash")
                {
                    return Finish(Allowed{}, CompletionCommand{ Shell::kBash });
                }
                if (*shell == "zsh")
                {
                    return Finish(Allowed{}, CompletionCommand{ Shell::kZsh });
                }
                if (*shell == "fish")
                {
                    return Finish(Allowed{}, CompletionCommand{ Shell::kFish });
                }
                if (*shell == "powershell")
                {
                    return Finish(Allowed{},
                                  CompletionCommand{ Shell::kPowerShell });
                }
                return Fail(Diag::kInvalidOptionValue,
                            fmt::format("'{}' is not a supported shell (bash, "
                                        "zsh, fish, powershell)",
                                        *shell));
            }

            Result<Command>
            Self()
            {
                auto sub
                    = Next("self needs a command: update, remove or purge");
                if (!sub)
                {
                    return Fail(sub.error());
                }
                if (*sub == "update")
                {
                    return Finish(Allowed{},
                                  SelfCommand{ SelfAction::kUpdate });
                }
                if (*sub == "remove")
                {
                    return Finish(Allowed{},
                                  SelfCommand{ SelfAction::kRemove });
                }
                if (*sub == "purge")
                {
                    return Finish(Allowed{}, SelfCommand{ SelfAction::kPurge });
                }
                return Unknown("self " + *sub);
            }

            const Scanned &scanned_;
            bool selfCommands_;
            std::size_t position_ = 0;
        };
    } // namespace

    CommandLine
    ParseCommandLine(const std::vector<std::string> &arguments,
                     bool selfCommands)
    {
        const Scanned scanned = Scan(arguments);
        if (scanned.error)
        {
            return CommandLine{ scanned.output, Fail(*scanned.error) };
        }
        return CommandLine{ scanned.output,
                            CommandParser(scanned, selfCommands).Parse() };
    }

} // namespace Canonique::Tazelish
