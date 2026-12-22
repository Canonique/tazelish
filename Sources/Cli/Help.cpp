// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <fmt/format.h>
#include <fmt/ranges.h>

#include "Canonique/Cli/Help.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        constexpr std::string_view kCommonOptions
            = "Common options:\n"
              "  --message-format <format>   rich-stdio (default), "
              "script-friendly-stdio or jsonl\n"
              "  --color <when>              always, auto or never; color in "
              "rich output (default: auto)\n"
              "  --progress <when>           always, auto or never; progress "
              "display (default: auto in rich output)\n"
              "  -q, --quiet                 only warnings, errors and the "
              "result of the command\n"
              "  -V, --verbose               additional diagnostics\n";

        constexpr std::string_view kSeparatorNote
            = "Values may also follow '=' or ':', as in --color=never or "
              "--color:never.\n";

        const std::vector<CommandHelp> &
        CoreCommands()
        {
            static const std::vector<CommandHelp> commands = {
                { "install",
                  "<version>",
                  "Install a Tazel version for the user.",
                  "<version> is a version such as 1.2.0 or 1.3.0-rc.1, or one "
                  "of the selectors rolling, lts, elts, stable, "
                  "alpha, beta and rc. A selector is resolved with the signed "
                  "index and recorded in selectors.json. A usable "
                  "installation is not downloaded again. Other installed "
                  "versions are kept.\n\n"
                  "Example: tazelish install lts" },
                { "update",
                  "[<version>]",
                  "Advance the recorded selectors to their newest versions.",
                  "Without an argument, every selector recorded in the scope "
                  "is resolved again and installed when newer; with "
                  "a selector, only that one. A fixed version is never "
                  "advanced. Older versions are kept.\n\n"
                  "Example: tazelish update stable" },
                { "remove",
                  "<version>",
                  "Remove an installed Tazel version of the user.",
                  "Takes a concrete version, not a selector. Selection files "
                  "and recorded selectors are left as they are, so "
                  "that nothing is redirected to another version silently; the "
                  "`tazel` proxy installs the version again if it "
                  "is selected.\n\nExample: tazelish remove 1.2.0" },
                { "list",
                  "",
                  "List the Tazel versions installed for the user.",
                  "Shows the versions installed for this host, the selectors "
                  "recorded for each, and whether the installation "
                  "is usable. Offline and read-only." },
                { "machine install",
                  "<version>",
                  "Install a Tazel version for every user of the machine.",
                  "As `install`, in the machine state root. Needs "
                  "administrative privileges." },
                { "machine update",
                  "[<version>]",
                  "Advance the recorded selectors of the machine.",
                  "As `update`, in the machine state root. Needs "
                  "administrative privileges." },
                { "machine remove",
                  "<version>",
                  "Remove a Tazel version installed for the machine.",
                  "As `remove`, in the machine state root. Needs "
                  "administrative privileges. No user's own state is "
                  "touched." },
                { "machine list",
                  "",
                  "List the Tazel versions installed for the machine.",
                  "As `list`, for the machine state root. Needs no "
                  "elevation." },
                { "remote list",
                  "",
                  "List the published Tazel versions.",
                  "Reads the signed index. Installs nothing." },
                { "remote get",
                  "<version>",
                  "Show the metadata of a published Tazel version.",
                  "Shows the release channel, support status, release and "
                  "end-of-life times and the host identifiers that "
                  "have a package. Installs nothing.\n\nExample: tazelish "
                  "remote get lts" },
                { "use",
                  "[--force] <version>",
                  "Select the Tazel version of the current directory.",
                  "Writes tazelish.txt in the current directory; an existing "
                  "file is replaced only with --force. It does not "
                  "install anything and never edits a file of a parent "
                  "directory.",
                  "  --force                     replace an existing file\n" },
                { "default",
                  "[--force] <version>",
                  "Select the user's default Tazel version.",
                  "Writes config.txt in the user state root; an existing file "
                  "is replaced only with --force.",
                  "  --force                     replace an existing file\n" },
                { "validate",
                  "[--user]",
                  "Check the selection file in effect.",
                  "Checks tazelish.txt of this directory or a parent, or else "
                  "the user's config.txt; with --user only "
                  "config.txt. The check is local: it does not ask whether the "
                  "version is published.",
                  "  --user                      check only the user's "
                  "config.txt\n" },
                { "show",
                  "",
                  "Show which Tazel would run here.",
                  "Uses TAZELISH_TAZEL_VERSION, tazelish.txt and config.txt as "
                  "the `tazel` proxy does. Offline and "
                  "read-only." },
                { "version",
                  "",
                  "Print Tazelish's version and target triple.",
                  "Works offline." },
                { "help",
                  "[command] [--short|--long]",
                  "Explain a command.",
                  "--short gives the syntax and one line per option, --long "
                  "adds behavior and examples.",
                  "  --short, --long             less or more detail\n" },
                { "doc",
                  "[<subject> [<subtopic...>]] [--short|--long]",
                  "Print the embedded reference documentation.",
                  "Plain Markdown on standard output, offline and read-only. "
                  "`tazelish doc` lists the subjects; `tazelish doc "
                  "cli <command>` documents a command.",
                  "  --short, --long             the summary, or the complete "
                  "page\n" },
                { "license",
                  "[--output|-o text|md|markdown|rst]",
                  "Print the licenses of Tazelish and what it ships with.",
                  "",
                  "  -o, --output <format>       text (default), md, markdown "
                  "or rst\n" },
                { "explain",
                  "EXXXX [--short|--long]",
                  "Explain a diagnostic code.",
                  "--long adds the remedy.\n\nExample: tazelish explain E4002 "
                  "--long",
                  "  --short, --long             the title only, or with the "
                  "remedy\n" },
                { "shell-completion",
                  "bash|zsh|fish|powershell",
                  "Print a shell completion script.",
                  "Example for Zsh: source <(tazelish shell-completion zsh)" },
            };
            return commands;
        }

        std::string
        Syntax(const CommandHelp &command)
        {
            return command.arguments.empty()
                       ? fmt::format("tazelish {}", command.path)
                       : fmt::format("tazelish {} {}",
                                     command.path,
                                     command.arguments);
        }

        std::string
        Overview(const std::vector<CommandHelp> &commands, Detail detail)
        {
            std::string text = "Tazelish manages Tazel installations and "
                               "version selection; as `tazel` it runs the "
                               "selected Tazel.\n\nUsage: tazelish <command> "
                               "[options]\n\nCommands:\n";
            for (const auto &command : commands)
            {
                if (detail == Detail::kShort)
                {
                    text += fmt::format("  {}\n", Syntax(command));
                }
                else
                {
                    text += fmt::format("  {}\n      {}\n",
                                        Syntax(command),
                                        command.summary);
                }
                if (detail == Detail::kLong && !command.details.empty())
                {
                    text += fmt::format("\n{}\n\n", command.details);
                }
            }
            text += '\n';
            text += kCommonOptions;
            if (detail != Detail::kShort)
            {
                text += kSeparatorNote;
            }
            if (detail == Detail::kLong)
            {
                text += "\nThe `tazel` proxy takes a leading +<version> and "
                        "passes every other argument to Tazel. The version "
                        "comes from +<version>, then TAZELISH_TAZEL_VERSION, "
                        "then tazelish.txt here or in a parent "
                        "directory, then config.txt. TAZELISH_AUTO_INSTALL=0 "
                        "disables installing on demand.\n";
            }
            return text;
        }

        std::string
        CommandText(const CommandHelp &command, Detail detail)
        {
            std::string text = fmt::format("Usage: {}\n", Syntax(command));
            if (detail != Detail::kShort)
            {
                text += fmt::format("\n{}\n", command.summary);
            }
            if (detail == Detail::kLong && !command.details.empty())
            {
                text += fmt::format("\n{}\n", command.details);
            }
            if (!command.options.empty())
            {
                text += fmt::format("\nOptions:\n{}", command.options);
            }
            text += '\n';
            text += kCommonOptions;
            if (detail != Detail::kShort)
            {
                text += kSeparatorNote;
            }
            return text;
        }

        /// The first words of the commands, each once, in table order.
        std::vector<std::string_view>
        FirstWords(const std::vector<CommandHelp> &commands)
        {
            std::vector<std::string_view> words;
            for (const auto &command : commands)
            {
                const std::string_view word
                    = command.path.substr(0, command.path.find(' '));
                if (std::find(words.begin(), words.end(), word) == words.end())
                {
                    words.push_back(word);
                }
            }
            return words;
        }

        std::vector<std::string_view>
        SubWords(const std::vector<CommandHelp> &commands,
                 std::string_view group)
        {
            std::vector<std::string_view> words;
            for (const auto &command : commands)
            {
                const auto space = command.path.find(' ');
                if (space != std::string_view::npos
                    && command.path.substr(0, space) == group)
                {
                    words.push_back(command.path.substr(space + 1));
                }
            }
            return words;
        }

        std::string
        Join(const std::vector<std::string_view> &words)
        {
            return fmt::format("{}", fmt::join(words, " "));
        }

        constexpr std::string_view kSelectorWords
            = "stable rolling lts elts alpha beta rc";
        constexpr std::string_view kOptionWords
            = "--message-format --color --progress --quiet --verbose";

        std::string
        Bash(const std::vector<CommandHelp> &commands,
             const std::vector<std::string_view> &subjects)
        {
            std::string text
                = "# tazelish completion for Bash\n"
                  "_tazelish_versions() {\n"
                  "    tazelish list --message-format=script-friendly-stdio "
                  "2>/dev/null | cut -f1\n"
                  "}\n"
                  "_tazelish() {\n"
                  "    local current=\"${COMP_WORDS[COMP_CWORD]}\" words\n"
                  "    case \"${COMP_WORDS[1]}\" in\n";
            for (const auto group : { "machine", "remote", "self" })
            {
                const auto sub = SubWords(commands, group);
                if (!sub.empty())
                {
                    text += fmt::format("    {}) if ((COMP_CWORD == 2)); then "
                                        "words=\"{}\"; else words=\"{} "
                                        "$(_tazelish_versions)\"; fi ;;\n",
                                        group,
                                        Join(sub),
                                        kSelectorWords);
                }
            }
            text += fmt::format(
                "    install|update|remove|use|default) words=\"{} "
                "$(_tazelish_versions)\" ;;\n"
                "    help) words=\"{}\" ;;\n"
                "    doc) words=\"{}\" ;;\n"
                "    explain) words=\"\" ;;\n"
                "    license) words=\"--output text md markdown rst\" ;;\n"
                "    shell-completion) words=\"bash zsh fish powershell\" ;;\n"
                "    *) words=\"\" ;;\n"
                "    esac\n"
                "    ((COMP_CWORD == 1)) && words=\"{}\"\n"
                "    [[ \"$current\" == -* ]] && words=\"{} --force --user "
                "--short --long\"\n"
                "    COMPREPLY=($(compgen -W \"$words\" -- \"$current\"))\n"
                "}}\n"
                "complete -F _tazelish tazelish\n"
                "_tazel_proxy() {{\n"
                "    local current=\"${{COMP_WORDS[COMP_CWORD]}}\"\n"
                "    if ((COMP_CWORD == 1)) && [[ \"$current\" == +* ]]; then\n"
                "        COMPREPLY=($(compgen -P + -W \"{} "
                "$(_tazelish_versions)\" -- \"${{current#+}}\"))\n"
                "    fi\n"
                "}}\n"
                "complete -o default -F _tazel_proxy tazel\n",
                kSelectorWords,
                Join(FirstWords(commands)),
                Join(subjects),
                Join(FirstWords(commands)),
                kOptionWords,
                kSelectorWords);
            return text;
        }

        std::string
        Zsh(const std::vector<CommandHelp> &commands,
            const std::vector<std::string_view> &subjects)
        {
            // Zsh runs Bash completion functions through bashcompinit, so both
            // shells complete the same words. Zsh arrays start at 1, hence
            // KSH_ARRAYS inside the functions.
            std::string text = "# tazelish completion for Zsh\n"
                               "autoload -Uz compinit bashcompinit\n"
                               "(( $+functions[compdef] )) || compinit\n"
                               "bashcompinit\n";
            std::string bash = Bash(commands, subjects);
            for (const auto function :
                 { "_tazelish() {\n", "_tazel_proxy() {\n" })
            {
                const auto position = bash.find(function);
                bash.insert(position + std::string_view(function).size(),
                            "    emulate -L ksh\n");
            }
            return text + bash;
        }

        std::string
        Fish(const std::vector<CommandHelp> &commands,
             const std::vector<std::string_view> &subjects)
        {
            std::string text
                = "# tazelish completion for fish\n"
                  "function __tazelish_versions\n"
                  "    tazelish list --message-format=script-friendly-stdio "
                  "2>/dev/null | cut -f1\n"
                  "end\n"
                  "complete -c tazelish -f\n";
            const auto first = Join(FirstWords(commands));
            text += fmt::format(
                "complete -c tazelish -n __fish_use_subcommand -a '{}'\n",
                first);
            for (const auto group : { "machine", "remote", "self" })
            {
                const auto sub = SubWords(commands, group);
                if (!sub.empty())
                {
                    text += fmt::format(
                        "complete -c tazelish -n '__fish_seen_subcommand_from "
                        "{0}; and not "
                        "__fish_seen_subcommand_from {1}' -a '{1}'\n",
                        group,
                        Join(sub));
                }
            }
            text += fmt::format(
                "complete -c tazelish -n '__fish_seen_subcommand_from install "
                "update remove use default get' "
                "-a '{} (__tazelish_versions)'\n",
                kSelectorWords);
            text += fmt::format("complete -c tazelish -n "
                                "'__fish_seen_subcommand_from help' -a '{}'\n",
                                first);
            text += fmt::format("complete -c tazelish -n "
                                "'__fish_seen_subcommand_from doc' -a '{}'\n",
                                Join(subjects));
            text += "complete -c tazelish -n '__fish_seen_subcommand_from "
                    "shell-completion' -a 'bash zsh fish powershell'\n"
                    "complete -c tazelish -l message-format -x -a 'rich-stdio "
                    "script-friendly-stdio jsonl'\n"
                    "complete -c tazelish -l color -x -a 'always auto never'\n"
                    "complete -c tazelish -l progress -x -a 'always auto "
                    "never'\n"
                    "complete -c tazelish -s q -l quiet\n"
                    "complete -c tazelish -s V -l verbose\n";
            text += fmt::format(
                "complete -c tazel -n '__fish_is_first_arg; and string match "
                "-q -- \"+*\" (commandline -ct)' "
                "-a '+(string split \" \" -- {}) +(__tazelish_versions)'\n",
                kSelectorWords);
            return text;
        }

        std::string
        PowerShell(const std::vector<CommandHelp> &commands,
                   const std::vector<std::string_view> &subjects)
        {
            // Windows PowerShell 5.1 syntax only: no ternary operator and no
            // null coalescing.
            const auto array = [](const std::vector<std::string_view> &words) {
                return words.empty()
                           ? std::string("@()")
                           : fmt::format("@('{}')", fmt::join(words, "','"));
            };
            std::string groups;
            for (const auto group : { "machine", "remote", "self" })
            {
                // A build without self-management must not mention `self` at
                // all.
                if (const auto sub = SubWords(commands, group); !sub.empty())
                {
                    groups += fmt::format("        '{}' = {}\n",
                                          group,
                                          array(sub));
                }
            }
            return fmt::format(
                "# tazelish completion for PowerShell\n"
                "Register-ArgumentCompleter -Native -CommandName tazelish "
                "-ScriptBlock {{\n"
                "    param($wordToComplete, $commandAst, $cursorPosition)\n"
                "    $words = @($commandAst.CommandElements | ForEach-Object "
                "{{ $_.ToString() }})\n"
                "    $count = $words.Count\n"
                "    if ($wordToComplete) {{ $count = $count - 1 }}\n"
                "    $groups = @{{\n{}    }}\n"
                "    $selectors = "
                "@('stable','rolling','lts','elts','alpha','beta','rc')\n"
                "    $candidates = @()\n"
                "    if ($count -le 1) {{ $candidates = {} }}\n"
                "    elseif ($count -eq 2 -and $groups.ContainsKey($words[1])) "
                "{{ $candidates = $groups[$words[1]] }}\n"
                "    elseif ($words[1] -eq 'doc') {{ $candidates = {} }}\n"
                "    elseif ($words[1] -eq 'shell-completion') {{ $candidates "
                "= @('bash','zsh','fish','powershell') }}\n"
                "    else {{ $candidates = $selectors }}\n"
                "    $candidates | Where-Object {{ $_ -like "
                "\"$wordToComplete*\" }} | ForEach-Object {{\n"
                "        New-Object "
                "System.Management.Automation.CompletionResult $_, $_, "
                "'ParameterValue', $_\n"
                "    }}\n"
                "}}\n"
                "Register-ArgumentCompleter -Native -CommandName tazel "
                "-ScriptBlock {{\n"
                "    param($wordToComplete, $commandAst, $cursorPosition)\n"
                "    if ($wordToComplete -like '+*') {{\n"
                "        "
                "@('+stable','+rolling','+lts','+elts','+alpha','+beta','+rc') "
                "|\n"
                "            Where-Object {{ $_ -like \"$wordToComplete*\" }}\n"
                "    }}\n"
                "}}\n",
                groups,
                array(FirstWords(commands)),
                array(subjects));
        }
    } // namespace

    std::vector<CommandHelp>
    AllCommands(const SelfCommands &self)
    {
        std::vector<CommandHelp> commands = CoreCommands();
        commands.insert(commands.end(), self.help.begin(), self.help.end());
        return commands;
    }

    Result<std::string>
    RenderHelp(const std::vector<CommandHelp> &commands,
               const std::vector<std::string> &topic,
               Detail detail)
    {
        if (topic.empty())
        {
            return Overview(commands, detail);
        }
        const std::string path = fmt::format("{}", fmt::join(topic, " "));
        for (const auto &command : commands)
        {
            if (command.path == path)
            {
                return CommandText(command, detail);
            }
        }
        // A group: every command whose first word is the topic.
        std::string text;
        for (const auto &command : commands)
        {
            if (topic.size() == 1 && StartsWith(command.path, path + " "))
            {
                text += fmt::format("{}\n  {}\n",
                                    Syntax(command),
                                    command.summary);
                if (detail == Detail::kLong && !command.details.empty())
                {
                    text += fmt::format("\n{}\n\n", command.details);
                }
            }
        }
        if (!text.empty() && detail != Detail::kShort)
        {
            text += '\n';
            text += kCommonOptions;
            text += kSeparatorNote;
        }
        if (text.empty())
        {
            return Fail(Diag::kUnknownHelpTopic,
                        fmt::format("there is no command '{}'; run `tazelish "
                                    "help` for the list",
                                    path));
        }
        return text;
    }

    std::string
    RenderCompletion(const std::vector<CommandHelp> &commands,
                     Shell shell,
                     const std::vector<std::string_view> &docSubjects)
    {
        switch (shell)
        {
            case Shell::kBash:
                return Bash(commands, docSubjects);
            case Shell::kZsh:
                return Zsh(commands, docSubjects);
            case Shell::kFish:
                return Fish(commands, docSubjects);
            case Shell::kPowerShell:
                return PowerShell(commands, docSubjects);
        }
        return {};
    }

} // namespace Canonique::Tazelish
