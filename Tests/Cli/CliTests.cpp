// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "Canonique/Cli/CommandLine.hpp"
#include "Canonique/Cli/Documents.hpp"
#include "Canonique/Cli/Help.hpp"
#include "Canonique/Config/Config.hpp"
#include "Canonique/Text/Text.hpp"
#include "Tests/Support/Expect.hpp"

namespace Tazelish = Canonique::Tazelish;
using Tazelish::Detail;
using Tazelish::Diag;
using Tazelish::MessageFormat;

namespace
{
    using Words = std::vector<std::string>;

    template<class Expected>
    Expected
    Parsed(const Words &words)
    {
        auto line = Tazelish::ParseCommandLine(words, true);
        REQUIRE_OK(line.command);
        REQUIRE(std::holds_alternative<Expected>(*line.command));
        return std::get<Expected>(*line.command);
    }

    Tazelish::SelfCommands
    NoSelf()
    {
        return {};
    }

    Tazelish::SelfCommands
    WithSelf()
    {
        Tazelish::SelfCommands self;
        self.help = { { "self update", "", "Update Tazelish.", "" } };
        self.run = [](Tazelish::SelfAction) -> Tazelish::Status {
            return {};
        };
        return self;
    }
} // namespace

TEST_CASE("every command becomes one typed value", "[cli]")
{
    const auto install = Parsed<Tazelish::InstallCommand>({ "install", "lts" });
    CHECK(install.scope == Tazelish::Scope::kUser);
    CHECK(Tazelish::ToString(install.request) == "lts");
    CHECK(Parsed<Tazelish::InstallCommand>({ "machine", "install", "1.2.3" })
              .scope
          == Tazelish::Scope::kMachine);
    CHECK_FALSE(
        Parsed<Tazelish::UpdateCommand>({ "update" }).request.has_value());
    CHECK(Parsed<Tazelish::UpdateCommand>({ "machine", "update", "rc" })
              .request.has_value());
    CHECK(Tazelish::ToString(
              Parsed<Tazelish::RemoveCommand>({ "remove", "1.2.3" }).version)
          == "1.2.3");
    CHECK(Parsed<Tazelish::ListCommand>({ "machine", "list" }).scope
          == Tazelish::Scope::kMachine);
    Parsed<Tazelish::RemoteListCommand>({ "remote", "list" });
    Parsed<Tazelish::RemoteGetCommand>({ "remote", "get", "stable" });
    CHECK(Parsed<Tazelish::SelectCommand>({ "use", "--force", "1.0.0" }).force);
    CHECK(Parsed<Tazelish::SelectCommand>({ "default", "1.0.0", "--force" })
              .userDefault);
    CHECK(Parsed<Tazelish::ValidateCommand>({ "validate", "--user" }).userOnly);
    Parsed<Tazelish::ShowCommand>({ "show" });
    Parsed<Tazelish::VersionCommand>({ "version" });
    CHECK(Parsed<Tazelish::HelpCommand>({}).topic.empty());
    CHECK(Parsed<Tazelish::HelpCommand>({ "help", "remote", "get", "--short" })
              .detail
          == Detail::kShort);
    CHECK(Parsed<Tazelish::DocCommand>({ "doc", "cli", "install", "--long" })
              .subject
          == Words{ "cli", "install" });
    CHECK(Parsed<Tazelish::LicenseCommand>({ "license", "-o", "md" }).format
          == Tazelish::LicenseFormat::kMarkdown);
    CHECK(Parsed<Tazelish::LicenseCommand>({ "license", "--output:rst" }).format
          == Tazelish::LicenseFormat::kReStructuredText);
    CHECK(Parsed<Tazelish::ExplainCommand>({ "explain", "E4002", "--long" })
              .detail
          == Detail::kLong);
    CHECK(Parsed<Tazelish::CompletionCommand>(
              { "shell-completion", "powershell" })
              .shell
          == Tazelish::Shell::kPowerShell);
    CHECK(Parsed<Tazelish::SelfCommand>({ "self", "purge" }).action
          == Tazelish::SelfAction::kPurge);
}

TEST_CASE("output options take three separators and the last value wins",
          "[cli]")
{
    for (const Words &words : { Words{ "list", "--message-format", "jsonl" },
                                Words{ "--message-format=jsonl", "list" },
                                Words{ "list", "--message-format:jsonl" },
                                Words{ "--message-format",
                                       "rich-stdio",
                                       "list",
                                       "--message-format=jsonl" } })
    {
        const auto line = Tazelish::ParseCommandLine(words, true);
        REQUIRE_OK(line.command);
        CHECK(line.output.format == MessageFormat::kJsonl);
    }
    const auto quiet = Tazelish::ParseCommandLine(
        { "list", "-q", "--quiet", "--color:never" },
        true);
    REQUIRE_OK(quiet.command);
    CHECK(quiet.output.verbosity == Tazelish::Verbosity::kQuiet);
    CHECK(quiet.output.color == Tazelish::Toggle::kNever);
}

TEST_CASE("usage errors have their own codes and exit status", "[cli]")
{
    const std::vector<std::pair<Words, Diag>> cases = {
        { { "bogus" }, Diag::kUnknownCommand },
        { { "Install", "1.0.0" }, Diag::kUnknownCommand },
        { { "build", "//..." }, Diag::kUnknownCommand },
        { { "machine", "show" }, Diag::kUnknownCommand },
        { { "machine" }, Diag::kMissingArgument },
        { { "install" }, Diag::kMissingArgument },
        { { "install", "1.0" }, Diag::kInvalidVersion },
        { { "install", "1.0.0", "2.0.0" }, Diag::kUnexpectedArgument },
        { { "list", "--force" }, Diag::kOptionNotAllowed },
        { { "install", "1.0.0", "--user" }, Diag::kOptionNotAllowed },
        { { "--short" }, Diag::kOptionNotAllowed },
        { { "remove", "lts" }, Diag::kSelectorRequiresVersion },
        { { "list", "--nope" }, Diag::kUnknownOption },
        { { "list", "-x" }, Diag::kUnknownOption },
        { { "version", "--version" }, Diag::kUnknownOption },
        { { "list", "--color" }, Diag::kMissingArgument },
        { { "list", "--color=sometimes" }, Diag::kInvalidOptionValue },
        { { "list", "--message-format=json" }, Diag::kInvalidOptionValue },
        { { "list", "-q", "-V" }, Diag::kConflictingOptions },
        { { "explain", "E1001", "--short", "--long" },
          Diag::kConflictingOptions },
        { { "list", "--message-format=jsonl", "--color=always" },
          Diag::kNonRichAlways },
        { { "list",
            "--progress=always",
            "--message-format=script-friendly-stdio" },
          Diag::kNonRichAlways },
    };
    for (const auto &[words, code] : cases)
    {
        INFO((words.empty() ? std::string()
                            : words.front() + " " + words.back()));
        const auto line = Tazelish::ParseCommandLine(words, true);
        REQUIRE_FAILS(line.command, code);
        CHECK(Tazelish::IsUsageError(line.command.error().code));
    }
}

TEST_CASE("a build without self-management does not know `self`", "[cli]")
{
    REQUIRE_FAILS(
        Tazelish::ParseCommandLine({ "self", "update" }, false).command,
        Diag::kUnknownCommand);

    const auto without = Tazelish::AllCommands(NoSelf());
    const auto with = Tazelish::AllCommands(WithSelf());
    for (const auto &command : without)
    {
        CHECK_FALSE(Tazelish::StartsWith(command.path, "self"));
    }
    const std::string marker = "self update";
    auto overview = Tazelish::RenderHelp(without, {}, Detail::kLong);
    REQUIRE_OK(overview);
    CHECK(overview->find(marker) == std::string::npos);
    CHECK(Tazelish::RenderHelp(with, {}, Detail::kLong)->find(marker)
          != std::string::npos);
    for (const auto shell : { Tazelish::Shell::kBash,
                              Tazelish::Shell::kZsh,
                              Tazelish::Shell::kFish,
                              Tazelish::Shell::kPowerShell })
    {
        const std::string script
            = Tazelish::RenderCompletion(without,
                                         shell,
                                         Tazelish::DocSubjects());
        CHECK(script.find("self") == std::string::npos);
        CHECK(script.find("shell-completion") != std::string::npos);
    }
}

TEST_CASE("every command has help at every level", "[cli]")
{
    const auto commands = Tazelish::AllCommands(NoSelf());
    for (const auto &command : commands)
    {
        const std::string path(command.path);
        INFO(path);
        Words topic;
        for (const auto word : Tazelish::Split(command.path, ' '))
        {
            topic.emplace_back(word);
        }
        for (const auto detail :
             { Detail::kShort, Detail::kMedium, Detail::kLong })
        {
            auto help = Tazelish::RenderHelp(commands, topic, detail);
            REQUIRE_OK(help);
            CHECK(help->find("tazelish " + path) != std::string::npos);
        }
        // Everything `help` documents is also a `doc cli` page, and the parser
        // knows the words.
        Words subject = { "cli" };
        subject.insert(subject.end(), topic.begin(), topic.end());
        REQUIRE_OK(Tazelish::RenderDoc(commands, subject, Detail::kMedium));
        const auto line = Tazelish::ParseCommandLine(topic, true);
        if (!line.command)
        {
            CHECK(static_cast<int>(line.command.error().code)
                  != static_cast<int>(Diag::kUnknownCommand));
        }
    }
    REQUIRE_OK(Tazelish::RenderHelp(commands, { "remote" }, Detail::kMedium));
    REQUIRE_FAILS(
        Tazelish::RenderHelp(commands, { "nothing" }, Detail::kMedium),
        Diag::kUnknownHelpTopic);
}

TEST_CASE("documentation is Markdown without escape codes or dead links",
          "[cli]")
{
    const auto commands = Tazelish::AllCommands(NoSelf());
    const auto subjects = Tazelish::DocSubjects();
    CHECK(subjects.size() >= 8);
    for (const auto subject : subjects)
    {
        INFO(std::string(subject));
        for (const auto detail :
             { Detail::kShort, Detail::kMedium, Detail::kLong })
        {
            auto page = Tazelish::RenderDoc(commands,
                                            { std::string(subject) },
                                            detail);
            REQUIRE_OK(page);
            CHECK(Tazelish::StartsWith(*page, "# "));
            CHECK_FALSE(Tazelish::ContainsAnsi(*page));
            CHECK(page->find(".md)") == std::string::npos);
            CHECK(page->find("SPDX") == std::string::npos);
        }
    }
    auto medium
        = Tazelish::RenderDoc(commands, { "selectors" }, Detail::kMedium);
    auto full = Tazelish::RenderDoc(commands, { "selectors" }, Detail::kLong);
    REQUIRE_OK(medium);
    REQUIRE_OK(full);
    CHECK(medium->size() < full->size());
    CHECK(medium->find("`tazelish doc scopes`") != std::string::npos);

    auto unknown
        = Tazelish::RenderDoc(commands, { "selector" }, Detail::kMedium);
    REQUIRE_FAILS(unknown, Diag::kUnknownDocSubject);
    CHECK(unknown.error().message.find("'selectors'") != std::string::npos);
    REQUIRE_FAILS(
        Tazelish::RenderDoc(commands, { "selectors", "more" }, Detail::kMedium),
        Diag::kUnknownDocSubject);
}

TEST_CASE("the licenses of Tazelish and its libraries are embedded", "[cli]")
{
    for (const auto format : { Tazelish::LicenseFormat::kText,
                               Tazelish::LicenseFormat::kMarkdown,
                               Tazelish::LicenseFormat::kReStructuredText })
    {
        const std::string text = Tazelish::RenderLicenses(format);
        CHECK(text.find("Copyright (c) 2026 Canonique") != std::string::npos);
        for (const std::string name : { "fmt",
                                        "indicators",
                                        "libarchive",
                                        "liblzma",
                                        "LibreSSL",
                                        "mldsa-native",
                                        "semver",
                                        "tabulate",
                                        "tl::expected",
                                        "yyjson" })
        {
            INFO(name);
            CHECK(text.find(name) != std::string::npos);
        }
        // What the licenses of LibreSSL require to be passed on.
        for (const std::string line : { "developed by the OpenSSL Project",
                                        "written by Eric Young",
                                        "written by Tim" })
        {
            INFO(line);
            CHECK(text.find(line) != std::string::npos);
        }
    }
}

TEST_CASE("every diagnostic code is unique and explained", "[cli]")
{
    int previous = -1;
    for (const auto &diagnostic : Tazelish::AllDiagnostics())
    {
        const std::string code = Tazelish::FormatDiag(diagnostic.code);
        INFO(code);
        CHECK(static_cast<int>(diagnostic.code) > previous);
        previous = static_cast<int>(diagnostic.code);
        CHECK_FALSE(diagnostic.title.empty());
        CHECK_FALSE(diagnostic.description.empty());
        CHECK_FALSE(diagnostic.remedy.empty());
        CHECK(Tazelish::FindDiagnostic(code) == &diagnostic);
    }
    for (const std::string bad :
         { "E9999", "e1001", "1001", "E01001", "E100", "" })
    {
        CHECK(Tazelish::FindDiagnostic(bad) == nullptr);
    }
}

TEST_CASE("the distributed program has no machine scope on Windows", "[cli]")
{
#if defined(_WIN32)
    CHECK_FALSE(Tazelish::ProductionConfig().machineScope);
#else
    CHECK(Tazelish::ProductionConfig().machineScope);
#endif
}
