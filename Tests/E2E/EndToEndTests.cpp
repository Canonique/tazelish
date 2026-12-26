// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The program as users run it, against a storage origin served by the test.
// Every test has its own home directory, server and environment; nothing of the
// machine running the tests is read or changed.

#include <csignal>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "Canonique/Crypto/Crypto.hpp"
#include "Canonique/Json/Json.hpp"
#include "Canonique/Platform/Platform.hpp"
#include "Canonique/Text/Text.hpp"
#include "Tests/Support/Archives.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"
#include "Tests/Support/Process.hpp"
#include "Tests/Support/Storage.hpp"

namespace Tazelish = Canonique::Tazelish;
namespace fs = Tazelish::fs;
using Canonique::Tazelish::Testing::DualSign;
using Canonique::Tazelish::Testing::kAttacker;
using Canonique::Tazelish::Testing::kPrimary;
using Canonique::Tazelish::Testing::PackageName;
using Canonique::Tazelish::Testing::Process;
using Canonique::Tazelish::Testing::ProcessResult;
using Canonique::Tazelish::Testing::ReadText;
using Canonique::Tazelish::Testing::Release;
using Canonique::Tazelish::Testing::Reply;
using Canonique::Tazelish::Testing::SignEd25519;
using Canonique::Tazelish::Testing::SignMlDsa87;
using Canonique::Tazelish::Testing::Storage;
using Canonique::Tazelish::Testing::TazelPackage;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::TlsServer;
using Canonique::Tazelish::Testing::WriteText;

namespace
{
    const std::string kIndex = "tazel/index.json";

#if defined(_WIN32)
    const std::string kExe = ".exe";
#else
    const std::string kExe;
#endif
    /// The installed program, below the version's directory.
    const std::string kTazel = "bin/tazel" + kExe;
    const std::string kTazelVersion = "bin/tazel.version";

    std::string
    PackagePath(const std::string &version)
    {
        return "tazel/versions/" + version + "/" + PackageName(version);
    }

    bool
    Contains(const std::string &text, const std::string &part)
    {
        return text.find(part) != std::string::npos;
    }

    fs::path
    Binary(const char *variable)
    {
        const auto path = Tazelish::GetEnvironment(variable);
        REQUIRE(path.has_value());
        return fs::absolute(Tazelish::PathFromText(*path));
    }

    /// A published origin with a home directory and both entry points.
    class World
    {
    public:
        Storage storage;
        TempDirectory root;
        /// Paths whose response stops half way and then hangs.
        std::string stalling;
        std::mutex mutex;
        TlsServer server{ [this](const std::string &path) {
            const std::lock_guard<std::mutex> lock(mutex);
            Reply reply = storage.Serve(path);
            if (path == stalling)
            {
                reply.bytes.resize(reply.bytes.size() - 40);
                reply.stall = true;
                reply.closeNotify = false;
            }
            return reply;
        } };
        std::map<std::string, std::string> environment;
        fs::path project;

        explicit World(const char *binary = "TAZELISH_TESTING")
        {
            Release lts;
            lts.version = "1.0.0";
            lts.channel = "lts";
            storage.Add(lts);
            Release rolling;
            rolling.version = "1.1.0";
            storage.Add(rolling);
            Release candidate;
            candidate.version = "2.0.0-rc.1";
            storage.Add(candidate);
            storage.Publish(1);

            fs::create_directories(root / "bin");
            for (const std::string name : { "tazelish", "tazel" })
            {
#if defined(_WIN32)
                // A symbolic link needs a privilege there.
                fs::copy_file(Binary(binary), root / "bin" / (name + kExe));
#else
                fs::create_symlink(Binary(binary), root / "bin" / name);
#endif
            }
            project = root / "project";
            fs::create_directories(project);
            fs::create_directories(root / "home");
            environment = {
                { "TAZELISH_TEST_STORAGE_URL", server.BaseUrl() },
                { "TAZELISH_TEST_CA_FILE", server.CaFile() },
                { "TAZELISH_TEST_MACHINE_ROOT",
                  Tazelish::PathText(root / "machine") },
            };
#if defined(_WIN32)
            const auto system = Tazelish::GetEnvironment("SystemRoot");
            REQUIRE(system.has_value());
            // Winsock needs it.
            environment["SystemRoot"] = *system;
            environment["USERPROFILE"] = Tazelish::PathText(root / "home");
            environment["APPDATA"] = Tazelish::PathText(root / "home/AppData");
            // Where the machine scope would be; TestingMain names another.
            environment["ProgramData"] = Tazelish::PathText(root / "no-data");
            environment["ProgramFiles"] = Tazelish::PathText(root / "no-files");
#else
            environment["HOME"] = Tazelish::PathText(root / "home");
            environment["PATH"] = "/usr/bin:/bin";
#endif
        }

        ProcessResult
        Run(const std::string &name,
            const std::vector<std::string> &arguments,
            const std::map<std::string, std::string> &extra = {})
        {
            return Start(name, arguments, extra)->Wait();
        }

        std::unique_ptr<Process>
        Start(const std::string &name,
              const std::vector<std::string> &arguments,
              const std::map<std::string, std::string> &extra = {})
        {
            auto variables = environment;
            for (const auto &[key, value] : extra)
            {
                variables[key] = value;
            }
            return std::make_unique<Process>(root / "bin" / (name + kExe),
                                             arguments,
                                             variables,
                                             project);
        }

        ProcessResult
        Tazelish(const std::vector<std::string> &arguments,
                 const std::map<std::string, std::string> &extra = {})
        {
            return Run("tazelish", arguments, extra);
        }
        ProcessResult
        Tazel(const std::vector<std::string> &arguments,
              const std::map<std::string, std::string> &extra = {})
        {
            return Run("tazel", arguments, extra);
        }

        fs::path
        State() const
        {
            return root / "home/.tazelish";
        }
        fs::path
        Installed(const std::string &version) const
        {
            return State() / "versions" / ("tazel-" + version + "-linux-x64");
        }

        /// How often a path was requested.
        std::size_t
        Requests(const std::string &path)
        {
            std::size_t count = 0;
            for (const auto &request : server.Requests())
            {
                count += request == path ? 1 : 0;
            }
            return count;
        }

        /// Nothing is installed or half installed.
        void
        RequireUntouched() const
        {
            for (const auto *directory : { "versions", "tmp", "downloads" })
            {
                if (!fs::exists(State() / directory))
                {
                    continue;
                }
                for (const auto &entry :
                     fs::directory_iterator(State() / directory))
                {
                    const std::string name
                        = Tazelish::PathText(entry.path().filename());
                    INFO(Tazelish::PathText(entry.path()));
                    CHECK(Tazelish::EndsWith(name, ".lock"));
                }
            }
            CHECK_FALSE(fs::exists(State() / "selectors.json"));
        }
    };

/// The command is run once: the argument is bound before it is looked at.
#define REQUIRE_EXIT(result, expected)                                         \
    do                                                                         \
    {                                                                          \
        const ProcessResult &ran_ = (result);                                  \
        INFO("stdout: " << ran_.out << "stderr: " << ran_.err);                \
        REQUIRE(ran_.status == (expected));                                    \
    } while (false)

    /// Every line of the output is one JSON object with a kind; returns the
    /// kinds and codes.
    std::vector<std::string>
    JsonLines(const std::string &text)
    {
        std::vector<std::string> kinds;
        CHECK_FALSE(Tazelish::ContainsAnsi(text));
        for (const auto line : Tazelish::Split(text, '\n'))
        {
            if (line.empty())
            {
                continue;
            }
            INFO(std::string(line));
            auto document = Tazelish::JsonDocument::Parse(line);
            REQUIRE_OK(document);
            const auto kind = document->Root().Member("kind").String();
            REQUIRE(kind.has_value());
            const auto code = document->Root().Member("code").String();
            kinds.push_back(std::string(*kind)
                            + (code ? ":" + std::string(*code) : ""));
        }
        return kinds;
    }
} // namespace

TEST_CASE("install, list, show and remove a version", "[e2e]")
{
    World world;
    auto installed = world.Tazelish({ "install", "1.0.0" });
    REQUIRE_EXIT(installed, 0);
    CHECK(Contains(installed.out, "Installed Tazel 1.0.0"));
    CHECK(ReadText(world.Installed("1.0.0") / kTazelVersion) == "1.0.0");
    CHECK(fs::exists(world.Installed("1.0.0") / kTazel));
#if !defined(_WIN32)
    // Windows: PlatformTests checks the access list of private directories.
    CHECK(fs::status(world.State()).permissions() == fs::perms::owner_all);
#endif
    auto digest
        = Tazelish::Sha256Hex(world.storage.files[PackagePath("1.0.0")]);
    REQUIRE_OK(digest);
    CHECK(fs::exists(world.State() / "downloads" / *digest));

    auto again = world.Tazelish({ "install", "1.0.0" });
    REQUIRE_EXIT(again, 0);
    CHECK(Contains(again.out, "already installed"));
    CHECK(world.Requests(PackagePath("1.0.0")) == 1);

    auto list
        = world.Tazelish({ "list", "--message-format=script-friendly-stdio" });
    REQUIRE_EXIT(list, 0);
    CHECK(Contains(list.out, "1.0.0\tlinux-x64\t"));
    CHECK_FALSE(Tazelish::ContainsAnsi(list.out));

    WriteText(world.project / "tazelish.txt", "1.0.0\n");
    auto shown = world.Tazelish({ "show" });
    REQUIRE_EXIT(shown, 0);
    CHECK(Contains(shown.out, "version: 1.0.0"));
    CHECK(Contains(shown.out, "status: ok"));

    REQUIRE_EXIT(world.Tazelish({ "remove", "1.0.0" }), 0);
    CHECK_FALSE(fs::exists(world.Installed("1.0.0")));
    auto empty = world.Tazelish({ "list", "--message-format=jsonl" });
    REQUIRE_EXIT(empty, 0);
    CHECK(Contains(empty.out, "\"versions\":[]"));
    auto missing = world.Tazelish({ "remove", "1.0.0" });
    REQUIRE_EXIT(missing, 1);
    CHECK(Contains(missing.err, "E1010"));
}

TEST_CASE("the package of a Windows host is a ZIP file", "[e2e]")
{
    World world;
    Storage windows;
    windows.rid = "win-x64";
    Release release;
    release.version = "1.0.0";
    release.channel = "lts";
    windows.Add(release);
    windows.Publish(1);
    world.storage.files = windows.files;

    const std::map<std::string, std::string> host
        = { { "TAZELISH_TEST_HOST", "win-x64" } };
    REQUIRE_EXIT(world.Tazelish({ "install", "lts" }, host), 0);
    const fs::path installed = world.State() / "versions/tazel-1.0.0-win-x64";
    CHECK(ReadText(installed / kTazelVersion) == "1.0.0");
    auto run = world.Tazel({ "+1.0.0", "build" }, host);
    REQUIRE_EXIT(run, 0);
    CHECK(run.out == "tazel 1.0.0\nargument: build\n");
}

TEST_CASE("read-only commands work without a server and create nothing",
          "[e2e]")
{
    World world;
    for (const std::vector<std::string> &arguments :
         std::vector<std::vector<std::string>>{
             {},
             { "help", "install" },
             { "doc" },
             { "doc", "security" },
             { "explain", "E4002", "--long" },
             { "license" },
             { "version" },
             { "list" },
             { "machine", "list" },
             { "shell-completion", "bash" } })
    {
        const auto result = world.Tazelish(arguments);
        REQUIRE_EXIT(result, 0);
        CHECK_FALSE(result.out.empty());
    }
    REQUIRE_EXIT(world.Tazelish({ "show" }), 1);
    REQUIRE_EXIT(world.Tazelish({ "validate" }), 1);
    CHECK(world.server.Requests().empty());
    CHECK_FALSE(fs::exists(world.State()));
}

TEST_CASE("selectors are recorded, updated and listed from the signed index",
          "[e2e]")
{
    World world;
    REQUIRE_EXIT(world.Tazelish({ "install", "stable" }), 0);
    CHECK(Contains(ReadText(world.State() / "selectors.json"), "1.1.0"));

    auto remote = world.Tazelish({ "remote", "list" });
    REQUIRE_EXIT(remote, 0);
    CHECK(Contains(remote.out, "2.0.0-rc.1"));
    auto metadata = world.Tazelish({ "remote", "get", "lts" });
    REQUIRE_EXIT(metadata, 0);
    CHECK(Contains(metadata.out, "version: 1.0.0"));
    CHECK(Contains(metadata.out, "rids: linux-x64"));
    REQUIRE_EXIT(world.Tazelish({ "remote", "get", "9.9.9" }), 1);
    REQUIRE_EXIT(world.Tazelish({ "install", "alpha" }), 1);

    Release newer;
    newer.version = "1.2.0";
    world.storage.Add(newer);
    world.storage.Publish(2);
    auto updated = world.Tazelish({ "update" });
    REQUIRE_EXIT(updated, 0);
    CHECK(fs::exists(world.Installed("1.2.0")));
    // Older versions are kept until removed by hand.
    CHECK(fs::exists(world.Installed("1.1.0")));
    CHECK(Contains(ReadText(world.State() / "selectors.json"), "1.2.0"));
}

TEST_CASE("the proxy runs the selected version with untouched arguments, "
          "output and status",
          "[e2e]")
{
    World world;
    auto first = world.Tazel({ "+1.0.0",
                               "build",
                               "//...",
                               "--color=always",
                               "-q",
                               "+x",
                               "--message-format=jsonl" });
    REQUIRE_EXIT(first, 0);
    // Standard output belongs to Tazel alone; the installation is reported on
    // standard error.
    CHECK(first.out
          == "tazel 1.0.0\nargument: build\nargument: //...\nargument: "
             "--color=always\nargument: -q\n"
             "argument: +x\nargument: --message-format=jsonl\n");
    CHECK(Contains(first.err, "1.0.0"));

    const std::size_t requests = world.server.Requests().size();
    auto second = world.Tazel({ "+1.0.0" }, { { "FAKE_TAZEL_EXIT", "7" } });
    REQUIRE_EXIT(second, 7);
    CHECK(second.out == "tazel 1.0.0\n");
    CHECK(second.err.empty());
    CHECK(world.server.Requests().size() == requests);
}

TEST_CASE("the proxy follows the precedence of selections", "[e2e]")
{
    World world;
    REQUIRE_EXIT(world.Tazelish({ "default", "1.0.0" }), 0);
    CHECK(Contains(world.Tazel({}).out, "tazel 1.0.0"));
    REQUIRE_EXIT(world.Tazelish({ "use", "1.1.0" }), 0);
    CHECK(Contains(world.Tazel({}).out, "tazel 1.1.0"));
    CHECK(Contains(world.Tazel({}, { { "TAZELISH_TAZEL_VERSION", "rc" } }).out,
                   "tazel 2.0.0-rc.1"));
    CHECK(Contains(
        world.Tazel({ "+1.0.0" }, { { "TAZELISH_TAZEL_VERSION", "rc" } }).out,
        "tazel 1.0.0"));

    // The recorded selector keeps working offline.
    const std::size_t requests = world.server.Requests().size();
    CHECK(Contains(world.Tazel({ "+rc" }).out, "tazel 2.0.0-rc.1"));
    CHECK(world.server.Requests().size() == requests);

    auto invalid = world.Tazel({}, { { "TAZELISH_TAZEL_VERSION", "newest" } });
    REQUIRE_EXIT(invalid, 1);
    CHECK(invalid.out.empty());
    CHECK(Contains(invalid.err, "E1002"));
    REQUIRE_EXIT(world.Tazelish({ "use", "1.0.0" }), 1);
    REQUIRE_EXIT(world.Tazelish({ "use", "1.0.0", "--force" }), 0);
    CHECK(ReadText(world.project / "tazelish.txt") == "1.0.0\n");
}

TEST_CASE("automatic installation can be turned off", "[e2e]")
{
    World world;
    auto off = world.Tazel({ "+1.0.0" }, { { "TAZELISH_AUTO_INSTALL", "0" } });
    REQUIRE_EXIT(off, 1);
    CHECK(off.out.empty());
    CHECK(Contains(off.err, "E7002"));
    CHECK(world.server.Requests().empty());

    REQUIRE_EXIT(world.Tazelish({ "install", "1.0.0" }), 0);
    REQUIRE_EXIT(
        world.Tazel({ "+1.0.0" }, { { "TAZELISH_AUTO_INSTALL", "false" } }),
        0);
    // A misspelled value fails even though nothing has to be installed.
    auto wrong
        = world.Tazel({ "+1.0.0" }, { { "TAZELISH_AUTO_INSTALL", "no" } });
    REQUIRE_EXIT(wrong, 1);
    CHECK(Contains(wrong.err, "E1007"));
}

TEST_CASE("a tampered index or a wrong signature installs nothing", "[e2e]")
{
    World world;
    const std::string index = world.storage.files[kIndex];
    const std::string signature = world.storage.files[kIndex + ".sig"];
    const auto attempt = [&](const std::string &code) {
        auto managed
            = world.Tazelish({ "install", "1.0.0", "--message-format=jsonl" });
        REQUIRE_EXIT(managed, 1);
        CHECK(managed.err.empty());
        const auto kinds = JsonLines(managed.out);
        REQUIRE_FALSE(kinds.empty());
        CHECK(kinds.back() == "error:" + code);

        auto proxy = world.Tazel({ "+1.0.0" });
        REQUIRE_EXIT(proxy, 1);
        CHECK(proxy.out.empty());
        CHECK(Contains(proxy.err, code));
        CHECK(Contains(proxy.err, "E7003"));
        CHECK(world.Requests(PackagePath("1.0.0")) == 0);
        world.RequireUntouched();
    };

    world.storage.files[kIndex] = index + " ";
    attempt("E4002");
    world.storage.files[kIndex] = index;

    world.storage.files[kIndex + ".sig"] = DualSign(kAttacker, index);
    attempt("E4002");
    world.storage.files[kIndex + ".sig"]
        = SignEd25519(kPrimary, index) + SignMlDsa87(kAttacker, index);
    attempt("E4003");
    world.storage.files[kIndex + ".sig"] = signature.substr(0, 64);
    attempt("E4001");
    world.storage.files[kIndex + ".sig"] = signature;

    // The attacker replaces the package and re-signs everything that names it.
    Storage evil;
    Release release;
    release.version = "1.0.0";
    release.package = TazelPackage("tazel-1.0.0-linux-x64", "evil");
    evil.Add(release);
    evil.Publish(9, kAttacker);
    const auto genuine = world.storage.files;
    world.storage.files = evil.files;
    attempt("E4002");

    // Only the package is replaced.
    world.storage.files = genuine;
    world.storage.files[PackagePath("1.0.0")]
        = evil.files[PackagePath("1.0.0")];
    auto swapped = world.Tazel({ "+1.0.0" });
    REQUIRE_EXIT(swapped, 1);
    CHECK(swapped.out.empty());
    INFO(swapped.err);
    // Longer than declared, shorter than declared or the same size with another
    // digest.
    CHECK((Contains(swapped.err, "E2007") || Contains(swapped.err, "E4008")
           || Contains(swapped.err, "E4007")));
    world.RequireUntouched();

    // The same size with other bytes can only be caught by the digest.
    world.storage.files = genuine;
    world.storage.files[PackagePath("1.0.0")].back() ^= 1;
    auto flipped = world.Tazel({ "+1.0.0" });
    REQUIRE_EXIT(flipped, 1);
    CHECK(flipped.out.empty());
    CHECK(Contains(flipped.err, "E4007"));
    world.RequireUntouched();
}

TEST_CASE("an older index is rejected after a newer one was accepted", "[e2e]")
{
    World world;
    const auto old = world.storage.files;
    world.storage.Publish(2);
    REQUIRE_EXIT(world.Tazelish({ "remote", "list" }), 0);
    world.storage.files = old;
    auto rolledBack = world.Tazelish({ "install", "1.0.0" });
    REQUIRE_EXIT(rolledBack, 1);
    CHECK(Contains(rolledBack.err, "E4005"));
    CHECK_FALSE(fs::exists(world.Installed("1.0.0")));
}

TEST_CASE("an interrupted download leaves nothing behind", "[e2e]")
{
#if defined(_WIN32)
    SKIP("Ctrl+C reaches only processes that share a console, which a test "
         "runner need not have");
#else
    for (const auto &[name, signalNumber] :
         std::vector<std::pair<std::string, int>>{ { "tazelish", SIGINT },
                                                   { "tazel", SIGINT },
                                                   { "tazel", SIGTERM } })
    {
        INFO(name << " " << signalNumber);
        World world;
        world.stalling = PackagePath("1.0.0");
        auto process = world.Start(
            name,
            name == "tazel" ? std::vector<std::string>{ "+lts" }
                            : std::vector<std::string>{ "install", "lts" });
        REQUIRE(world.server.WaitForStall(30));
        process->Signal(signalNumber);
        const auto result = process->Wait(20);
        REQUIRE_EXIT(result, 128 + signalNumber);
        if (name == "tazel")
        {
            CHECK(result.out.empty());
        }
        world.RequireUntouched();

        {
            const std::lock_guard<std::mutex> lock(world.mutex);
            world.stalling.clear();
        }
        REQUIRE_EXIT(world.Tazel({ "+lts" }), 0);
    }
#endif
}

TEST_CASE("a connection cut in the middle of a package installs nothing",
          "[e2e]")
{
    World world;
    const std::string path = PackagePath("1.0.0");
    world.storage.files[path].resize(world.storage.files[path].size() / 2);
    auto cut = world.Tazelish({ "install", "1.0.0" });
    REQUIRE_EXIT(cut, 1);
    CHECK(Contains(cut.err, "E4008"));
    world.RequireUntouched();
}

TEST_CASE("a broken installation is reported, never overwritten", "[e2e]")
{
    World world;
    REQUIRE_EXIT(world.Tazelish({ "install", "1.0.0" }), 0);
    const fs::path tazel = world.Installed("1.0.0") / kTazel;
#if defined(_WIN32)
    fs::remove(tazel);
#else
    fs::permissions(tazel, fs::perms(0644));
#endif

    const std::size_t requests = world.server.Requests().size();
    auto proxy = world.Tazel({ "+1.0.0" });
    REQUIRE_EXIT(proxy, 1);
    CHECK(Contains(proxy.err, "E5004"));
    CHECK(world.server.Requests().size() == requests);
    REQUIRE_EXIT(world.Tazelish({ "install", "1.0.0" }), 1);
#if defined(_WIN32)
    CHECK_FALSE(fs::exists(tazel));
#else
    CHECK(fs::status(tazel).permissions() == fs::perms(0644));
#endif

    // The documented repair.
    REQUIRE_EXIT(world.Tazelish({ "remove", "1.0.0" }), 0);
    REQUIRE_EXIT(world.Tazelish({ "install", "1.0.0" }), 0);
    REQUIRE_EXIT(world.Tazel({ "+1.0.0" }), 0);
}

TEST_CASE("parallel proxies download a version once", "[e2e]")
{
    World world;
    std::vector<std::unique_ptr<Process>> processes;
    for (int i = 0; i < 4; ++i)
    {
        processes.push_back(world.Start("tazel", { "+1.0.0" }));
    }
    for (auto &process : processes)
    {
        const auto result = process->Wait();
        REQUIRE_EXIT(result, 0);
        CHECK(result.out == "tazel 1.0.0\n");
    }
    CHECK(world.Requests(PackagePath("1.0.0")) == 1);
}

TEST_CASE("the machine scope serves every user and the user scope wins",
          "[e2e]")
{
    World world;
    const std::map<std::string, std::string> machine
        = { { "TAZELISH_TEST_MACHINE_FOR_ALL", "1" } };
    REQUIRE_EXIT(world.Tazelish({ "machine", "install", "lts" }, machine), 0);
    CHECK(fs::exists(world.root / "machine/versions/tazel-1.0.0-linux-x64"
                     / kTazel));
    CHECK_FALSE(fs::exists(world.State() / "versions"));

    const std::size_t requests = world.server.Requests().size();
    CHECK(Contains(world.Tazel({ "+lts" }, machine).out, "tazel 1.0.0"));
    CHECK(world.server.Requests().size() == requests);
    auto list = world.Tazelish({ "machine", "list" }, machine);
    REQUIRE_EXIT(list, 0);
    CHECK(Contains(list.out, "1.0.0"));
    REQUIRE_EXIT(world.Tazelish({ "machine", "remove", "1.0.0" }, machine), 0);
    CHECK_FALSE(
        fs::exists(world.root / "machine/versions/tazel-1.0.0-linux-x64"));

    // Without privileges the machine scope refuses; the check comes before any
    // request.
    if (!Tazelish::IsAdministrator())
    {
        auto refused = world.Tazelish({ "machine", "install", "1.0.0" });
        REQUIRE_EXIT(refused, 1);
        CHECK(Contains(refused.err, "E0103"));
    }
}

TEST_CASE("without a machine scope it is neither written nor read", "[e2e]")
{
    World world;
    std::map<std::string, std::string> machine
        = { { "TAZELISH_TEST_MACHINE_FOR_ALL", "1" } };
    REQUIRE_EXIT(world.Tazelish({ "machine", "install", "1.0.0" }, machine), 0);
    machine["TAZELISH_TEST_NO_MACHINE_SCOPE"] = "1";

    for (const std::vector<std::string> &arguments :
         std::vector<std::vector<std::string>>{
             { "machine", "install", "1.1.0" },
             { "machine", "update" },
             { "machine", "remove", "1.0.0" },
             { "machine", "list" } })
    {
        const auto refused = world.Tazelish(arguments, machine);
        REQUIRE_EXIT(refused, 1);
        CHECK(Contains(refused.err, "E0104"));
    }
    CHECK(fs::exists(world.root / "machine/versions/tazel-1.0.0-linux-x64"));

    // What lies there is not run: the proxy installs for the user instead.
    WriteText(world.project / "tazelish.txt", "1.0.0\n");
    auto shown = world.Tazelish({ "show" }, machine);
    REQUIRE_EXIT(shown, 0);
    CHECK(Contains(shown.out, "status: not-installed"));
    REQUIRE_EXIT(world.Tazel({}, machine), 0);
    CHECK(fs::exists(world.Installed("1.0.0")));
}

TEST_CASE("an end-of-life version installs on request, with a warning on "
          "standard error",
          "[e2e]")
{
    World world;
    Release old;
    old.version = "0.9.0";
    old.status = "eol";
    old.eolAt = "2026-02-01T00:00:00Z";
    world.storage.Add(old);
    world.storage.Publish(2);

    auto proxy = world.Tazel({ "+0.9.0" });
    REQUIRE_EXIT(proxy, 0);
    CHECK(proxy.out == "tazel 0.9.0\n");
    CHECK(Contains(proxy.err, "end of life"));
    // A selector never picks it.
    CHECK(Contains(world.Tazel({ "+stable" }).out, "tazel 1.1.0"));
}

TEST_CASE("diagnostics go where the output format says", "[e2e]")
{
    World world;
    auto usage = world.Tazelish({ "frobnicate", "--message-format=jsonl" });
    REQUIRE_EXIT(usage, 2);
    CHECK(usage.err.empty());
    CHECK(JsonLines(usage.out) == std::vector<std::string>{ "error:E0001" });

    auto plain = world.Tazelish({ "frobnicate" });
    REQUIRE_EXIT(plain, 2);
    CHECK(plain.out.empty());
    CHECK(Contains(plain.err, "E0001"));

    auto verbose = world.Tazelish(
        { "install", "1.0.0", "-V", "--message-format=jsonl" });
    REQUIRE_EXIT(verbose, 0);
    CHECK(verbose.err.empty());
    bool debug = false;
    for (const auto &kind : JsonLines(verbose.out))
    {
        debug = debug || kind == "debug";
    }
    CHECK(debug);

    auto quiet = world.Tazelish({ "install",
                                  "1.1.0",
                                  "-q",
                                  "--message-format=jsonl",
                                  "--progress=auto" });
    REQUIRE_EXIT(quiet, 0);
    CHECK(quiet.out.empty());

    // `doc` keeps standard output for Markdown, whatever the format.
    auto doc = world.Tazelish({ "doc", "selector", "--message-format=jsonl" });
    CHECK(doc.status != 0);
    CHECK(doc.out.empty());
    CHECK(Contains(doc.err, "selectors"));
    auto page = world.Tazelish(
        { "doc", "selectors", "--message-format=jsonl", "--color=auto" });
    REQUIRE_EXIT(page, 0);
    CHECK(Tazelish::StartsWith(page.out, "# Versions and selectors\n"));
    CHECK_FALSE(Tazelish::ContainsAnsi(page.out));
}

TEST_CASE("self-management is absent from a build without it and unavailable "
          "otherwise",
          "[e2e]")
{
    World with;
    auto update = with.Tazelish({ "self", "update" });
    REQUIRE_EXIT(update, 1);
    CHECK(Contains(update.err, "E8002"));

    World without("TAZELISH_TESTING_NO_SELF");
    auto unknown = without.Tazelish({ "self", "update" });
    REQUIRE_EXIT(unknown, 2);
    CHECK(Contains(unknown.err, "E0001"));
    CHECK_FALSE(Contains(without.Tazelish({ "help", "--long" }).out, "self "));
}

TEST_CASE("completion scripts are accepted by their shells", "[e2e]")
{
#if defined(_WIN32)
    SKIP("the scripts are for Unix shells");
#endif
    World world;
    // macOS has its shells in /bin.
    const auto find = [](const std::string &shell) {
        const fs::path path = "/usr/bin/" + shell;
        return fs::exists(path) ? path : fs::path("/bin/" + shell);
    };
    for (const std::string shell : { "bash", "zsh", "fish" })
    {
        const auto script = world.Tazelish({ "shell-completion", shell });
        REQUIRE_EXIT(script, 0);
        const fs::path interpreter = find(shell);
        if (!fs::exists(interpreter))
        {
            WARN(shell << " is not installed; its script was not checked");
            continue;
        }
        WriteText(world.root / ("completion." + shell), script.out);
        Process check(
            interpreter,
            { "-n", Tazelish::PathText(world.root / ("completion." + shell)) },
            world.environment,
            world.project);
        const auto result = check.Wait();
        REQUIRE_EXIT(result, 0);
    }
    // Bash completion offers commands and, for `tazel`, versions after a plus,
    // without any request.
    const auto bash = world.Tazelish({ "shell-completion", "bash" });
    WriteText(world.root / "completion.bash", bash.out);
    WriteText(world.root / "probe.bash",
              "source " + Tazelish::PathText(world.root / "completion.bash")
                  + "\nCOMP_WORDS=(tazelish rem); COMP_CWORD=1; _tazelish; "
                    "echo \"${COMPREPLY[*]}\"\n"
                    "COMP_WORDS=(tazel +l); COMP_CWORD=1; _tazel_proxy; echo "
                    "\"${COMPREPLY[*]}\"\n");
    Process probe(find("bash"),
                  { Tazelish::PathText(world.root / "probe.bash") },
                  world.environment,
                  world.project);
    const auto offered = probe.Wait();
    REQUIRE_EXIT(offered, 0);
    CHECK(offered.out == "remove remote\n+lts\n");
    CHECK(world.server.Requests().empty());
}
