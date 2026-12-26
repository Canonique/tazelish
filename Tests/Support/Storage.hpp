// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <map>
#include <string>
#include <vector>

#include "Tests/Support/Keys.hpp"
#include "Tests/Support/Server.hpp"

namespace Canonique::Tazelish::Testing
{
    struct Release
    {
        std::string version;
        /// rolling, lts or elts; ignored for a prerelease.
        std::string channel = "rolling";
        std::string status = "active";
        /// The release family; MAJOR.MINOR of the version when empty.
        std::string family;
        std::string eolAt = "2099-01-01T00:00:00Z";
        /// The package; a fake Tazel when empty.
        std::string package;
    };

    inline constexpr std::string_view kTestRid = "linux-x64";

    /// A ZIP file for a Windows platform, TAR.XZ for the others.
    std::string
    PackageName(const std::string &version, std::string_view rid = kTestRid);
    std::string
    ManifestJson(const std::string &version,
                 const std::string &package,
                 std::string_view rid = kTestRid);
    /// The index of the releases; the manifests' digests are taken from
    /// `manifests`.
    std::string
    IndexJson(const std::vector<Release> &releases,
              const std::map<std::string, std::string> &manifests,
              unsigned long long sequence,
              const std::string &expiresAt = "2099-01-01T00:00:00Z");

    /// The files of a storage origin, held in memory: path to bytes.
    class Storage
    {
    public:
        std::map<std::string, std::string> files;
        /// The platform of the packages; set before the first Add.
        std::string rid{ kTestRid };

        void
        Add(Release release);
        /// Writes and signs the manifests and the index.
        void
        Publish(unsigned long long sequence,
                std::string_view keySet = kPrimary,
                const std::string &expiresAt = "2099-01-01T00:00:00Z");
        /// Stores a document and its `.sig`.
        void
        Sign(const std::string &path,
             const std::string &content,
             std::string_view keySet = kPrimary);
        Reply
        Serve(const std::string &path) const;

    private:
        std::vector<Release> releases_;
    };

} // namespace Canonique::Tazelish::Testing
