# SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
# SPDX-License-Identifier: MIT

"""Compiler options and the component layout shared by the Tazelish targets."""

load("@rules_cc//cc:defs.bzl", "cc_library", "cc_test")

# The warning set of the Canonique CoreCXX Coding Standards (Common/TOOLING.md,
# revision 97dc314), with warnings as errors.
_WARNINGS_GCC_CLANG = [
    "-Wall",
    "-Wextra",
    "-Wpedantic",
    "-Werror",
    "-Wshadow",
    "-Wconversion",
    "-Wformat=2",
    "-Wcast-align",
    "-Wcast-qual",
    "-Wundef",
    "-Wnull-dereference",
    "-Wimplicit-fallthrough",
    "-Wnon-virtual-dtor",
    "-Woverloaded-virtual",
    "-Wextra-semi",
    "-Wmissing-field-initializers",
    "-Wdouble-promotion",
    "-Wimplicit-int-conversion",
    "-Wimplicit-float-conversion",
    "-Wdeprecated",
    "-Wunreachable-code-aggressive",
    "-Wvla",
    "-Wthread-safety",
    "-Wcomma",
]

# clang-cl takes the same flags, each as /clang:<flag> (Common/TOOLING.md).
_WARNINGS_CLANG_CL = ["/clang:" + flag for flag in _WARNINGS_GCC_CLANG]

# The code of Tazelish handles errors as values and is compiled without exceptions.
TAZELISH_COPTS = select({
    "@platforms//os:windows": _WARNINGS_CLANG_CL + ["/EHs-c-", "/D_HAS_EXCEPTIONS=0"],
    "//conditions:default": _WARNINGS_GCC_CLANG + ["-fno-exceptions"],
})

# For the one translation unit that includes tabulate, which throws.
TAZELISH_EXCEPTIONS_COPTS = select({
    "@platforms//os:windows": _WARNINGS_CLANG_CL + ["/EHsc"],
    "//conditions:default": _WARNINGS_GCC_CLANG + ["-fexceptions"],
})

# Catch3 reports failed assertions by throwing, so tests keep exceptions.
TAZELISH_TEST_COPTS = select({
    "@platforms//os:windows": _WARNINGS_CLANG_CL + ["/EHsc"],
    "//conditions:default": _WARNINGS_GCC_CLANG + ["-fexceptions"],
})

def _component():
    return native.package_name().split("/")[-1]

def tazelish_headers():
    """The public headers of a component, visible only to its Sources package."""
    cc_library(
        name = "headers",
        hdrs = native.glob(["*.hpp"]),
        strip_include_prefix = "/Headers",
        visibility = ["//Sources/%s:__pkg__" % _component()],
    )

def tazelish_library(srcs, deps = [], name = None, copts = TAZELISH_COPTS, implementation_deps = [], linkopts = []):
    """The library of a component; everything outside the component depends on this target."""
    cc_library(
        name = name or _component(),
        srcs = srcs,
        copts = copts,
        deps = ["//Headers/Canonique/%s:headers" % _component()] + deps,
        implementation_deps = implementation_deps,
        linkopts = linkopts,
        visibility = [
            "//Applications:__subpackages__",
            "//Sources:__subpackages__",
            "//Tests:__subpackages__",
        ],
    )

def tazelish_test(name, srcs, deps = [], size = "small", data = [], env = {}):
    cc_test(
        name = name,
        size = size,
        srcs = srcs,
        copts = TAZELISH_TEST_COPTS,
        data = data,
        env = env,
        # As the program is linked. LibreSSL hides its symbols, which shared objects could not reach.
        linkstatic = True,
        deps = deps + ["@catch3//:catch3_main"],
    )
