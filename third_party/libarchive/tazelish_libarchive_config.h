/*
 * SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
 * SPDX-License-Identifier: MIT
 *
 * The config.h of libarchive for the Tazelish builds, in place of the one its
 * CMake or autotools build writes after probing the system. It names what Linux
 * (glibc 2.28 and musl), macOS 15 and Windows 10 have and Tazelish's subset of
 * libarchive uses. Everything that is left out stays out of the program: ACLs,
 * extended attributes, file flags, character set conversion (iconv), external
 * programs, every cryptographic library and every compression library but
 * liblzma and zlib. Renew it with the version of libarchive.
 *
 * Two macros, set by third_party/libarchive.BUILD.bazel, choose the compression
 * libraries of a translation unit: (none)                       liblzma only,
 * for the xz filter and everything else TAZELISH_LIBARCHIVE_ZIP      zlib only,
 * for the ZIP reader: no LZMA or XZ entries in a ZIP TAZELISH_LIBARCHIVE_WRITER
 * both, for the writers that only the tests link
 */
#pragma once

#define __LIBARCHIVE_CONFIG_H_INCLUDED 1

#define LIBARCHIVE_VERSION_NUMBER "3008012"
#define LIBARCHIVE_VERSION_STRING "3.8.12"
#define VERSION "3.8.12"

#if defined(TAZELISH_LIBARCHIVE_ZIP) || defined(TAZELISH_LIBARCHIVE_WRITER)
#    define HAVE_LIBZ 1
#    define HAVE_ZLIB_H 1
#endif
#if !defined(TAZELISH_LIBARCHIVE_ZIP)
#    define HAVE_LIBLZMA 1
#    define HAVE_LZMA_H 1
#endif

/* The C standard library, the same everywhere. */
#define HAVE_CTYPE_H 1
#define HAVE_ERRNO_H 1
#define HAVE_FCNTL_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_LOCALE_H 1
#define HAVE_SIGNAL_H 1
#define HAVE_STDARG_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_TIME_H 1
#define HAVE_WCHAR_H 1
#define HAVE_WCTYPE_H 1

#define HAVE_EILSEQ 1
#define HAVE_INTMAX_T 1
#define HAVE_MBRTOWC 1
#define HAVE_MEMMOVE 1
#define HAVE_MKDIR 1
#define HAVE_SETLOCALE 1
#define HAVE_STRCHR 1
#define HAVE_STRDUP 1
#define HAVE_STRERROR 1
#define HAVE_STRFTIME 1
#define HAVE_STRNLEN 1
#define HAVE_STRRCHR 1
#define HAVE_TZSET 1
#define HAVE_UTIME 1
#define HAVE_VPRINTF 1
#define HAVE_WCHAR_T 1
#define HAVE_WCRTOMB 1
#define HAVE_WCSCMP 1
#define HAVE_WCSCPY 1
#define HAVE_WCSLEN 1
#define HAVE_WCTOMB 1
#define HAVE_WMEMCMP 1
#define HAVE_WMEMCPY 1
#define HAVE_WMEMMOVE 1

#define HAVE_DECL_INT32_MAX 1
#define HAVE_DECL_INT32_MIN 1
#define HAVE_DECL_INT64_MAX 1
#define HAVE_DECL_INT64_MIN 1
#define HAVE_DECL_INTMAX_MAX 1
#define HAVE_DECL_INTMAX_MIN 1
#define HAVE_DECL_SIZE_MAX 1
#define HAVE_DECL_UINT32_MAX 1
#define HAVE_DECL_UINT64_MAX 1
#define HAVE_DECL_UINTMAX_MAX 1

#define SIZEOF_SHORT 2
#define SIZEOF_INT 4
#define SIZEOF_LONG_LONG 8
#define SIZEOF_UNSIGNED_SHORT 2
#define SIZEOF_UNSIGNED 4
#define SIZEOF_UNSIGNED_LONG_LONG 8

#if defined(_WIN32)

/* Windows 10. No cryptography: an encrypted ZIP entry is an error. */
#    define HAVE_DIRECT_H 1
#    define HAVE_IO_H 1
#    define HAVE_PROCESS_H 1
#    define HAVE_SYS_UTIME_H 1
#    define HAVE_WINDOWS_H 1
#    define HAVE_WINIOCTL_H 1

#    define HAVE_CTIME_S 1
#    define HAVE__FSEEKI64 1
#    define HAVE_GETPID 1
#    define HAVE__GET_TIMEZONE 1
#    define HAVE_GMTIME_S 1
#    define HAVE_LOCALTIME_S 1
#    define HAVE__MKGMTIME 1

#    define SIZEOF_LONG 4
#    define SIZEOF_UNSIGNED_LONG 4
#    define SIZEOF_WCHAR_T 2

/* The types that the headers of the Microsoft C library do not name. */
#    if defined(_MSC_VER)
#        define gid_t short
#        define id_t short
#        define mode_t unsigned short
#        define pid_t int
#        define ssize_t __int64
#        define uid_t short
#    else
#        define gid_t short
#        define id_t short
#        define uid_t short
#    endif

#else

/* What Linux and macOS share. */
#    define HAVE_DIRENT_H 1
#    define HAVE_GRP_H 1
#    define HAVE_LANGINFO_H 1
#    define HAVE_PTHREAD_H 1
#    define HAVE_PWD_H 1
#    define HAVE_SYS_IOCTL_H 1
#    define HAVE_SYS_PARAM_H 1
#    define HAVE_SYS_TIME_H 1
#    define HAVE_UNISTD_H 1
#    define HAVE_UTIME_H 1

#    define HAVE_CHOWN 1
#    define HAVE_CTIME_R 1
#    define HAVE_DECL_SSIZE_MAX 1
#    define HAVE_FCHDIR 1
#    define HAVE_FCHMOD 1
#    define HAVE_FCHOWN 1
#    define HAVE_FCNTL 1
#    define HAVE_FSEEKO 1
#    define HAVE_FSTAT 1
#    define HAVE_FSTATAT 1
#    define HAVE_FTRUNCATE 1
#    define HAVE_FUTIMENS 1
#    define HAVE_FUTIMES 1
#    define HAVE_GETEUID 1
#    define HAVE_GETGRGID_R 1
#    define HAVE_GETGRNAM_R 1
#    define HAVE_GETPID 1
#    define HAVE_GETPWNAM_R 1
#    define HAVE_GETPWUID_R 1
#    define HAVE_GMTIME_R 1
#    define HAVE_LCHOWN 1
#    define HAVE_LINK 1
#    define HAVE_LINKAT 1
#    define HAVE_LOCALTIME_R 1
#    define HAVE_LSTAT 1
#    define HAVE_LUTIMES 1
#    define HAVE_MKFIFO 1
#    define HAVE_MKNOD 1
#    define HAVE_MKSTEMP 1
#    define HAVE_NL_LANGINFO 1
#    define HAVE_OPENAT 1
#    define HAVE_READLINK 1
#    define HAVE_READLINKAT 1
#    define HAVE_SYMLINK 1
#    define HAVE_TIMEGM 1
#    define HAVE_UNLINKAT 1
#    define HAVE_UTIMENSAT 1
#    define HAVE_UTIMES 1

/* Linux and macOS on a 64-bit processor. */
#    define SIZEOF_LONG 8
#    define SIZEOF_UNSIGNED_LONG 8
#    define SIZEOF_WCHAR_T 4

#    if defined(__APPLE__)
#        define HAVE_STRUCT_STAT_ST_BIRTHTIME 1
#        define HAVE_STRUCT_STAT_ST_BIRTHTIMESPEC_TV_NSEC 1
#        define HAVE_STRUCT_STAT_ST_MTIMESPEC_TV_NSEC 1
#    else
#        define HAVE_STRUCT_STAT_ST_MTIM_TV_NSEC 1
#        define HAVE_SYS_SYSMACROS_H 1
#        define MAJOR_IN_SYSMACROS 1
#    endif
#    define HAVE_STRUCT_TM_TM_GMTOFF 1

#endif
