##
## Makefile for uhub
## Copyright (C) 2007-2026, Jan Vidar Krey <janvidar@extatic.org>
 #

cmake_minimum_required (VERSION 3.21)

project (uhub
	VERSION 0.9.0
	LANGUAGES C)

# Build everything as C23 (gnu23 - _GNU_SOURCE and friends are still needed).
set (CMAKE_C_STANDARD 23)
set (CMAKE_C_STANDARD_REQUIRED ON)
set (CMAKE_C_EXTENSIONS ON)
set (CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Pre-release label: "dev" on master between releases, empty for a release
# (or e.g. "rc1" for a release candidate tagged 0.9.0-rc1). project() only takes
# numbers, so the label lives here; build.zig (version_pre) and build.zig.zon
# must carry the same one, and the release workflow refuses a tag it does not
# match -- a "dev" build can never be published as a release.
set (UHUB_VERSION_PRERELEASE "rc1")
if (UHUB_VERSION_PRERELEASE)
	set (UHUB_VERSION_STRING "${PROJECT_VERSION}-${UHUB_VERSION_PRERELEASE}")
else()
	set (UHUB_VERSION_STRING "${PROJECT_VERSION}")
endif()

# Historically PROJECT_SOURCE_DIR (a built-in) was overwritten to point at
# src/; use a dedicated variable instead of shadowing the built-in.
set (UHUB_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src")

# Installation layout. GNUInstallDirs gives the usual bin/lib/etc/share split
# and honours CMAKE_INSTALL_PREFIX, multiarch libdirs and distro overrides.
# The three UHUB_* directories below are compiled into the hub so that it can
# find its plugins and default config without any path being configured by the
# operator -- see plugin_load_defaults() in src/core/pluginloader.c.
include (GNUInstallDirs)
set (UHUB_PLUGIN_DIR "${CMAKE_INSTALL_FULL_LIBDIR}/uhub"
	CACHE PATH "Directory the hub loads its default plugins from")
set (UHUB_CONFIG_DIR "${CMAKE_INSTALL_FULL_SYSCONFDIR}/uhub"
	CACHE PATH "Directory holding uhub.conf and the other example configs")
set (UHUB_STATE_DIR "${CMAKE_INSTALL_FULL_LOCALSTATEDIR}/lib/uhub"
	CACHE PATH "Directory for hub state (the default user database)")
set (UHUB_SYSTEMD_UNIT_DIR "${CMAKE_INSTALL_FULL_LIBDIR}/systemd/system"
	CACHE PATH "Directory for the systemd service units (SYSTEMD_SUPPORT only)")

option(RELEASE "Release build, debug build if disabled" ON)
option(LOWLEVEL_DEBUG "Enable low level debug messages." OFF)
option(SYSTEMD_SUPPORT "Enable systemd notify and journal logging" OFF)
option(ADC_STRESS "Enable the stress tester client" OFF)
option(FUSE_SUPPORT "Build uhub-fuse, the filesystem client (needs libfuse3)" OFF)
option(FUZZING "Build libFuzzer fuzz targets (requires clang)" OFF)
option(JAVASCRIPT_SUPPORT "Build the mod_javascript plugin (embeds QuickJS, a git submodule)" OFF)

# Only autotest-bin needs the exotic submodule, so default the test suite to
# whether it is actually there. That keeps `cmake .. && make uhub` working in a
# source tree that arrived without submodules, while an explicit -DUHUB_TESTS=ON
# still fails loudly rather than silently skipping the tests.
if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/exotic/CMakeLists.txt")
	set (UHUB_TESTS_DEFAULT ON)
else()
	set (UHUB_TESTS_DEFAULT OFF)
endif()
option(UHUB_TESTS "Build the autotest suite (needs the exotic submodule)" ${UHUB_TESTS_DEFAULT})

# Tell a git checkout apart from an unpacked source archive. .uhub-archive-version
# is marked export-subst in .gitattributes, so any `git archive` output -- which
# includes the "Source code (zip/tar.gz)" assets GitHub generates for a tag --
# has its contents replaced by the describe output, while a checkout keeps the
# literal $Format:...$ placeholder. The distinction matters because the two cases
# need opposite advice about a missing submodule: an unpacked archive has no .git,
# so "run git submodule update" is not something its reader can do.
set (UHUB_ARCHIVE_VERSION "")
if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
	set (UHUB_FROM_GIT TRUE)
else()
	set (UHUB_FROM_GIT FALSE)
	if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.uhub-archive-version")
		file (READ "${CMAKE_CURRENT_SOURCE_DIR}/.uhub-archive-version" UHUB_MARKER)
		string (STRIP "${UHUB_MARKER}" UHUB_MARKER)
		if (UHUB_MARKER AND NOT UHUB_MARKER MATCHES "^\\$Format:")
			set (UHUB_ARCHIVE_VERSION "${UHUB_MARKER}")
		endif()
	endif()
endif()

# Report a missing submodule with advice its reader can actually act on.
function (uhub_submodule_missing what path)
	if (UHUB_FROM_GIT)
		message (FATAL_ERROR
			"${what} is missing from ${path}.\n"
			"Run: git submodule update --init ${path}")
	elseif (UHUB_ARCHIVE_VERSION)
		message (FATAL_ERROR
			"${what} is missing from ${path}.\n"
			"This tree was unpacked from an auto-generated GitHub source archive "
			"(${UHUB_ARCHIVE_VERSION}). Those never contain uhub's submodules: git "
			"cannot place submodule contents into a `git archive`, so the archive "
			"is incomplete by construction and there is no .git here to fetch them "
			"into.\n"
			"Use the complete source tarball attached to the release instead:\n"
			"  https://github.com/janvidar/uhub/releases  ->  uhub-<version>-src.tar.gz\n"
			"or build from a clone:\n"
			"  git clone --recursive https://github.com/janvidar/uhub.git")
	else()
		message (FATAL_ERROR
			"${what} is missing from ${path}.\n"
			"This source tree is incomplete and is not a git checkout, so the "
			"submodule cannot be fetched here.\n"
			"Use the source tarball attached to a release "
			"(https://github.com/janvidar/uhub/releases), or build from a clone:\n"
			"  git clone --recursive https://github.com/janvidar/uhub.git")
	endif()
endfunction()

find_package(Git)
find_package(SQLite3 REQUIRED)

enable_testing()

include(CheckSymbolExists)
include(CheckIncludeFile)
include(CheckTypeSize)

# Some functions need this to be found.
add_compile_definitions(_GNU_SOURCE)
set(CMAKE_REQUIRED_DEFINITIONS "${CMAKE_REQUIRED_DEFINITIONS} -D_GNU_SOURCE")

if (CMAKE_C_BYTE_ORDER STREQUAL "BIG_ENDIAN")
	add_compile_definitions(ARCH_BIGENDIAN)
endif()

if (NOT RELEASE)
	add_compile_definitions(DEBUG)
elseif (NOT MSVC)
	# Optimize release builds. Besides the obvious, this is a prerequisite for
	# _FORTIFY_SOURCE (added by the hardening block below): the fortified libc
	# checks are compiled in only when optimization is enabled.
	add_compile_options(-O2)
endif()

# Give the codebase defined behaviour for the two things it relies on that are
# otherwise UB: signed integer overflow (-fwrapv, wrap instead of UB) and
# type-punning through casts (-fno-strict-aliasing). This makes the build
# correct regardless of optimization level rather than depending on the
# compiler not exploiting the UB.
if (NOT MSVC)
	add_compile_options(-fwrapv -fno-strict-aliasing)
endif()

# Always treat warnings as errors. -Wall/-Wextra are turned on alongside so
# -Werror has warnings to act on -- the rest of the CMake build sets no warning
# level, whereas build.zig keeps -Wall -W on unconditionally.
if (MSVC)
	add_compile_options(/W4 /WX)
else()
	add_compile_options(-Wall -Wextra -Werror)
endif()

# --- Binary hardening -------------------------------------------------------
# Standard exploit-mitigation flags on GCC/Clang: stack canaries, FORTIFY,
# full RELRO + BIND_NOW, a non-executable stack, and a position-independent
# executable (ASLR for the main binary, not just the PIC libs). Every flag is
# feature-probed, so a toolchain/linker that lacks one (e.g. the macOS linker
# has no "-z relro") simply skips it rather than failing the build. Skipped for
# MSVC (different model) and for fuzzing builds (the sanitizer runtime brings
# its own hardening and FORTIFY conflicts with the ASan interceptors).
if (NOT MSVC AND NOT FUZZING)
	include(CheckCCompilerFlag)
	include(CheckLinkerFlag)
	include(CheckPIESupported)

	check_pie_supported(LANGUAGES C)
	if (CMAKE_C_LINK_PIE_SUPPORTED)
		set(CMAKE_POSITION_INDEPENDENT_CODE ON)
	endif()

	# On clang a flag that is recognized but does nothing for the target (e.g.
	# -fstack-clash-protection on arm64 macOS) only warns "argument unused", so
	# the probe would pass and then spam that warning on every TU. Promote it to
	# an error during the probe so such flags are dropped instead of added.
	set(_hardening_probe_flags "")
	if (CMAKE_C_COMPILER_ID MATCHES "Clang")
		set(_hardening_probe_flags "-Werror=unused-command-line-argument")
	endif()
	foreach (_flag -fstack-protector-strong -fstack-clash-protection)
		string(MAKE_C_IDENTIFIER "HAVE_CFLAG_${_flag}" _var)
		set(CMAKE_REQUIRED_FLAGS "${_hardening_probe_flags}")
		check_c_compiler_flag("${_flag}" ${_var})
		unset(CMAKE_REQUIRED_FLAGS)
		if (${_var})
			add_compile_options("${_flag}")
		endif()
	endforeach()

	if (RELEASE)
		# Redefinition is harmless but noisy if the toolchain predefines it.
		add_compile_options(-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2)
	endif()

	foreach (_lflag "-Wl,-z,relro" "-Wl,-z,now" "-Wl,-z,noexecstack")
		string(MAKE_C_IDENTIFIER "HAVE_LDFLAG_${_lflag}" _var)
		check_linker_flag(C "${_lflag}" ${_var})
		if (${_var})
			add_link_options("${_lflag}")
		endif()
	endforeach()
endif()
# ---------------------------------------------------------------------------

if (FUZZING)
	if (NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
		message(FATAL_ERROR "FUZZING requires clang (libFuzzer). Re-run cmake with CC=clang.")
	endif()
	# Instrument every translation unit (adc/util/network libs included) so
	# the fuzzer gets coverage feedback and ASan/UBSan checks across the whole
	# parse path, not just the harness object. The fuzz target itself adds the
	# libFuzzer runtime at link time below.
	set(FUZZ_SANITIZERS "address,undefined,fuzzer-no-link")
	string(APPEND CMAKE_C_FLAGS " -fsanitize=${FUZZ_SANITIZERS} -fno-omit-frame-pointer -g -O1")
endif()

# TLS is mandatory. find_package(OpenSSL) also locates LibreSSL (point it at a
# LibreSSL prefix with -DOPENSSL_ROOT_DIR=... when both are installed).
find_package(OpenSSL REQUIRED)

# FindOpenSSL does not distinguish LibreSSL, which masquerades as OpenSSL 2.0.0
# via OPENSSL_VERSION_NUMBER. Report the real provider so a LibreSSL build is
# obvious in the configure output.
unset(LIBRESSL_VERSION)
if (EXISTS "${OPENSSL_INCLUDE_DIR}/openssl/opensslv.h")
	file(STRINGS "${OPENSSL_INCLUDE_DIR}/openssl/opensslv.h" _libressl_text
		REGEX "^#[ \t]*define[ \t]+LIBRESSL_VERSION_TEXT")
	if (_libressl_text)
		string(REGEX MATCH "\"([^\"]+)\"" _m "${_libressl_text}")
		set(LIBRESSL_VERSION "${CMAKE_MATCH_1}")
	endif()
endif()
# uhub requires OpenSSL >= 3.0 or the contemporaneous LibreSSL >= 3.4 (both ship
# the opaque-struct API and TLS 1.3 unconditionally). Fail early at configure
# time; openssl.c also enforces this with a compile-time #error.
if (LIBRESSL_VERSION)
	message(STATUS "TLS provider: ${LIBRESSL_VERSION}")
	string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" _libressl_ver "${LIBRESSL_VERSION}")
	if (_libressl_ver AND _libressl_ver VERSION_LESS 3.4.0)
		message(FATAL_ERROR "uhub requires LibreSSL >= 3.4.0 (found ${_libressl_ver})")
	endif()
else()
	message(STATUS "TLS provider: OpenSSL ${OPENSSL_VERSION}")
	if (OPENSSL_VERSION AND OPENSSL_VERSION VERSION_LESS 3.0.0)
		message(FATAL_ERROR "uhub requires OpenSSL >= 3.0.0 (found ${OPENSSL_VERSION})")
	endif()
endif()

if (SYSTEMD_SUPPORT)
	find_package(PkgConfig REQUIRED)
	pkg_check_modules(SD REQUIRED IMPORTED_TARGET libsystemd)
endif()

if (MSVC)
	add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

check_include_file(stdint.h HAVE_STDINT_H)
check_include_file(sys/types.h HAVE_SYS_TYPES_H)
if (HAVE_SYS_TYPES_H)
	list(APPEND CMAKE_EXTRA_INCLUDE_FILES "sys/types.h")
endif()
check_include_file(sys/uio.h HAVE_SYS_UIO_H)
check_type_size(ssize_t SSIZE_T)
check_symbol_exists(memmem string.h HAVE_MEMMEM)
check_symbol_exists(strndup string.h HAVE_STRNDUP)
check_symbol_exists(writev sys/uio.h HAVE_FUNC_WRITEV)

# These directories hold sources and generated headers (version.h/system.h);
# every uhub target needs them, so keep them at directory scope.
include_directories("${UHUB_SOURCE_DIR}")
include_directories("${PROJECT_BINARY_DIR}")

# system.h pulls in <openssl/*.h>, so every translation unit (including the
# openssl.c in the network static lib and the plugins) must compile against the
# same TLS headers it will link against. The link libraries alone do not carry
# this to the static libs, so apply the include dir at directory scope -- this
# is what lets a LibreSSL prefix (-DOPENSSL_ROOT_DIR=...) build correctly.
include_directories("${OPENSSL_INCLUDE_DIR}")

file (GLOB uhub_SOURCES CONFIGURE_DEPENDS ${UHUB_SOURCE_DIR}/core/*.c)
list (REMOVE_ITEM uhub_SOURCES
	${UHUB_SOURCE_DIR}/core/gen_config.c
	${UHUB_SOURCE_DIR}/core/main.c
)

# The hub-agnostic half of the blob/seed cache. These will become their own
# uhub-seeder daemon; until the hub is unwired from them they are still compiled
# into anything that links the hub core.
file (GLOB seeder_SOURCES CONFIGURE_DEPENDS ${UHUB_SOURCE_DIR}/seeder/*.c)


# autotest-bin exercises the daemon's modules too, but never its main().
set (seeder_test_SOURCES ${seeder_SOURCES})
list (REMOVE_ITEM seeder_test_SOURCES ${UHUB_SOURCE_DIR}/seeder/main.c)

# libbz2, for uhub-fuse: a peer's share is browsed by reading its file list,
# which every DC client publishes bzip2-compressed. It ships no .pc file, hence
# find_library rather than pkg-config.
#
# Optional on purpose. fuse/filelist.c is compiled into autotest-bin so that its
# parser -- which reads bytes a stranger sent and turns them into path
# components -- is tested in every build, and that part needs no library at all.
# Without libbz2 the decompressor is a stub, the handful of tests that need one
# skip, and only uhub-fuse itself insists on it.
find_path(BZIP2_INCLUDE_DIR bzlib.h)
find_library(BZIP2_LIBRARY NAMES bz2 bzip2)
if (BZIP2_INCLUDE_DIR AND BZIP2_LIBRARY)
	set (HAVE_BZLIB ON)
	message (STATUS "bzip2: ${BZIP2_LIBRARY}")
else()
	set (HAVE_BZLIB OFF)
	message (STATUS "bzip2: not found (uhub-fuse needs it; the file list tests will skip)")
endif()

# The filesystem client. fs.c and main.c are the only files that include
# <fuse.h>; everything else is ordinary C that autotest-bin compiles whether or
# not libfuse3 is installed, which is what keeps the path, roster and rendering
# logic under test on a machine that cannot mount anything.
file (GLOB fuse_SOURCES CONFIGURE_DEPENDS ${UHUB_SOURCE_DIR}/fuse/*.c)
set (fuse_test_SOURCES ${fuse_SOURCES})
list (REMOVE_ITEM fuse_test_SOURCES
	${UHUB_SOURCE_DIR}/fuse/main.c
	${UHUB_SOURCE_DIR}/fuse/fs.c)

file (GLOB adc_SOURCES     CONFIGURE_DEPENDS ${UHUB_SOURCE_DIR}/adc/*.c)
file (GLOB network_SOURCES CONFIGURE_DEPENDS ${UHUB_SOURCE_DIR}/network/*.c)
file (GLOB utils_SOURCES   CONFIGURE_DEPENDS ${UHUB_SOURCE_DIR}/util/*.c)

set (adcclient_SOURCES
	${UHUB_SOURCE_DIR}/tools/adcclient.c
	${UHUB_SOURCE_DIR}/core/ioqueue.c
)

add_library(adc       STATIC ${adc_SOURCES})
add_library(network   STATIC ${network_SOURCES})
add_library(utils     STATIC ${utils_SOURCES})

# The seed cache daemon: every seeder module, plus the ADC client it uses to log
# into the hub (adcclient_SOURCES also carries core/ioqueue.c, which adcclient
# needs and which is not otherwise linked here).
add_executable(uhub-seeder ${seeder_SOURCES} ${adcclient_SOURCES})
target_link_libraries(uhub-seeder adc network utils SQLite::SQLite3)


# utils and network are linked into the loadable mod_*.so plugins, so they
# need position-independent code.
set_target_properties(utils network PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_dependencies(adc utils)
add_dependencies(network utils)

add_executable(uhub ${UHUB_SOURCE_DIR}/core/main.c ${uhub_SOURCES})

# exotic, the test framework, pulled in as a git submodule at third_party/exotic
# (pinned by .gitmodules + the recorded commit). Nothing but autotest-bin uses
# it, so a tree without it still builds the hub; see the UHUB_TESTS option.
set (EXOTIC_DIR ${CMAKE_SOURCE_DIR}/third_party/exotic)
if (UHUB_TESTS AND NOT EXISTS ${EXOTIC_DIR}/CMakeLists.txt)
	uhub_submodule_missing("The exotic test framework" "third_party/exotic")
endif()
if (NOT UHUB_TESTS)
	message (STATUS "Tests disabled (UHUB_TESTS=OFF): building the hub without autotest-bin")
endif()

# Everything down to the matching `endif() # UHUB_TESTS` builds autotest-bin and
# is left unindented so the block reads as a diff against the unconditional
# version it replaced.
if (UHUB_TESTS)

# exotic declares add_library() without an explicit type, so it would follow a
# consumer's BUILD_SHARED_LIBS. Force static for its subdirectory only, so
# autotest-bin needs no RPATH, then restore whatever the user asked for.
set (_uhub_saved_shared_libs ${BUILD_SHARED_LIBS})
set (BUILD_SHARED_LIBS OFF)
# EXOTIC_INSTALL / EXOTIC_BUILD_TESTS default to "am I the top-level project",
# so both turn themselves off here; exotic contributes only its two libraries.
add_subdirectory(${EXOTIC_DIR} EXCLUDE_FROM_ALL)
set (BUILD_SHARED_LIBS ${_uhub_saved_shared_libs})
# Upstream code, not ours: exempt it from the project-wide -Werror, as QuickJS is.
if (MSVC)
	target_compile_options(exotic PRIVATE /w)
	target_compile_options(exotic_main PRIVATE /w)
else()
	target_compile_options(exotic PRIVATE -w)
	target_compile_options(exotic_main PRIVATE -w)
endif()

# Build the autotest driver from the *.tcc test sources. exotic_add_tests() in
# MODE AUTO (the default) compiles each .tcc as its own translation unit and
# relies on the constructor each EXO_TEST emits to self-register, so there is no
# code generation step and no Perl. CONFIGURE_DEPENDS re-globs when a .tcc is
# added or removed.
#
# Deliberately NOT using DISCOVER (one CTest entry per EXO_TEST): the suite is
# order-dependent. 19 of the 29 .tcc files share state across tests through
# *_setup / *_teardown pairs (route_setup allocates the hub the route_maxq_*
# tests then dereference, and so on), so running a test on its own crashes or
# fails. The whole binary is registered as a single CTest entry instead, which
# preserves the registration order the tests rely on.
set (AUTOTEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/autotest")
file (GLOB autotest_TCC CONFIGURE_DEPENDS ${AUTOTEST_DIR}/test_*.tcc)
list (SORT autotest_TCC)

exotic_add_tests(autotest-bin
	SOURCES ${autotest_TCC}
	WORKING_DIRECTORY ${PROJECT_BINARY_DIR})

# mod_auth_sqlite.c is compiled into the test binary (not just built as a
# loadable module) so test_mod_auth_sqlite.tcc can drive its auth functions
# directly via plugin_register(); it pulls in SQLite, hence the extra link.
# The seeder's hub connection is built on tools/adcclient.c, so the tests need
# it too. Listed directly rather than via adcclient_SOURCES, which also names
# core/ioqueue.c -- already here through the core glob, and a duplicate symbol.
target_sources(autotest-bin PRIVATE
	${uhub_SOURCES}
	${seeder_test_SOURCES}
	${fuse_test_SOURCES}
	${UHUB_SOURCE_DIR}/tools/adcclient.c
	${UHUB_SOURCE_DIR}/plugins/mod_auth_sqlite.c
	# Every plugin exports the same two entry points, so mod_chat_history.c is
	# pulled in through a shim that renames them rather than compiled directly
	# -- otherwise they would clash with mod_auth_sqlite's above.
	${AUTOTEST_DIR}/mod_chat_history_shim.c
	${AUTOTEST_DIR}/mod_users_shim.c
	${AUTOTEST_DIR}/mod_guest_passwd_shim.c
	${AUTOTEST_DIR}/mod_joins_shim.c
	${AUTOTEST_DIR}/mod_welcome_shim.c
	${AUTOTEST_DIR}/mod_no_guest_downloads_shim.c
	${AUTOTEST_DIR}/mod_auth_simple_shim.c
	# Shared by the test files, so compiled once rather than included.
	${AUTOTEST_DIR}/testutil_net.c)
target_include_directories(autotest-bin PRIVATE ${AUTOTEST_DIR})

# fuse/filelist.c is in fuse_test_SOURCES. Its parser needs no library; its
# decompressor does, and stubs itself out without one.
if (HAVE_BZLIB)
	target_include_directories(autotest-bin PRIVATE ${BZIP2_INCLUDE_DIR})
	target_link_libraries(autotest-bin PRIVATE ${BZIP2_LIBRARY})
	target_compile_definitions(autotest-bin PRIVATE HAVE_BZLIB)
endif()
# Absolute path to the autotest/ dir so tests can locate checked-in fixtures
# (e.g. the TLS test certificate) regardless of the working directory.
target_compile_definitions(autotest-bin PRIVATE UHUB_TEST_DIR="${AUTOTEST_DIR}")

endif() # UHUB_TESTS

add_executable(uhub-passwd ${UHUB_SOURCE_DIR}/tools/uhub-passwd.c)

add_library(mod_example MODULE ${UHUB_SOURCE_DIR}/plugins/mod_example.c)
add_library(mod_welcome MODULE ${UHUB_SOURCE_DIR}/plugins/mod_welcome.c)
add_library(mod_logging MODULE ${UHUB_SOURCE_DIR}/plugins/mod_logging.c ${UHUB_SOURCE_DIR}/adc/sid.c)
add_library(mod_auth_simple MODULE ${UHUB_SOURCE_DIR}/plugins/mod_auth_simple.c)
add_library(mod_chat_history MODULE ${UHUB_SOURCE_DIR}/plugins/mod_chat_history.c)
add_library(mod_chat_only MODULE ${UHUB_SOURCE_DIR}/plugins/mod_chat_only.c)
add_library(mod_chat_is_privileged MODULE ${UHUB_SOURCE_DIR}/plugins/mod_chat_is_privileged.c)
add_library(mod_topic MODULE ${UHUB_SOURCE_DIR}/plugins/mod_topic.c)
add_library(mod_ucmd MODULE ${UHUB_SOURCE_DIR}/plugins/mod_ucmd.c)
add_library(mod_no_guest_downloads MODULE ${UHUB_SOURCE_DIR}/plugins/mod_no_guest_downloads.c)
add_library(mod_flood MODULE ${UHUB_SOURCE_DIR}/plugins/mod_flood.c)
add_library(mod_auth_sqlite MODULE ${UHUB_SOURCE_DIR}/plugins/mod_auth_sqlite.c)
add_library(mod_selfregister MODULE ${UHUB_SOURCE_DIR}/plugins/mod_selfregister.c)
add_library(mod_users MODULE ${UHUB_SOURCE_DIR}/plugins/mod_users.c)
add_library(mod_guest_passwd MODULE ${UHUB_SOURCE_DIR}/plugins/mod_guest_passwd.c)
add_library(mod_joins MODULE ${UHUB_SOURCE_DIR}/plugins/mod_joins.c)

if(JAVASCRIPT_SUPPORT)
	# QuickJS engine, pulled in as a git submodule at third_party/quickjs
	# (quickjs-ng, pinned by .gitmodules + the recorded commit). Built as its own
	# static lib so the project-wide -Werror/-W4 does not apply to it: QuickJS is
	# third-party and is compiled with warnings disabled.
	set(QUICKJS_DIR ${CMAKE_SOURCE_DIR}/third_party/quickjs)
	if(NOT EXISTS ${QUICKJS_DIR}/quickjs.c)
		uhub_submodule_missing(
			"JAVASCRIPT_SUPPORT is ON but the QuickJS engine"
			"third_party/quickjs")
	endif()
	add_library(quickjs STATIC
		${QUICKJS_DIR}/quickjs.c
		${QUICKJS_DIR}/libregexp.c
		${QUICKJS_DIR}/libunicode.c
		${QUICKJS_DIR}/dtoa.c)
	target_compile_definitions(quickjs PRIVATE _GNU_SOURCE)
	target_include_directories(quickjs PUBLIC ${QUICKJS_DIR})
	set_target_properties(quickjs PROPERTIES POSITION_INDEPENDENT_CODE ON)
	if(MSVC)
		target_compile_options(quickjs PRIVATE /w)
		target_compile_definitions(quickjs PRIVATE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601)
	else()
		target_compile_options(quickjs PRIVATE -w)
	endif()

	add_library(mod_javascript MODULE ${UHUB_SOURCE_DIR}/plugins/mod_javascript.c)
	set_target_properties(mod_javascript PROPERTIES PREFIX "")
	target_link_libraries(mod_javascript quickjs utils)
	if(UNIX)
		# QuickJS uses libm and the dynamic loader / pthreads.
		find_library(M_LIBRARIES m)
		if(M_LIBRARIES)
			target_link_libraries(mod_javascript ${M_LIBRARIES})
		endif()
		target_link_libraries(mod_javascript ${CMAKE_DL_LIBS} pthread)
	endif()

	# Host test: dlopen's mod_javascript.so and drives the example scripts.
	# Run with `test_mod_javascript ./mod_javascript.so <srcdir>/doc/js`.
	if(UNIX)
		add_executable(test_mod_javascript ${CMAKE_SOURCE_DIR}/test/js/test_mod_javascript.c)
		target_link_libraries(test_mod_javascript ${CMAKE_DL_LIBS})
		add_dependencies(test_mod_javascript mod_javascript)
	endif()
endif()

set_target_properties(
	mod_example
	mod_welcome
	mod_logging
	mod_auth_simple
	mod_auth_sqlite
	mod_selfregister
	mod_users
	mod_guest_passwd
	mod_joins
	mod_chat_history
	mod_chat_only
	mod_chat_is_privileged
	mod_no_guest_downloads
	mod_flood
	mod_topic
	mod_ucmd
	PROPERTIES PREFIX "")

# SQLite is linked into the hub itself (not only into the plugins) because the
# BBS0 bulletin board index in src/core/bbs_index.c lives there.
target_link_libraries(uhub ${CMAKE_DL_LIBS} adc network utils SQLite::SQLite3)

# The hub resolves its default plugin set and default config path against these
# at compile time. autotest-bin drives plugin_load_defaults() too, so it needs
# the same values; src/uhub_limits.h supplies /usr/lib/uhub, /etc/uhub and
# /var/lib/uhub as fallbacks for builds that do not define them at all.
set (UHUB_PATH_DEFINITIONS
	UHUB_PLUGIN_DIR="${UHUB_PLUGIN_DIR}"
	UHUB_CONFIG_DIR="${UHUB_CONFIG_DIR}"
	UHUB_STATE_DIR="${UHUB_STATE_DIR}")
target_compile_definitions(uhub PRIVATE ${UHUB_PATH_DEFINITIONS})
target_link_libraries(uhub-passwd SQLite::SQLite3 utils)
if (UHUB_TESTS)
	target_link_libraries(autotest-bin PRIVATE ${CMAKE_DL_LIBS} adc network utils SQLite::SQLite3)
	target_compile_definitions(autotest-bin PRIVATE ${UHUB_PATH_DEFINITIONS})
endif()
target_link_libraries(mod_example utils)
target_link_libraries(mod_welcome network utils)
target_link_libraries(mod_auth_simple utils)
target_link_libraries(mod_auth_sqlite SQLite::SQLite3 utils)
target_link_libraries(mod_selfregister utils)
target_link_libraries(mod_users utils)
target_link_libraries(mod_guest_passwd utils)
target_link_libraries(mod_joins utils)
target_link_libraries(mod_chat_history SQLite::SQLite3 utils)
target_link_libraries(mod_no_guest_downloads utils)
target_link_libraries(mod_flood utils)
target_link_libraries(mod_chat_only utils)
target_link_libraries(mod_chat_is_privileged utils)
target_link_libraries(mod_logging network utils)
target_link_libraries(mod_topic utils)
target_link_libraries(mod_ucmd utils)

if(WIN32)
	target_link_libraries(uhub ws2_32)
	if (UHUB_TESTS)
		target_link_libraries(autotest-bin PRIVATE ws2_32)
	endif()
	target_link_libraries(mod_logging ws2_32)
	target_link_libraries(mod_welcome ws2_32)
endif()

if(UNIX)
	add_library(adcclient STATIC ${adcclient_SOURCES})
	add_executable(uhub-admin ${UHUB_SOURCE_DIR}/tools/admin.c)
	target_link_libraries(uhub-admin adcclient adc network utils pthread)
	# Scriptable ADC client for the end-to-end tests (test/e2e/).
	add_executable(adc_cmd ${CMAKE_SOURCE_DIR}/test/e2e/adc_cmd.c)
	target_include_directories(adc_cmd PRIVATE ${UHUB_SOURCE_DIR}/tools)
	target_link_libraries(adc_cmd adcclient adc network utils pthread)
	# Puts a file into a seed cache and prints its TTH, so an end-to-end script
	# can set up content to be served without a real DC client to transfer it
	# in first. Test-only, not installed.
	add_executable(seed_put ${CMAKE_SOURCE_DIR}/test/e2e/seed_put.c
		${UHUB_SOURCE_DIR}/seeder/cache.c
		${UHUB_SOURCE_DIR}/seeder/sniff.c)
	target_link_libraries(seed_put adc network utils SQLite::SQLite3 pthread)

	# A user on a hub with a share, for uhub-fuse's browse tests: uhub-seeder
	# serves content by hash and has no share to list, so it cannot stand in
	# for a peer being browsed. Needs libbz2 for the file list it publishes.
	if (HAVE_BZLIB)
		add_executable(filelist_peer ${CMAKE_SOURCE_DIR}/test/e2e/filelist_peer.c ${adcclient_SOURCES})
		target_include_directories(filelist_peer PRIVATE ${UHUB_SOURCE_DIR}/tools ${BZIP2_INCLUDE_DIR})
		target_link_libraries(filelist_peer adc network utils ${BZIP2_LIBRARY} pthread)
	endif()

	# Test-only plugin exercising the validate/ban hooks (not installed).
	add_library(mod_e2e_test MODULE ${CMAKE_SOURCE_DIR}/test/e2e/mod_e2e_test.c)
	set_target_properties(mod_e2e_test PROPERTIES PREFIX "")
	target_link_libraries(mod_e2e_test utils)
	target_link_libraries(uhub pthread)
	# libutils carries util/threads.c; glibc folds pthread_create into libc but
	# FreeBSD does not, so the seeder has to ask for it too.
	target_link_libraries(uhub-seeder pthread)
	if (UHUB_TESTS)
		target_link_libraries(autotest-bin PRIVATE pthread)
	endif()

	# uhub-fuse: the hub, mounted. An ordinary ADC client like uhub-seeder, so
	# it links the same libraries plus libfuse3. Off by default: libfuse is a
	# dependency the hub itself does not have, and the mount is Linux/macOS only.
	if (FUSE_SUPPORT)
		find_package(PkgConfig REQUIRED)
		pkg_check_modules(FUSE3 REQUIRED IMPORTED_TARGET fuse3)
		message (STATUS "FUSE support: libfuse ${FUSE3_VERSION}")

		if (NOT HAVE_BZLIB)
			message (FATAL_ERROR "FUSE_SUPPORT needs libbz2 (install libbz2-dev): "
				"a peer's share is browsed by reading its bzip2-compressed file list.")
		endif()
		# The transfer half is uhub-seeder's, driven rather than reimplemented:
		# the client-to-client protocol, the content cache and the grants that
		# authorise a connection. Only those three, not the whole daemon --
		# nothing here wants its hub connection, its config or its boards.
		set (fuse_seeder_SOURCES
			${UHUB_SOURCE_DIR}/seeder/cache.c
			${UHUB_SOURCE_DIR}/seeder/cc.c
			${UHUB_SOURCE_DIR}/seeder/grant.c
			${UHUB_SOURCE_DIR}/seeder/sniff.c)
		add_executable(uhub-fuse ${fuse_SOURCES} ${fuse_seeder_SOURCES} ${adcclient_SOURCES})
		target_include_directories(uhub-fuse PRIVATE ${BZIP2_INCLUDE_DIR})
		target_compile_definitions(uhub-fuse PRIVATE HAVE_BZLIB)
		target_link_libraries(uhub-fuse adc network utils PkgConfig::FUSE3 SQLite::SQLite3 ${BZIP2_LIBRARY} pthread)
	endif()

	if (ADC_STRESS)
		add_executable(adcrush ${UHUB_SOURCE_DIR}/tools/adcrush.c ${adcclient_SOURCES})
		target_link_libraries(adcrush adcclient adc network utils pthread)

		add_executable(linktest ${UHUB_SOURCE_DIR}/tools/linktest.c ${adcclient_SOURCES})
		target_link_libraries(linktest adcclient adc network utils pthread)
	endif()
endif()

# UHUB_FROM_GIT guards this: without it, unpacking a tarball inside some other
# git working tree would stamp that repository's hash onto the build.
if (NOT UHUB_REVISION AND GIT_FOUND AND UHUB_FROM_GIT)
	execute_process(COMMAND ${GIT_EXECUTABLE} show -s --pretty=format:%h
					WORKING_DIRECTORY ${UHUB_SOURCE_DIR}
					OUTPUT_VARIABLE UHUB_REVISION_TEMP
					OUTPUT_STRIP_TRAILING_WHITESPACE)
	if (UHUB_REVISION_TEMP)
		set (UHUB_REVISION "git-${UHUB_REVISION_TEMP}")
	endif()
endif()

# No git, but built from an archive that git stamped on its way out (see
# .gitattributes), so the exact provenance is still known.
if (NOT UHUB_REVISION AND UHUB_ARCHIVE_VERSION)
	if (UHUB_ARCHIVE_VERSION STREQUAL UHUB_VERSION_STRING)
		# An archive of the release tag itself; the version says it all.
		set (UHUB_REVISION "release")
	else()
		# A describe string such as "0.8.0-3-g113a125": keep only the suffix,
		# since UHUB_GIT_VERSION prepends the version anyway.
		string (REGEX REPLACE "^${UHUB_VERSION_STRING}-" ""
			UHUB_REVISION "${UHUB_ARCHIVE_VERSION}")
	endif()
endif()

if (NOT UHUB_REVISION)
	set (UHUB_REVISION "release")
endif()

# A pre-release says on its own that it is not a release: "0.9.0-dev", not
# "0.9.0-dev-release"; a git build still gets its hash, "0.9.0-dev-git-1a2b3c4".
if (UHUB_VERSION_PRERELEASE AND UHUB_REVISION STREQUAL "release")
	set (UHUB_GIT_VERSION "${UHUB_VERSION_STRING}")
else()
	set (UHUB_GIT_VERSION "${UHUB_VERSION_STRING}-${UHUB_REVISION}")
endif()
message (STATUS "Configuring uhub version: ${UHUB_GIT_VERSION}")

set(SSL_LIBS OpenSSL::SSL OpenSSL::Crypto)

target_link_libraries(uhub ${SSL_LIBS})
target_link_libraries(uhub-seeder ${SSL_LIBS})
if (UHUB_TESTS)
	target_link_libraries(autotest-bin PRIVATE ${SSL_LIBS})
endif()
if(UNIX)
	target_link_libraries(uhub-admin ${SSL_LIBS})
	target_link_libraries(adc_cmd ${SSL_LIBS})
	if (TARGET filelist_peer)
		target_link_libraries(filelist_peer ${SSL_LIBS})
	endif()
	target_link_libraries(seed_put ${SSL_LIBS})
	if (FUSE_SUPPORT)
		target_link_libraries(uhub-fuse ${SSL_LIBS})
	endif()
endif()
target_link_libraries(mod_welcome ${SSL_LIBS})
target_link_libraries(mod_logging ${SSL_LIBS})
if (ADC_STRESS)
	target_link_libraries(adcrush ${SSL_LIBS})
	target_link_libraries(linktest ${SSL_LIBS})
endif()

if (SYSTEMD_SUPPORT)
	# libsystemd is needed by util/log.c (sd_journal_print), which lives in
	# libutils -- so attach it there and let it propagate to everything that
	# links utils. This used to be a hand-maintained list of targets, and it
	# drifted: uhub-seeder and the seeder test helpers were added later and
	# failed to link with SYSTEMD_SUPPORT=ON.
	target_link_libraries(utils PUBLIC PkgConfig::SD)
	add_compile_definitions(SYSTEMD)
endif()

if (FUZZING)
	# Define a fuzz target. Extra args after the name are additional sources
	# (e.g. the core objects needed by the command parser).
	macro(add_fuzzer name)
		add_executable(${name} ${ARGN})
		target_link_libraries(${name} adc network utils ${CMAKE_DL_LIBS} ${SSL_LIBS})
		if (UNIX)
			target_link_libraries(${name} pthread)
		endif()
		# Pull in the libFuzzer runtime (provides main()) plus the runtime
		# sanitizers for the harness object itself.
		set_target_properties(${name} PROPERTIES
			LINK_FLAGS "-fsanitize=address,undefined,fuzzer")
	endmacro()

	# A fuzz target that compiles the hub core in (same source set as
	# autotest-bin, minus main.c / gen_config.c). The core carries the BBS0
	# index, so every one of these needs SQLite whether or not the harness
	# itself touches a board.
	macro(add_core_fuzzer name source)
		add_fuzzer(${name} ${source} ${uhub_SOURCES})
		target_link_libraries(${name} SQLite::SQLite3)
	endmacro()

	add_fuzzer(fuzz_message      ${UHUB_SOURCE_DIR}/tools/fuzz_message.c)
	add_fuzzer(fuzz_adc_escape   ${UHUB_SOURCE_DIR}/tools/fuzz_adc_escape.c)
	add_fuzzer(fuzz_ipcalc       ${UHUB_SOURCE_DIR}/tools/fuzz_ipcalc.c)
	add_fuzzer(fuzz_config_token ${UHUB_SOURCE_DIR}/tools/fuzz_config_token.c)
	# command_parse() lives in the hub core.
	add_core_fuzzer(fuzz_command_parser ${UHUB_SOURCE_DIR}/tools/fuzz_command_parser.c)
	# metrics_classify_request() likewise lives in the hub core.
	add_core_fuzzer(fuzz_metrics        ${UHUB_SOURCE_DIR}/tools/fuzz_metrics.c)
	# hub_handle_info_login() (the connect-time INF checks) is in the hub core too.
	add_core_fuzzer(fuzz_login          ${UHUB_SOURCE_DIR}/tools/fuzz_login.c)
	# The BBS0 commands live in the hub core and pull in the SQLite index.
	add_core_fuzzer(fuzz_bbs            ${UHUB_SOURCE_DIR}/tools/fuzz_bbs.c)
	# The BBS0 post document parser is the seeder's, not the hub's: it needs
	# only seeder/post.c and the magnet scanner it hands the body to.
	add_fuzzer(fuzz_bbs_post ${UHUB_SOURCE_DIR}/tools/fuzz_bbs_post.c
		${UHUB_SOURCE_DIR}/seeder/post.c ${UHUB_SOURCE_DIR}/seeder/embed.c)
	# uhub-fuse's file list parser: XML and bzip2 from another user, turned
	# into names in a mounted filesystem. The harness compresses its input, so
	# unlike the parser it does need the library.
	if (HAVE_BZLIB)
		add_fuzzer(fuzz_filelist ${UHUB_SOURCE_DIR}/tools/fuzz_filelist.c
			${UHUB_SOURCE_DIR}/fuse/filelist.c)
		target_include_directories(fuzz_filelist PRIVATE ${BZIP2_INCLUDE_DIR})
		target_compile_definitions(fuzz_filelist PRIVATE HAVE_BZLIB)
		target_link_libraries(fuzz_filelist ${BZIP2_LIBRARY})
	else()
		message (STATUS "fuzz_filelist skipped: libbz2 not found")
	endif()
endif()

configure_file ("${UHUB_SOURCE_DIR}/version.h.in" "${PROJECT_BINARY_DIR}/version.h")
configure_file ("${UHUB_SOURCE_DIR}/system.h.in" "${PROJECT_BINARY_DIR}/system.h")

if (LOWLEVEL_DEBUG)
	add_compile_definitions(LOWLEVEL_DEBUG)
endif()

# Installs a sample configuration file without ever clobbering a live one. Every
# file here is meant to be edited in place, so an existing copy is left exactly
# as it is and only the missing ones are written -- the same courtesy
# %config(noreplace) gives an RPM upgrade (doc/uhub.spec) and CONFIG_PROTECT
# gives a Gentoo one, extended to a plain "make install" over a running hub.
# OPTIONAL keeps the old behaviour of skipping a source file that is not there.
function (uhub_install_config)
	cmake_parse_arguments (ARG "OPTIONAL" "DESTINATION" "FILES;PERMISSIONS" ${ARGN})
	set (perms "")
	if (ARG_PERMISSIONS)
		string (REPLACE ";" " " perms "PERMISSIONS ${ARG_PERMISSIONS}")
	endif()
	# file(INSTALL) prepends $ENV{DESTDIR} on its own -- which is why the
	# generated cmake_install.cmake never mentions it -- so only the EXISTS
	# probe spells it out. Prefixing the DESTINATION too would stage the file
	# under DESTDIR twice.
	foreach (src IN LISTS ARG_FILES)
		get_filename_component (name "${src}" NAME)
		install (CODE "
			if (EXISTS \"\$ENV{DESTDIR}${ARG_DESTINATION}/${name}\")
				message (STATUS \"Keeping existing: ${ARG_DESTINATION}/${name}\")
			elseif (EXISTS \"${src}\")
				file (INSTALL DESTINATION \"${ARG_DESTINATION}\" TYPE FILE ${perms} FILES \"${src}\")
			elseif (NOT ${ARG_OPTIONAL})
				message (FATAL_ERROR \"Missing configuration file: ${src}\")
			endif()
		")
	endforeach()
endfunction()

if (UNIX)
	install( TARGETS uhub uhub-passwd uhub-seeder RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} )
	if (FUSE_SUPPORT)
		install( TARGETS uhub-fuse RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} )
	endif()

	# mod_example is sample code, not a feature -- it is built (so it keeps
	# compiling against the current plugin API) but deliberately not installed.
	install( TARGETS mod_welcome mod_logging mod_auth_simple mod_auth_sqlite mod_selfregister mod_users mod_guest_passwd mod_joins mod_chat_history mod_chat_only mod_chat_is_privileged mod_topic mod_no_guest_downloads mod_flood mod_ucmd DESTINATION ${UHUB_PLUGIN_DIR} OPTIONAL )
	if(JAVASCRIPT_SUPPORT)
		install( TARGETS mod_javascript DESTINATION ${UHUB_PLUGIN_DIR} OPTIONAL )
	endif()

	uhub_install_config( FILES
		${CMAKE_CURRENT_SOURCE_DIR}/doc/uhub.conf
		${CMAKE_CURRENT_SOURCE_DIR}/doc/plugins.conf
		${CMAKE_CURRENT_SOURCE_DIR}/doc/messages.conf
		${CMAKE_CURRENT_SOURCE_DIR}/doc/users.conf
		${CMAKE_CURRENT_SOURCE_DIR}/doc/rules.txt
		${CMAKE_CURRENT_SOURCE_DIR}/doc/motd.txt
		${CMAKE_CURRENT_SOURCE_DIR}/doc/boards.conf
		DESTINATION ${UHUB_CONFIG_DIR} )

	# The hub creates its default user database here when no plugins.conf
	# overrides the built-in plugin set.
	install( DIRECTORY DESTINATION ${UHUB_STATE_DIR} )

	install( FILES
		${CMAKE_CURRENT_SOURCE_DIR}/doc/uhub.1
		${CMAKE_CURRENT_SOURCE_DIR}/doc/uhub-passwd.1
		${CMAKE_CURRENT_SOURCE_DIR}/doc/uhub-seeder.1
		DESTINATION ${CMAKE_INSTALL_MANDIR}/man1 )
	if (FUSE_SUPPORT)
		install( FILES ${CMAKE_CURRENT_SOURCE_DIR}/doc/uhub-fuse.1
			DESTINATION ${CMAKE_INSTALL_MANDIR}/man1 )
	endif()

	# systemd units. Only installed for a build with SYSTEMD_SUPPORT: the hub's
	# unit is Type=notify, and a hub built without it never sends readiness and
	# would be killed at the start timeout.
	if (SYSTEMD_SUPPORT)
		configure_file (${CMAKE_CURRENT_SOURCE_DIR}/doc/systemd/uhub.service.in
			${PROJECT_BINARY_DIR}/uhub.service @ONLY)
		configure_file (${CMAKE_CURRENT_SOURCE_DIR}/doc/systemd/uhub-seeder.service.in
			${PROJECT_BINARY_DIR}/uhub-seeder.service @ONLY)
		install( FILES
			${PROJECT_BINARY_DIR}/uhub.service
			${PROJECT_BINARY_DIR}/uhub-seeder.service
			DESTINATION ${UHUB_SYSTEMD_UNIT_DIR} )
		# The seeder keeps its cache here; the hub's own state directory is
		# installed above.
		install( DIRECTORY DESTINATION ${UHUB_STATE_DIR}/seed )
	endif()

	# The seeder config carries a cleartext password for its bot account, so it
	# is installed private rather than world readable like the hub's. The same
	# goes for the mount's, for the same reason.
	uhub_install_config( FILES ${CMAKE_CURRENT_SOURCE_DIR}/doc/uhub-seeder.conf DESTINATION ${UHUB_CONFIG_DIR}
		PERMISSIONS OWNER_READ OWNER_WRITE OPTIONAL )
	if (FUSE_SUPPORT)
		uhub_install_config( FILES ${CMAKE_CURRENT_SOURCE_DIR}/doc/uhub-fuse.conf DESTINATION ${UHUB_CONFIG_DIR}
			PERMISSIONS OWNER_READ OWNER_WRITE OPTIONAL )
	endif()
endif()
