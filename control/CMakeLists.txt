cmake_minimum_required(VERSION 3.28)

project(scitra-alveo
    VERSION 0.1.0
    DESCRIPTION "Control program for the Scitra-Alveo SCION-IP translator"
    LANGUAGES C CXX
)

option(SCITRA_ALVEO_BUILD_TESTS "Build unit tests" ON)
option(SCITRA_ALVEO_VITIS_DRIVER
    "Build with the Vitis Networking P4 driver. If OFF, only the mock data plane is available." ON)
set(SCITRA_ALVEO_VITIS_DRIVER_DIR "${PROJECT_SOURCE_DIR}/vitis-p4-driver" CACHE PATH
    "Directory containing the compiled Vitis Networking P4 driver (lib/ and vitis_net_p4/)")
set(SCITRA_ALVEO_SYSTEMD_UNIT_DIR "" CACHE PATH "Installation path for systemd units")

list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")
include(CompilerOptions)
include(VersionTag)
include(GNUInstallDirs)
include(FetchContent)

# ============
# Dependencies
# ============

# Boost, Protobuf, gRPC, c-ares, libcap, libsystemd and ncurses are expected to
# be found via find_package/pkg-config. On distributions with packages that are
# too old (e.g., Ubuntu 22.04), install them with vcpkg using the manifest in
# this directory by configuring with
#   -DCMAKE_TOOLCHAIN_FILE=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake

find_package(PkgConfig REQUIRED)
pkg_check_modules(libmnl REQUIRED IMPORTED_TARGET libmnl)
pkg_check_modules(libcap REQUIRED IMPORTED_TARGET libcap)
pkg_check_modules(libpsx REQUIRED IMPORTED_TARGET libpsx)
pkg_check_modules(libsystemd REQUIRED IMPORTED_TARGET libsystemd)
pkg_check_modules(libbsd REQUIRED IMPORTED_TARGET libbsd)

# Dependencies that are fetched from source. Set FETCHCONTENT_SOURCE_DIR_<NAME>
# to use a local checkout instead, e.g., a scion-cpp repository (with
# initialized submodules) and its submodules:
#   -DFETCHCONTENT_SOURCE_DIR_SCION_CPP=<scion-cpp>
#   -DFETCHCONTENT_SOURCE_DIR_CLI11=<scion-cpp>/deps/CLI11
#   -DFETCHCONTENT_SOURCE_DIR_SPDLOG=<scion-cpp>/deps/spdlog
#   -DFETCHCONTENT_SOURCE_DIR_IMTUI=<scion-cpp>/deps/imtui
#   -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=<scion-cpp>/deps/googletest
FetchContent_Declare(scion_cpp
    GIT_REPOSITORY https://github.com/lschulz/scion-cpp.git
    GIT_TAG 80af8199957223dfc17759058440f947dc3eb1c3 # v0.1.1
    # Only the submodules needed to build the library itself
    GIT_SUBMODULES "deps/asio-grpc" "deps/botan"
    # Don't build or install anything not needed by the control program
    EXCLUDE_FROM_ALL
    SYSTEM
)
FetchContent_Declare(CLI11
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG c1cfe00d2f3d862aecfe6e69ec810414d5f4c906 # v2.5.0
    SYSTEM
)
FetchContent_Declare(spdlog
    GIT_REPOSITORY https://github.com/gabime/spdlog.git
    GIT_TAG 3f7e50285936d8ba91d17650d94a2ab48d33169f
    SYSTEM
)
FetchContent_Declare(imtui
    GIT_REPOSITORY https://github.com/lschulz/imtui.git
    GIT_TAG aede4e62c8ab5a8fb5a09613f541f412a3aa48e6 # branch scitra
    GIT_SUBMODULES_RECURSE ON
    SYSTEM
)

set(SCION_CPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SCION_CPP_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SCION_CPP_BUILD_APPS OFF CACHE BOOL "" FORCE)
set(SPDLOG_USE_STD_FORMAT ON CACHE BOOL "" FORCE)
set(IMTUI_SUPPORT_NCURSES ON CACHE BOOL "" FORCE)
set(IMTUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(scion_cpp CLI11 spdlog imtui)

target_compile_options(imtui PRIVATE -Wno-conversion)
target_compile_options(imtui-ncurses PRIVATE -Wno-conversion)
target_compile_options(imgui-for-imtui PRIVATE
    -Wno-unused-variable
    -Wno-deprecated-enum-enum-conversion
    $<$<COMPILE_LANG_AND_ID:CXX,GNU>:-Wno-class-memaccess>
    $<$<COMPILE_LANG_AND_ID:CXX,Clang>:-Wno-nontrivial-memcall>
    -Wno-conversion
)

# ===============
# Common Library
# ===============

configure_file("src/version.cpp.in" "version.cpp")

# Everything except main() so the unit tests can link against it.
add_library(scitra-alveo-core STATIC
    "src/scitra/packet.cpp"
    "src/scitra/translator.cpp"
    "src/dataplane/dataplane.cpp"
    "src/dataplane/mock_dataplane.cpp"
    "src/dataplane/vitis_format.cpp"
    "src/control_plane.cpp"
    "src/cpu_port.cpp"
    "src/error_codes.cpp"
    "src/host_net.cpp"
    "src/netlink.cpp"
    "src/pipeline.cpp"
    "${CMAKE_CURRENT_BINARY_DIR}/version.cpp"
)
target_include_directories(scitra-alveo-core PUBLIC
    "${PROJECT_SOURCE_DIR}/src"
)
target_link_libraries(scitra-alveo-core PUBLIC
    scion::cpp
    spdlog::spdlog
    PkgConfig::libmnl
)
target_compile_definitions(scitra-alveo-core PUBLIC
    SCION_NO_DEBUG=1
)

if(SCITRA_ALVEO_VITIS_DRIVER)
    set(VITIS_LIB "${SCITRA_ALVEO_VITIS_DRIVER_DIR}/lib/libvitisnetp4drv.a")
    if(NOT EXISTS "${VITIS_LIB}")
        message(FATAL_ERROR "Vitis Networking P4 driver not found in ${SCITRA_ALVEO_VITIS_DRIVER_DIR}. "
            "See vitis-p4-driver/README.md or set SCITRA_ALVEO_VITIS_DRIVER=OFF.")
    endif()
    add_library(vitis-net-p4 STATIC IMPORTED)
    set_target_properties(vitis-net-p4 PROPERTIES
        IMPORTED_LOCATION "${VITIS_LIB}"
        INTERFACE_INCLUDE_DIRECTORIES "${SCITRA_ALVEO_VITIS_DRIVER_DIR}"
    )
    # Treat the generated headers as system headers to suppress warnings.
    set_target_properties(vitis-net-p4 PROPERTIES
        INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${SCITRA_ALVEO_VITIS_DRIVER_DIR}"
    )
    target_sources(scitra-alveo-core PRIVATE
        "src/dataplane/alveo.cpp"
        "src/dataplane/device.c"
        "src/dataplane/p4_target.c"
    )
    target_link_libraries(scitra-alveo-core PUBLIC vitis-net-p4)
    target_compile_definitions(scitra-alveo-core PUBLIC SCITRA_ALVEO_VITIS_DRIVER=1)
endif()

# ============
# Scitra-Alveo
# ============

add_executable(scitra-alveo
    "src/main.cpp"
    "src/service_systemd.cpp"
    "src/tui.cpp"
)
target_link_libraries(scitra-alveo PRIVATE
    scitra-alveo-core
    CLI11::CLI11
    imtui
    imtui-ncurses
    PkgConfig::libcap
    PkgConfig::libpsx
    PkgConfig::libsystemd
    PkgConfig::libbsd
)
set_target_properties(scitra-alveo PROPERTIES DEBUG_POSTFIX "-d")

# ===============
# Diagnostic Tool
# ===============

add_executable(scitra-alveo-diag "src/diag.cpp")
target_link_libraries(scitra-alveo-diag PRIVATE
    scitra-alveo-core
    CLI11::CLI11
)

# ==========
# Unit Tests
# ==========

if(SCITRA_ALVEO_BUILD_TESTS)
    enable_testing()
    FetchContent_Declare(googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG 35b75a2cba6ef72b7ce2b6b94b05c54ca07df866
        SYSTEM
    )
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    add_executable(scitra-alveo-tests
        "tests/main.cpp"
        "tests/utilities.cpp"
        "tests/test_cpu_port.cpp"
        "tests/test_packet.cpp"
        "tests/test_pipeline.cpp"
        "tests/test_translation.cpp"
        "tests/test_vitis_format.cpp"
    )
    target_include_directories(scitra-alveo-tests PRIVATE "${PROJECT_SOURCE_DIR}/tests")
    target_link_libraries(scitra-alveo-tests PRIVATE scitra-alveo-core gtest gmock)

    include(GoogleTest)
    gtest_discover_tests(scitra-alveo-tests
        EXTRA_ARGS "${PROJECT_SOURCE_DIR}/tests"
        DISCOVERY_MODE PRE_TEST
    )
endif()

# ============
# Installation
# ============

if(SCITRA_ALVEO_SYSTEMD_UNIT_DIR)
    set(SYSTEMD_UNIT_DIR "${SCITRA_ALVEO_SYSTEMD_UNIT_DIR}")
elseif(CMAKE_INSTALL_PREFIX STREQUAL "/")
    set(SYSTEMD_UNIT_DIR "usr/lib/systemd/system")
else()
    set(SYSTEMD_UNIT_DIR "lib/systemd/system")
endif()

install(TARGETS scitra-alveo scitra-alveo-diag
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES "install/scitra-alveo.conf" "install/scitra-policy.json"
    DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/scion"
)
install(FILES "install/scitra-alveo.service"
    DESTINATION "${SYSTEMD_UNIT_DIR}"
)
