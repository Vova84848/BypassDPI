cmake_minimum_required(VERSION 3.16)
project(BypassDPI VERSION 3.2.4 LANGUAGES C CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "BypassDPI requires a 64-bit (x64) Windows toolchain.")
endif()
if(NOT MSVC)
    message(FATAL_ERROR "BypassDPI currently supports MSVC x64 only (WinDivert + WebView2LoaderStatic.lib).")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BUILD_UI "Build ultra-light Win32 + WebView2 BypassDPI executable" ON)
option(BUILD_TESTS "Build unit and chaos tests" ON)
option(BUILD_TOOLS "Build standalone diagnostic tools (net_analyzer)" ON)
option(ENABLE_FAST_ANYTHING "Build Rust fast-anything hot-path library when Cargo is available" ON)
option(REQUIRE_FAST_ANYTHING "Fail CMake configure if Rust/Cargo fast-anything library cannot be built" OFF)

set(WINDIVERT_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include")
set(WINDIVERT_LIB "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert.lib")
set(WINDIVERT_DLL "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert.dll")
set(WINDIVERT_SYS "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert64.sys")

# Shared MSVC compiler options and definitions for project targets (BDPI-023)
add_library(project_options INTERFACE)
target_compile_definitions(project_options INTERFACE _WIN32_WINNT=0x0A00)
target_compile_options(project_options INTERFACE /utf-8 /W4 /guard:cf /GS /sdl)

# Exclude dangerous/unused Lua stdlib modules from the sandboxed binary (os/io/package/debug/linit)
file(GLOB LUA54_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua/*.c")
list(FILTER LUA54_SOURCES EXCLUDE REGEX "/(loslib|liolib|loadlib|ldblib|linit)\\.c$")
add_library(lua54 STATIC ${LUA54_SOURCES})
target_include_directories(lua54 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua")
target_compile_options(lua54 PRIVATE /W0 /utf-8 /guard:cf)

add_library(core STATIC
    core/engine.c
    core/engine.h
    core/lua_engine.c
    core/lua_engine.h
    core/fast_bridge.c
    core/fast_bridge.h
    core/logger.c
    core/logger.h
    core/strategy.h
)

target_include_directories(core
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/core"
    PRIVATE "${WINDIVERT_INCLUDE_DIR}"
)

target_link_libraries(core PRIVATE
    project_options
    lua54
    "${WINDIVERT_LIB}"
    ws2_32
    advapi32
    wininet
    iphlpapi
    bcrypt
)

set(FAST_ANYTHING_DLL "")
if(ENABLE_FAST_ANYTHING)
    find_program(CARGO_EXECUTABLE cargo HINTS "$ENV{USERPROFILE}/.cargo/bin")
    if(CARGO_EXECUTABLE)
        set(FAST_CRATE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/fast_ports/bypassdpi_fast")
        set(FAST_CARGO_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo-target")
        set(FAST_CARGO_TRIPLE "x86_64-pc-windows-msvc")
        if(CMAKE_BUILD_TYPE STREQUAL "Debug")
            set(FAST_CARGO_PROFILE_FLAGS "")
            set(FAST_CARGO_PROFILE_DIR "debug")
            set(FAST_RUSTFLAGS "-C control-flow-guard=yes -C link-arg=/CETCOMPAT -C link-arg=/DYNAMICBASE -C link-arg=/HIGHENTROPYVA -C link-arg=/NXCOMPAT")
        else()
            set(FAST_CARGO_PROFILE_FLAGS "--release")
            set(FAST_CARGO_PROFILE_DIR "release")
            set(FAST_RUSTFLAGS "-C control-flow-guard=yes -C link-arg=/CETCOMPAT -C link-arg=/DYNAMICBASE -C link-arg=/HIGHENTROPYVA -C link-arg=/NXCOMPAT -C link-arg=/DEBUG:NONE --remap-path-prefix=${CMAKE_CURRENT_SOURCE_DIR}=/src")
            if(DEFINED ENV{USERPROFILE} AND NOT "$ENV{USERPROFILE}" STREQUAL "")
                string(APPEND FAST_RUSTFLAGS " --remap-path-prefix=$ENV{USERPROFILE}=/u")
            endif()
        endif()
        set(FAST_ANYTHING_DLL "${FAST_CARGO_TARGET_DIR}/${FAST_CARGO_TRIPLE}/${FAST_CARGO_PROFILE_DIR}/bypassdpi_fast.dll")
        file(GLOB_RECURSE FAST_RUST_SOURCES CONFIGURE_DEPENDS "${FAST_CRATE_DIR}/src/*.rs")

        add_custom_command(
            OUTPUT "${FAST_ANYTHING_DLL}"
            COMMAND ${CMAKE_COMMAND} -E env "RUSTFLAGS=${FAST_RUSTFLAGS}"
                "${CARGO_EXECUTABLE}" build
                --locked
                --target "${FAST_CARGO_TRIPLE}"
                ${FAST_CARGO_PROFILE_FLAGS}
                --manifest-path "${FAST_CRATE_DIR}/Cargo.toml"
                --target-dir "${FAST_CARGO_TARGET_DIR}"
            DEPENDS
                "${FAST_CRATE_DIR}/Cargo.toml"
                "${FAST_CRATE_DIR}/Cargo.lock"
                ${FAST_RUST_SOURCES}
            COMMENT "Building Rust fast-anything hot-path library (${FAST_CARGO_PROFILE_DIR}, ${FAST_CARGO_TRIPLE}, CFG)"
            VERBATIM
        )
        add_custom_target(bypassdpi_fast_cargo DEPENDS "${FAST_ANYTHING_DLL}")
        # Codex-16: гарантируем синхронизацию bypassdpi_fast.dll рядом с бинарниками даже при инкрементальной пересборке без перелинковки EXE
        add_custom_target(sync_fast_dll ALL
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "${CMAKE_CURRENT_BINARY_DIR}/bypassdpi_fast.dll"
            DEPENDS bypassdpi_fast_cargo
            COMMENT "Syncing fast-anything Rust runtime DLL into build directory"
            VERBATIM
        )
        target_compile_definitions(core PRIVATE HAVE_FAST_ANYTHING=1)
    elseif(REQUIRE_FAST_ANYTHING)
        message(FATAL_ERROR "REQUIRE_FAST_ANYTHING=ON but Cargo was not found")
    else()
        message(STATUS "Cargo not found: fast-anything will fall back to pure C11 implementations")
    endif()
elseif(REQUIRE_FAST_ANYTHING)
    message(FATAL_ERROR "REQUIRE_FAST_ANYTHING=ON requires ENABLE_FAST_ANYTHING=ON")
endif()

if(BUILD_UI)
    set_source_files_properties(ui_web/BypassDPI_Web.rc PROPERTIES
        OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/ui_web/web/index.html;${CMAKE_CURRENT_SOURCE_DIR}/ui_web/app.ico;${CMAKE_CURRENT_SOURCE_DIR}/ui_web/tray_on.ico;${CMAKE_CURRENT_SOURCE_DIR}/ui_web/tray_tg.ico;${CMAKE_CURRENT_SOURCE_DIR}/ui_web/tray_off.ico"
    )
    add_executable(BypassDPI WIN32
        ui_web/main_win32.cpp
        ui_web/app_backend.cpp
        ui_web/app_backend.h
        ui_web/app_messages.h
        ui_web/service_win32.cpp
        ui_web/service_win32.h
        ui_web/cmdline_parser.cpp
        ui_web/cmdline_parser.h
        ui_web/BypassDPI_Web.rc
    )

    target_include_directories(BypassDPI PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/ui_web"
        "${CMAKE_CURRENT_SOURCE_DIR}/core"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/webview2/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/json"
    )

    target_compile_options(BypassDPI PRIVATE /EHsc)
    target_link_options(BypassDPI PRIVATE
        /GUARD:CF
        /CETCOMPAT
        /DYNAMICBASE
        /HIGHENTROPYVA
        /NXCOMPAT
        $<$<CONFIG:Release>:/OPT:REF>
        $<$<CONFIG:Release>:/OPT:ICF>
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
    )

    target_link_libraries(BypassDPI PRIVATE
        project_options
        core
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/webview2/lib/x64/WebView2LoaderStatic.lib"
        dwmapi
        iphlpapi
        ws2_32
        ole32
        oleaut32
        shell32
        comdlg32
        gdi32
        user32
        version
        advapi32
        bcrypt
    )

    if(TARGET bypassdpi_fast_cargo)
        add_dependencies(BypassDPI sync_fast_dll)
    endif()

    add_custom_command(TARGET BypassDPI POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_directory "${CMAKE_CURRENT_SOURCE_DIR}/profiles" "$<TARGET_FILE_DIR:BypassDPI>/profiles"
        COMMAND ${CMAKE_COMMAND} -E copy_directory "${CMAKE_CURRENT_SOURCE_DIR}/scripts" "$<TARGET_FILE_DIR:BypassDPI>/scripts"
        COMMENT "Copying WinDivert, licenses, profiles and Lua scripts"
    )

    if(TARGET bypassdpi_fast_cargo)
        add_custom_command(TARGET BypassDPI POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "$<TARGET_FILE_DIR:BypassDPI>"
            COMMENT "Copying fast-anything Rust runtime DLL"
        )
    endif()
endif()

enable_testing()

if(BUILD_TESTS)
    add_executable(test_core
        tests/test_core.c
        core/fast_bridge.c
        core/logger.c
        core/lua_engine.c
    )
    target_include_directories(test_core PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/core"
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
    )
    target_compile_definitions(test_core PRIVATE BYPASSDPI_TESTING=1)
    target_link_options(test_core PRIVATE /GUARD:CF /CETCOMPAT /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
    target_link_libraries(test_core PRIVATE
        project_options
        lua54
        "${WINDIVERT_LIB}"
        ws2_32
        advapi32
        wininet
        iphlpapi
        bcrypt
    )
    add_custom_command(TARGET test_core POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:test_core>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:test_core>"
        COMMENT "Copying WinDivert runtime files for test_core"
    )
    if(TARGET bypassdpi_fast_cargo)
        target_compile_definitions(test_core PRIVATE HAVE_FAST_ANYTHING=1)
        add_dependencies(test_core sync_fast_dll)
        add_custom_command(TARGET test_core POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "$<TARGET_FILE_DIR:test_core>"
            COMMENT "Copying fast-anything Rust DLL for test_core"
        )
    endif()
    add_test(NAME core_unit_tests COMMAND test_core WORKING_DIRECTORY "$<TARGET_FILE_DIR:test_core>")

    if(TARGET bypassdpi_fast_cargo)
        add_executable(bench_fast_anything
            tests/bench_fast_anything.c
            core/fast_bridge.c
            core/logger.c
            core/lua_engine.c
        )
        target_include_directories(bench_fast_anything PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/core"
            "${CMAKE_CURRENT_SOURCE_DIR}/include"
        )
        target_compile_definitions(bench_fast_anything PRIVATE BYPASSDPI_TESTING=1 HAVE_FAST_ANYTHING=1)
        target_link_options(bench_fast_anything PRIVATE /GUARD:CF)
        target_link_libraries(bench_fast_anything PRIVATE
            project_options
            lua54
            "${WINDIVERT_LIB}"
            ws2_32
            advapi32
            wininet
            iphlpapi
            bcrypt
        )
        add_dependencies(bench_fast_anything sync_fast_dll)
        add_custom_command(TARGET bench_fast_anything POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:bench_fast_anything>"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:bench_fast_anything>"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "$<TARGET_FILE_DIR:bench_fast_anything>"
            COMMENT "Copying WinDivert and fast-anything runtime files for bench_fast_anything"
        )
        add_test(NAME fast_anything_bench COMMAND bench_fast_anything --quick WORKING_DIRECTORY "$<TARGET_FILE_DIR:bench_fast_anything>")
    endif()

    add_executable(test_web_backend
        tests/test_web_backend.cpp
        ui_web/app_backend.cpp
        ui_web/service_win32.cpp
        ui_web/cmdline_parser.cpp
    )
    target_include_directories(test_web_backend PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/ui_web"
        "${CMAKE_CURRENT_SOURCE_DIR}/core"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/json"
    )
    target_compile_definitions(test_web_backend PRIVATE BYPASSDPI_TEST_BUILD=1)
    target_compile_options(test_web_backend PRIVATE /EHsc)
    target_link_options(test_web_backend PRIVATE /GUARD:CF /CETCOMPAT /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
    target_link_libraries(test_web_backend PRIVATE project_options core iphlpapi ws2_32 ole32 oleaut32 shell32 comdlg32 advapi32 bcrypt)
    add_custom_command(TARGET test_web_backend POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:test_web_backend>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:test_web_backend>"
    )
    if(TARGET bypassdpi_fast_cargo)
        add_dependencies(test_web_backend sync_fast_dll)
        add_custom_command(TARGET test_web_backend POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "$<TARGET_FILE_DIR:test_web_backend>"
        )
    endif()
    add_test(NAME web_backend_tests COMMAND test_web_backend WORKING_DIRECTORY "$<TARGET_FILE_DIR:test_web_backend>")

    if(TARGET bypassdpi_fast_cargo)
        add_test(NAME rust_fast_tests
            COMMAND "${CARGO_EXECUTABLE}" test
                --locked
                --target "${FAST_CARGO_TRIPLE}"
                --manifest-path "${FAST_CRATE_DIR}/Cargo.toml"
                --target-dir "${FAST_CARGO_TARGET_DIR}"
        )
    endif()
endif()

if(BUILD_TOOLS)
    add_executable(net_analyzer
        tools/net_analyzer.c
    )
    target_link_options(net_analyzer PRIVATE /GUARD:CF /CETCOMPAT /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
    target_link_libraries(net_analyzer PRIVATE
        project_options
        ws2_32
        iphlpapi
        bcrypt
    )
endif()

# Install & CPack ZIP distribution rules (BDPI-024)
set(CMAKE_INSTALL_SYSTEM_RUNTIME_DESTINATION ".")
include(InstallRequiredSystemLibraries)

if(BUILD_UI)
    install(TARGETS BypassDPI RUNTIME DESTINATION ".")
endif()
if(BUILD_TOOLS)
    install(TARGETS net_analyzer RUNTIME DESTINATION ".")
endif()
install(FILES
    "${WINDIVERT_DLL}"
    "${WINDIVERT_SYS}"
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md"
    DESTINATION "."
)
if(TARGET bypassdpi_fast_cargo)
    install(FILES "${FAST_ANYTHING_DLL}" DESTINATION ".")
endif()
install(DIRECTORY
    "${CMAKE_CURRENT_SOURCE_DIR}/profiles"
    "${CMAKE_CURRENT_SOURCE_DIR}/scripts"
    DESTINATION "."
)

set(CPACK_PACKAGE_NAME "BypassDPI")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
if(TARGET bypassdpi_fast_cargo)
    set(CPACK_PACKAGE_FILE_NAME "BypassDPI-v${PROJECT_VERSION}-win64")
else()
    set(CPACK_PACKAGE_FILE_NAME "BypassDPI-v${PROJECT_VERSION}-win64-no-rust")
endif()
set(CPACK_GENERATOR "ZIP")
include(CPack)
