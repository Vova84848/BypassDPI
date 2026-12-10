cmake_minimum_required(VERSION 3.16)
project(BypassDPI VERSION 3.0.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BUILD_UI "Build ultra-light Win32 + WebView2 BypassDPI executable" ON)
option(BUILD_TESTS "Build unit and chaos tests" ON)
option(BUILD_TOOLS "Build standalone diagnostic tools (net_analyzer)" ON)
option(ENABLE_FAST_ANYTHING "Build Rust fast-anything hot-path library when Cargo is available" ON)

set(WINDIVERT_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include")
set(WINDIVERT_LIB "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert.lib")
set(WINDIVERT_DLL "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert.dll")
set(WINDIVERT_SYS "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert64.sys")

file(GLOB LUA54_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua/*.c")
add_library(lua54 STATIC ${LUA54_SOURCES})
target_include_directories(lua54 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lua")
if(MSVC)
    target_compile_options(lua54 PRIVATE /W0 /utf-8)
else()
    target_compile_options(lua54 PRIVATE -w)
endif()

add_library(core STATIC
    core/engine.c
    core/engine.h
    core/lua_engine.c
    core/lua_engine.h
    core/fast_bridge.h
    core/logger.c
    core/logger.h
    core/strategy.h
)

target_include_directories(core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/core"
    "${WINDIVERT_INCLUDE_DIR}"
)

target_compile_definitions(core PRIVATE _WIN32_WINNT=0x0601)
if(MSVC)
    target_compile_options(core PRIVATE /utf-8 /W4 /guard:cf)
endif()

target_link_libraries(core PUBLIC
    lua54
    "${WINDIVERT_LIB}"
    ws2_32
    advapi32
    wininet
    iphlpapi
)

set(FAST_ANYTHING_DLL "")
if(ENABLE_FAST_ANYTHING)
    find_program(CARGO_EXECUTABLE cargo HINTS "$ENV{USERPROFILE}/.cargo/bin")
    if(CARGO_EXECUTABLE)
        set(FAST_CRATE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/fast_ports/bypassdpi_fast")
        set(FAST_CARGO_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo-target")
        set(FAST_ANYTHING_DLL "${FAST_CARGO_TARGET_DIR}/release/bypassdpi_fast.dll")

        add_custom_command(
            OUTPUT "${FAST_ANYTHING_DLL}"
            COMMAND "${CARGO_EXECUTABLE}" build
                --release
                --manifest-path "${FAST_CRATE_DIR}/Cargo.toml"
                --target-dir "${FAST_CARGO_TARGET_DIR}"
            DEPENDS
                "${FAST_CRATE_DIR}/Cargo.toml"
                "${FAST_CRATE_DIR}/Cargo.lock"
                "${FAST_CRATE_DIR}/src/lib.rs"
                "${FAST_CRATE_DIR}/src/tg_proxy.rs"
            COMMENT "Building Rust fast-anything hot-path library (bypassdpi_fast.dll)"
            VERBATIM
        )
        add_custom_target(bypassdpi_fast_cargo DEPENDS "${FAST_ANYTHING_DLL}")
    else()
        message(STATUS "Cargo not found: fast-anything will fall back to pure C11 implementations")
    endif()
endif()

if(BUILD_UI)
    set_source_files_properties(ui_web/BypassDPI_Web.rc PROPERTIES
        OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/ui_web/web/index.html"
    )
    add_executable(BypassDPI WIN32
        ui_web/main_win32.cpp
        ui_web/app_backend.cpp
        ui_web/app_backend.h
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

    target_link_libraries(BypassDPI PRIVATE
        core
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/webview2/lib/x64/WebView2LoaderStatic.lib"
        dwmapi
        ole32
        shell32
        comdlg32
        gdi32
        user32
        version
    )

    if(TARGET bypassdpi_fast_cargo)
        add_dependencies(BypassDPI bypassdpi_fast_cargo)
    endif()

    if(MSVC)
        target_compile_options(BypassDPI PRIVATE /utf-8 /guard:cf /EHsc)
        set_target_properties(BypassDPI PROPERTIES
            LINK_FLAGS "/OPT:REF /OPT:ICF /GUARD:CF /MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
        )
    elseif(MINGW)
        target_compile_options(BypassDPI PRIVATE -finput-charset=UTF-8 -fexec-charset=UTF-8)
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
        core/logger.c
        core/lua_engine.c
    )
    target_include_directories(test_core PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/core"
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
    )
    target_compile_definitions(test_core PRIVATE _WIN32_WINNT=0x0601)
    if(MSVC)
        target_compile_options(test_core PRIVATE /utf-8)
    endif()
    target_link_libraries(test_core PRIVATE
        lua54
        "${WINDIVERT_LIB}"
        ws2_32
        advapi32
        wininet
        iphlpapi
    )
    add_custom_command(TARGET test_core POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:test_core>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:test_core>"
        COMMENT "Copying WinDivert runtime files for test_core"
    )
    if(TARGET bypassdpi_fast_cargo)
        target_compile_definitions(test_core PRIVATE HAVE_FAST_ANYTHING=1)
        add_dependencies(test_core bypassdpi_fast_cargo)
        add_custom_command(TARGET test_core POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "$<TARGET_FILE_DIR:test_core>"
            COMMENT "Copying fast-anything Rust DLL for test_core"
        )
    endif()
    add_test(NAME core_unit_tests COMMAND test_core WORKING_DIRECTORY "$<TARGET_FILE_DIR:test_core>")

    if(TARGET bypassdpi_fast_cargo)
        add_executable(bench_fast_anything
            tests/bench_fast_anything.c
            core/logger.c
            core/lua_engine.c
        )
        target_include_directories(bench_fast_anything PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/core"
            "${CMAKE_CURRENT_SOURCE_DIR}/include"
        )
        target_compile_definitions(bench_fast_anything PRIVATE _WIN32_WINNT=0x0601)
        if(MSVC)
            target_compile_options(bench_fast_anything PRIVATE /utf-8)
        endif()
        target_link_libraries(bench_fast_anything PRIVATE
            lua54
            "${WINDIVERT_LIB}"
            ws2_32
            advapi32
            wininet
            iphlpapi
        )
        add_dependencies(bench_fast_anything bypassdpi_fast_cargo)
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
        ui_web/cmdline_parser.cpp
    )
    target_include_directories(test_web_backend PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/ui_web"
        "${CMAKE_CURRENT_SOURCE_DIR}/core"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/json"
    )
    if(MSVC)
        target_compile_options(test_web_backend PRIVATE /utf-8 /EHsc)
    endif()
    target_link_libraries(test_web_backend PRIVATE core shell32 comdlg32)
    add_custom_command(TARGET test_web_backend POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:test_web_backend>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:test_web_backend>"
    )
    if(TARGET bypassdpi_fast_cargo)
        add_dependencies(test_web_backend bypassdpi_fast_cargo)
        add_custom_command(TARGET test_web_backend POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "$<TARGET_FILE_DIR:test_web_backend>"
        )
    endif()
    add_test(NAME web_backend_tests COMMAND test_web_backend WORKING_DIRECTORY "$<TARGET_FILE_DIR:test_web_backend>")
endif()

if(BUILD_TOOLS)
    add_executable(net_analyzer
        tools/net_analyzer.c
    )
    target_compile_definitions(net_analyzer PRIVATE _WIN32_WINNT=0x0601)
    if(MSVC)
        target_compile_options(net_analyzer PRIVATE /utf-8 /W4 /guard:cf)
        set_target_properties(net_analyzer PROPERTIES LINK_FLAGS "/GUARD:CF")
    elseif(MINGW)
        target_compile_options(net_analyzer PRIVATE -finput-charset=UTF-8 -fexec-charset=UTF-8)
    endif()
    target_link_libraries(net_analyzer PRIVATE
        ws2_32
        iphlpapi
    )
endif()
