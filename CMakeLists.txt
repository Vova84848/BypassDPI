cmake_minimum_required(VERSION 3.16)
project(BypassDPI VERSION 2.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BUILD_UI "Build Qt6 UI and BypassDPI executable" ON)
option(BUILD_TESTS "Build unit tests" ON)
option(BUILD_TOOLS "Build standalone diagnostic tools (net_analyzer)" ON)
option(ENABLE_FAST_ANYTHING "Build Rust fast-anything hot-path library when Cargo is available" ON)

set(WINDIVERT_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include")
set(WINDIVERT_LIB "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert.lib")
set(WINDIVERT_DLL "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert.dll")
set(WINDIVERT_SYS "${CMAKE_CURRENT_SOURCE_DIR}/lib/x64/WinDivert64.sys")

add_library(core STATIC
    core/engine.c
    core/engine.h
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
    set(CMAKE_AUTOMOC ON)
    set(CMAKE_AUTORCC ON)
    set(CMAKE_AUTOUIC ON)

    find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Svg)

    add_library(ui STATIC
        ui/mainwindow.cpp
        ui/mainwindow.h
        ui/worker.cpp
        ui/worker.h
        ui/i18n.cpp
        ui/i18n.h
        ui/strategycmdline.cpp
        ui/strategycmdline.h
        ui/autotestworker.cpp
        ui/autotestworker.h
        ui/widgets/statusindicator.cpp
        ui/widgets/statusindicator.h
        ui/widgets/langtoggle.cpp
        ui/widgets/langtoggle.h
        ui/widgets/powerorbbutton.cpp
        ui/widgets/powerorbbutton.h
        ui/widgets/qrcodewidget.cpp
        ui/widgets/qrcodewidget.h
        ui/pages/dashboardpage.cpp
        ui/pages/dashboardpage.h
        ui/pages/telegrampage.cpp
        ui/pages/telegrampage.h
        ui/pages/autotestpage.cpp
        ui/pages/autotestpage.h
        ui/pages/settingspage.cpp
        ui/pages/settingspage.h
        ui/pages/diagnosticspage.cpp
        ui/pages/diagnosticspage.h
        ui/pages/logspage.cpp
        ui/pages/logspage.h
        icons.qrc
    )

    target_include_directories(ui PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/ui"
    )

    target_link_libraries(ui PUBLIC
        core
        Qt6::Core
        Qt6::Gui
        Qt6::Widgets
        Qt6::Svg
    )

    add_executable(BypassDPI WIN32
        ui/main.cpp
        BypassDPI.rc
    )

    target_link_libraries(BypassDPI PRIVATE
        ui
        core
        Qt6::Core
        Qt6::Gui
        Qt6::Widgets
        Qt6::Svg
    )

    if(TARGET bypassdpi_fast_cargo)
        add_dependencies(BypassDPI bypassdpi_fast_cargo)
    endif()

    if(MSVC)
        target_compile_options(ui PRIVATE /utf-8 /guard:cf)
        target_compile_options(BypassDPI PRIVATE /utf-8 /guard:cf)
        set_target_properties(BypassDPI PROPERTIES
            LINK_FLAGS "/GUARD:CF /MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
        )
    elseif(MINGW)
        target_compile_options(ui PRIVATE -finput-charset=UTF-8 -fexec-charset=UTF-8)
        target_compile_options(BypassDPI PRIVATE -finput-charset=UTF-8 -fexec-charset=UTF-8)
    endif()

    add_custom_command(TARGET BypassDPI POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:Qt6::Core>" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:Qt6::Gui>" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:Qt6::Widgets>" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:Qt6::Svg>" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md" "$<TARGET_FILE_DIR:BypassDPI>"
        COMMAND ${CMAKE_COMMAND} -E copy_directory "${CMAKE_CURRENT_SOURCE_DIR}/profiles" "$<TARGET_FILE_DIR:BypassDPI>/profiles"
        COMMENT "Copying WinDivert, Qt6 runtime DLLs, licenses and profiles"
    )

    if(TARGET bypassdpi_fast_cargo)
        add_custom_command(TARGET BypassDPI POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${FAST_ANYTHING_DLL}" "$<TARGET_FILE_DIR:BypassDPI>"
            COMMENT "Copying fast-anything Rust runtime DLL"
        )
    endif()

    if(TARGET Qt6::QWindowsIntegrationPlugin)
        add_custom_command(TARGET BypassDPI POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:BypassDPI>/platforms"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:Qt6::QWindowsIntegrationPlugin>"
                "$<TARGET_FILE_DIR:BypassDPI>/platforms/"
        )
    endif()

    if(TARGET Qt6::QModernWindowsStylePlugin)
        add_custom_command(TARGET BypassDPI POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:BypassDPI>/styles"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:Qt6::QModernWindowsStylePlugin>"
                "$<TARGET_FILE_DIR:BypassDPI>/styles/"
        )
    endif()

    if(TARGET Qt6::QSvgIconPlugin)
        add_custom_command(TARGET BypassDPI POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:BypassDPI>/iconengines"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:Qt6::QSvgIconPlugin>"
                "$<TARGET_FILE_DIR:BypassDPI>/iconengines/"
        )
    endif()
endif()

enable_testing()

if(BUILD_TESTS)
    add_executable(test_core
        tests/test_core.c
        core/logger.c
    )
    target_include_directories(test_core PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/core
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_compile_definitions(test_core PRIVATE _WIN32_WINNT=0x0601)
    if(MSVC)
        target_compile_options(test_core PRIVATE /utf-8)
    endif()
    target_link_libraries(test_core PRIVATE
        "${WINDIVERT_LIB}"
        ws2_32
        advapi32
        wininet
        iphlpapi
    )
    if(BUILD_UI)
        add_dependencies(test_core BypassDPI)
    endif()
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
        )
        target_include_directories(bench_fast_anything PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/core
            ${CMAKE_CURRENT_SOURCE_DIR}/include
        )
        target_compile_definitions(bench_fast_anything PRIVATE _WIN32_WINNT=0x0601)
        if(MSVC)
            target_compile_options(bench_fast_anything PRIVATE /utf-8)
        endif()
        target_link_libraries(bench_fast_anything PRIVATE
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

    if(BUILD_UI)
        add_executable(test_cmdline
            tests/test_cmdline.cpp
            ui/strategycmdline.cpp
            ui/i18n.cpp
            ui/i18n.h
        )
        target_include_directories(test_cmdline PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/core
            ${CMAKE_CURRENT_SOURCE_DIR}/ui
        )
        if(MSVC)
            target_compile_options(test_cmdline PRIVATE /utf-8)
        endif()
        target_link_libraries(test_cmdline PRIVATE Qt6::Core)
        add_dependencies(test_cmdline BypassDPI)
        add_custom_command(TARGET test_cmdline POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:Qt6::Core>" "$<TARGET_FILE_DIR:test_cmdline>/"
            COMMENT "Copying Qt6Core DLL for test_cmdline"
        )
        add_test(NAME cmdline_unit_tests COMMAND test_cmdline WORKING_DIRECTORY "$<TARGET_FILE_DIR:test_cmdline>")
    endif()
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
