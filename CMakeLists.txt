cmake_minimum_required(VERSION 3.20)
project(BypassDPI C CXX)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

find_package(Qt6 CONFIG REQUIRED COMPONENTS Widgets Svg)

set(WINDIVERT_LIB ${CMAKE_SOURCE_DIR}/lib/x64/WinDivert.lib)
set(WINDIVERT_DLL ${CMAKE_SOURCE_DIR}/lib/x64/WinDivert.dll)
set(WINDIVERT_SYS ${CMAKE_SOURCE_DIR}/lib/x64/WinDivert64.sys)

# --- Пути к Qt-плагинам, нужны до первого использования в add_custom_command ---
set(VCPKG_QT_ROOT_RELEASE "C:/vcpkg/installed/x64-windows/Qt6/plugins")
set(VCPKG_QT_ROOT_DEBUG   "C:/vcpkg/installed/x64-windows/debug/Qt6/plugins")

add_library(core STATIC
    core/engine.c
    core/engine.h
    core/strategy.h
    core/logger.c
    core/logger.h
)
target_include_directories(core PUBLIC
    ${CMAKE_SOURCE_DIR}/core
    ${CMAKE_SOURCE_DIR}/include
)
target_link_libraries(core PRIVATE ${WINDIVERT_LIB} ws2_32 Advapi32 Wininet)

add_library(ui STATIC
    ui/mainwindow.cpp
    ui/mainwindow.h
    ui/worker.cpp
    ui/worker.h
    ui/widgets/statusindicator.cpp
    ui/widgets/statusindicator.h
    ui/pages/dashboardpage.cpp
    ui/pages/dashboardpage.h
    ui/pages/settingspage.cpp
    ui/pages/settingspage.h
    ui/pages/logspage.cpp
    ui/pages/logspage.h
    ui/pages/diagnosticspage.cpp
    ui/pages/diagnosticspage.h
    ui/autotestworker.cpp
    ui/autotestworker.h
    ui/pages/autotestpage.cpp
    ui/pages/autotestpage.h
    icons.qrc
)
target_include_directories(ui PUBLIC ${CMAKE_SOURCE_DIR}/ui)
target_link_libraries(ui PUBLIC Qt6::Widgets Qt6::Svg PRIVATE core)

add_executable(BypassDPI WIN32
    ui/main.cpp
)
target_link_libraries(BypassDPI PRIVATE ui core Qt6::Svg)

if(MSVC)
    set_target_properties(BypassDPI PROPERTIES
        LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
    )
endif()

add_custom_command(TARGET BypassDPI POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${WINDIVERT_DLL} $<TARGET_FILE_DIR:BypassDPI>
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${WINDIVERT_SYS} $<TARGET_FILE_DIR:BypassDPI>
)

add_custom_command(TARGET BypassDPI POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
        $<TARGET_FILE_DIR:BypassDPI>/platforms
    COMMAND ${CMAKE_COMMAND} -E make_directory
        $<TARGET_FILE_DIR:BypassDPI>/styles
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<IF:$<CONFIG:Debug>,${VCPKG_QT_ROOT_DEBUG},${VCPKG_QT_ROOT_RELEASE}>/platforms/qwindows$<$<CONFIG:Debug>:d>.dll"
        $<TARGET_FILE_DIR:BypassDPI>/platforms/
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<IF:$<CONFIG:Debug>,${VCPKG_QT_ROOT_DEBUG},${VCPKG_QT_ROOT_RELEASE}>/styles/qmodernwindowsstyle$<$<CONFIG:Debug>:d>.dll"
        $<TARGET_FILE_DIR:BypassDPI>/styles/
    COMMENT "Copying Qt platform/style plugins next to BypassDPI.exe"
)

add_custom_command(TARGET BypassDPI POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
        $<TARGET_FILE_DIR:BypassDPI>/iconengines
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<IF:$<CONFIG:Debug>,${VCPKG_QT_ROOT_DEBUG},${VCPKG_QT_ROOT_RELEASE}>/iconengines/qsvgicon$<$<CONFIG:Debug>:d>.dll"
        $<TARGET_FILE_DIR:BypassDPI>/iconengines/
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "C:/vcpkg/installed/x64-windows/$<IF:$<CONFIG:Debug>,debug/,>bin/Qt6Svg$<$<CONFIG:Debug>:d>.dll"
        $<TARGET_FILE_DIR:BypassDPI>/
    COMMENT "Copying Qt SVG icon engine plugin and Qt6Svg runtime library"
)
