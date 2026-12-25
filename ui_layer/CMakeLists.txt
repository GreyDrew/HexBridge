find_package(Qt6 6.5 REQUIRED COMPONENTS Widgets)

# Enables AUTOMOC / AUTOUIC / AUTORCC and sensible platform defaults (Qt 6.3+).
qt_standard_project_setup()

# qt_standard_project_setup() does not turn on the resource compiler; without
# this the .qrc is ignored and the logo and window icons are missing.
set(CMAKE_AUTORCC ON)

qt_add_executable(HexBridge
    src/main.cpp
    src/MainWindow.cpp
    src/MainWindow.h
    src/HexView.cpp
    src/HexView.h
    src/Bridge.cpp
    src/Bridge.h
    src/Panels.cpp
    src/Panels.h
    src/Analysis.cpp
    src/Analysis.h
    src/AboutDialog.cpp
    src/AboutDialog.h
    src/Branding.h
    src/Common.cpp
    src/Common.h
    src/Icons.cpp
    src/Icons.h
    src/Jobs.cpp
    src/Jobs.h
    src/Preferences.cpp
    src/Preferences.h
    src/Terminal.cpp
    src/Terminal.h
    src/ShellQuote.h
    resources/hexbridge.qrc
)

if(WIN32)
    # Embeds the icon into the .exe (Explorer, taskbar).
    target_sources(HexBridge PRIVATE resources/hexbridge.rc)
endif()

target_link_libraries(HexBridge PRIVATE
    Qt6::Widgets
    hexbridge_bridge
)

# Make the cxx-generated headers discoverable.
target_include_directories(HexBridge PRIVATE
    ${CMAKE_BINARY_DIR}/cargo/build/${Rust_CARGO_TARGET_CACHED}/cxxbridge
    ${CMAKE_BINARY_DIR}/cxxbridge
)

target_compile_definitions(HexBridge PRIVATE HEXBRIDGE_VERSION=${PROJECT_VERSION})

if(MSVC)
    target_compile_options(HexBridge PRIVATE /W4 /permissive-)
else()
    target_compile_options(HexBridge PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(WIN32)
    # No console window for GUI builds.
    set_target_properties(HexBridge PROPERTIES WIN32_EXECUTABLE TRUE)
endif()

# Put `hxb-cli` next to HexBridge so "Open in Terminal" can add it to PATH.
# Guarded: if Corrosion names its targets differently, the build still works
# and the GUI simply reports that hxb-cli was not found.
if(TARGET hxb-cli AND TARGET cargo-build_hxb-cli)
    add_dependencies(HexBridge cargo-build_hxb-cli)
    add_custom_command(TARGET HexBridge POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_FILE:hxb-cli> $<TARGET_FILE_DIR:HexBridge>
        COMMENT "Copying hxb-cli next to HexBridge")
else()
    message(WARNING "hxb-cli target not found; the GUI will not bundle the command line tool")
endif()

# ----------------------------------------------------------------- platforms

if(APPLE)
    set_target_properties(HexBridge PROPERTIES
        MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_INFO_PLIST ${CMAKE_SOURCE_DIR}/packaging/macos/Info.plist.in
        MACOSX_BUNDLE_BUNDLE_NAME "HexBridge"
        MACOSX_BUNDLE_GUI_IDENTIFIER "org.sceneitnow.hexbridge"
        MACOSX_BUNDLE_SHORT_VERSION_STRING ${PROJECT_VERSION}
        MACOSX_BUNDLE_BUNDLE_VERSION ${PROJECT_VERSION})
endif()

include(GNUInstallDirs)
install(TARGETS HexBridge
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    BUNDLE DESTINATION .)
if(TARGET hxb-cli AND NOT APPLE)
    install(PROGRAMS $<TARGET_FILE:hxb-cli> DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
if(UNIX AND NOT APPLE)
    install(FILES ${CMAKE_SOURCE_DIR}/packaging/linux/hexbridge.desktop
        DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
    install(FILES ${CMAKE_SOURCE_DIR}/packaging/linux/org.sceneitnow.hexbridge.metainfo.xml
        DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo)
    foreach(size 16 24 32 48 64 128 256 512)
        install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/resources/icons/app-${size}.png
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${size}x${size}/apps
            RENAME hexbridge.png)
    endforeach()
endif()
