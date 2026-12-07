cmake_minimum_required(VERSION 3.16)
cmake_policy(SET CMP0091 NEW)
project(EternalFolderCop LANGUAGES CXX RC)

if(NOT WIN32)
  message(FATAL_ERROR "Eternal Folder Cop ist eine native Win32-Anwendung und kann nur für Windows gebaut werden.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Keep the application manifest as one RC resource on every toolchain.
# MSVC's automatically generated asInvoker manifest is disabled below to avoid
# conflicting requestedExecutionLevel fragments (requireAdministrator vs asInvoker).
set(EFC_RESOURCE_SOURCES app.rc app_manifest.rc)

add_executable(EternalFolderCop WIN32
  src/main.cpp
  src/MainWindow.cpp
  src/WinCompat.cpp
  src/PathMapper.cpp
  src/PolicyManager.cpp
  src/SaclManager.cpp
  src/CorrelationEngine.cpp
  src/EventCollector.cpp
  src/NetworkSnapshot.cpp
  ${EFC_RESOURCE_SOURCES}
)

target_include_directories(EternalFolderCop PRIVATE include)
target_compile_definitions(EternalFolderCop PRIVATE
  WINVER=0x0600
  _WIN32_WINNT=0x0600
  NTDDI_VERSION=0x06000100
  UNICODE
  _UNICODE
  NOMINMAX
  WIN32_LEAN_AND_MEAN
)

if(MSVC)
  # Static MSVC CRT. This does not by itself prove Server 2008 compatibility;
  # verify imports and run on the target OS with the selected toolset.
  set_property(TARGET EternalFolderCop PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  target_compile_options(EternalFolderCop PRIVATE /W4 /EHsc /permissive- /utf-8)
  target_link_options(EternalFolderCop PRIVATE /SUBSYSTEM:WINDOWS,6.00 /DYNAMICBASE /NXCOMPAT /MANIFEST:NO)
else()
  target_compile_options(EternalFolderCop PRIVATE -Wall -Wextra -Wpedantic)
  target_link_options(EternalFolderCop PRIVATE -mwindows -municode -static -static-libgcc -static-libstdc++ -Wl,--subsystem,windows:6.0)
endif()

target_link_libraries(EternalFolderCop PRIVATE
  advapi32 wevtapi netapi32 shell32 comctl32 comdlg32 user32 gdi32 ole32 uxtheme
)

set_target_properties(EternalFolderCop PROPERTIES
  OUTPUT_NAME "EternalFolderCop"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
