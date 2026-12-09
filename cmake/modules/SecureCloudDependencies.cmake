include_guard(GLOBAL)

# SecureCloud CMake Dependency Discovery Module
# Provides a modern, target-based dependency resolution pattern without global include/link pollution.

message(STATUS "[SecureCloud] Initializing dependency discovery pipeline...")

# Diagnostic verification of active CMake toolchain
if(DEFINED CMAKE_TOOLCHAIN_FILE)
    message(STATUS "[SecureCloud] CMake Toolchain File active: ${CMAKE_TOOLCHAIN_FILE}")
else()
    message(STATUS "[SecureCloud] Standard host toolchain discovery active")
endif()

# Proactive discovery of compiler and MSYS2/MinGW prefixes on Windows
if(WIN32)
    # 1. Inspect compiler prefix if compiler is available
    if(CMAKE_CXX_COMPILER)
        get_filename_component(_COMPILER_BIN_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
        get_filename_component(_COMPILER_PREFIX "${_COMPILER_BIN_DIR}" DIRECTORY)
        if(EXISTS "${_COMPILER_PREFIX}" AND NOT "${_COMPILER_PREFIX}" IN_LIST CMAKE_PREFIX_PATH)
            list(PREPEND CMAKE_PREFIX_PATH "${_COMPILER_PREFIX}")
            message(STATUS "[SecureCloud] Added compiler prefix to CMAKE_PREFIX_PATH: ${_COMPILER_PREFIX}")
        endif()
    endif()

    # 2. Inspect MSYSTEM_PREFIX if defined in environment
    if(DEFINED ENV{MSYSTEM_PREFIX} AND EXISTS "$ENV{MSYSTEM_PREFIX}" AND NOT "$ENV{MSYSTEM_PREFIX}" IN_LIST CMAKE_PREFIX_PATH)
        list(PREPEND CMAKE_PREFIX_PATH "$ENV{MSYSTEM_PREFIX}")
        message(STATUS "[SecureCloud] Added MSYSTEM_PREFIX to CMAKE_PREFIX_PATH: $ENV{MSYSTEM_PREFIX}")
    endif()

    # 3. Inspect local vcpkg_installed prefixes (manifest mode) and VCPKG_ROOT
    if(MSVC OR WIN32)
        set(_VCPKG_TRIPLET "x64-windows")
        if(DEFINED VCPKG_TARGET_TRIPLET)
            set(_VCPKG_TRIPLET "${VCPKG_TARGET_TRIPLET}")
        endif()
        if(EXISTS "${CMAKE_BINARY_DIR}/vcpkg_installed/${_VCPKG_TRIPLET}" AND NOT "${CMAKE_BINARY_DIR}/vcpkg_installed/${_VCPKG_TRIPLET}" IN_LIST CMAKE_PREFIX_PATH)
            list(PREPEND CMAKE_PREFIX_PATH "${CMAKE_BINARY_DIR}/vcpkg_installed/${_VCPKG_TRIPLET}")
            message(STATUS "[SecureCloud] Added local vcpkg_installed prefix to CMAKE_PREFIX_PATH: ${CMAKE_BINARY_DIR}/vcpkg_installed/${_VCPKG_TRIPLET}")
        endif()
        if(DEFINED ENV{VCPKG_ROOT} AND EXISTS "$ENV{VCPKG_ROOT}/installed/${_VCPKG_TRIPLET}" AND NOT "$ENV{VCPKG_ROOT}/installed/${_VCPKG_TRIPLET}" IN_LIST CMAKE_PREFIX_PATH)
            list(APPEND CMAKE_PREFIX_PATH "$ENV{VCPKG_ROOT}/installed/${_VCPKG_TRIPLET}")
            message(STATUS "[SecureCloud] Added VCPKG_ROOT installed prefix to CMAKE_PREFIX_PATH: $ENV{VCPKG_ROOT}/installed/${_VCPKG_TRIPLET}")
        elseif(EXISTS "C:/vcpkg/installed/${_VCPKG_TRIPLET}" AND NOT "C:/vcpkg/installed/${_VCPKG_TRIPLET}" IN_LIST CMAKE_PREFIX_PATH)
            list(APPEND CMAKE_PREFIX_PATH "C:/vcpkg/installed/${_VCPKG_TRIPLET}")
            message(STATUS "[SecureCloud] Added fallback C:/vcpkg installed prefix to CMAKE_PREFIX_PATH: C:/vcpkg/installed/${_VCPKG_TRIPLET}")
        endif()
    endif()

    # 4. If no MSYS2 or compiler prefix was discovered, probe candidates (select first available, do not mix)
    if(NOT CMAKE_PREFIX_PATH)
        foreach(_CANDIDATE "C:/msys64/mingw64" "C:/msys64/ucrt64" "C:/msys64/clang64")
            if(EXISTS "${_CANDIDATE}")
                list(APPEND CMAKE_PREFIX_PATH "${_CANDIDATE}")
                message(STATUS "[SecureCloud] Proactively discovered MSYS2 prefix: ${_CANDIDATE}")
                break()
            endif()
        endforeach()
    endif()
endif()

# Proactive discovery of Homebrew prefixes on macOS
if(APPLE)
    if(EXISTS "/opt/homebrew" AND NOT "/opt/homebrew" IN_LIST CMAKE_PREFIX_PATH)
        list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew")
        message(STATUS "[SecureCloud] Added Homebrew prefix to CMAKE_PREFIX_PATH: /opt/homebrew")
    endif()
    if(EXISTS "/opt/homebrew/opt/qt" AND NOT "/opt/homebrew/opt/qt" IN_LIST CMAKE_PREFIX_PATH)
        list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/qt")
        message(STATUS "[SecureCloud] Added Qt prefix to CMAKE_PREFIX_PATH: /opt/homebrew/opt/qt")
    endif()
    if(EXISTS "/opt/homebrew/opt/qt@6" AND NOT "/opt/homebrew/opt/qt@6" IN_LIST CMAKE_PREFIX_PATH)
        list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/qt@6")
        message(STATUS "[SecureCloud] Added Qt@6 prefix to CMAKE_PREFIX_PATH: /opt/homebrew/opt/qt@6")
    endif()
    if(EXISTS "/opt/homebrew/opt/libpq")
        list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/libpq")
        set(PostgreSQL_ROOT "/opt/homebrew/opt/libpq")
        message(STATUS "[SecureCloud] Set PostgreSQL_ROOT for keg-only libpq: /opt/homebrew/opt/libpq")
    elseif(EXISTS "/usr/local/opt/libpq")
        list(APPEND CMAKE_PREFIX_PATH "/usr/local/opt/libpq")
        set(PostgreSQL_ROOT "/usr/local/opt/libpq")
        message(STATUS "[SecureCloud] Set PostgreSQL_ROOT for keg-only libpq: /usr/local/opt/libpq")
    endif()
    if(EXISTS "/usr/local" AND NOT "/usr/local" IN_LIST CMAKE_PREFIX_PATH)
        list(APPEND CMAKE_PREFIX_PATH "/usr/local")
        message(STATUS "[SecureCloud] Added Homebrew prefix to CMAKE_PREFIX_PATH: /usr/local")
    endif()
endif()

# 1-3. Backend-only dependencies: gRPC, Protobuf, libpqxx
if(SECURECLOUD_BUILD_BACKEND)
# 1. Discover gRPC dependency (finds gRPC and its Protobuf dependency via CONFIG mode)
message(STATUS "[SecureCloud] Discovering gRPC framework...")
find_package(gRPC CONFIG QUIET)
if(NOT gRPC_FOUND)
    find_package(gRPC QUIET)
endif()
if(NOT gRPC_FOUND)
    message(FATAL_ERROR
        "[SecureCloud] gRPC package configuration file (gRPCConfig.cmake / grpc-config.cmake) was not found.\n"
        "  Active CMAKE_PREFIX_PATH: ${CMAKE_PREFIX_PATH}\n"
        "  Remediation:\n"
        "    - On MSYS2 MinGW64: Run 'pacman -S --needed mingw-w64-x86_64-grpc mingw-w64-x86_64-protobuf mingw-w64-x86_64-openssl mingw-w64-x86_64-gtest'\n"
        "    - On MSYS2 UCRT64:  Run 'pacman -S --needed mingw-w64-ucrt-x86_64-grpc mingw-w64-ucrt-x86_64-protobuf mingw-w64-ucrt-x86_64-openssl mingw-w64-ucrt-x86_64-gtest'\n"
        "    - On MSVC / vcpkg:  Ensure VCPKG_ROOT is set and pass -DCMAKE_TOOLCHAIN_FILE=\"$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake\""
    )
endif()
if(TARGET gRPC::grpc++)
    message(STATUS "[SecureCloud] Discovered gRPC target: gRPC::grpc++")
else()
    message(FATAL_ERROR "[SecureCloud] gRPC package found but gRPC::grpc++ target is unavailable")
endif()

# Discover gRPC C++ plugin executable
if(TARGET gRPC::grpc_cpp_plugin)
    get_target_property(GRPC_CPP_PLUGIN_BIN gRPC::grpc_cpp_plugin LOCATION)
    message(STATUS "[SecureCloud] Discovered grpc_cpp_plugin target: gRPC::grpc_cpp_plugin (${GRPC_CPP_PLUGIN_BIN})")
else()
    find_program(GRPC_CPP_PLUGIN_BIN NAMES grpc_cpp_plugin
        HINTS
        ${CMAKE_PREFIX_PATH}
        "${_COMPILER_PREFIX}/bin"
        "$ENV{MSYSTEM_PREFIX}/bin"
        "C:/msys64/mingw64/bin"
        "C:/msys64/ucrt64/bin"
        "C:/msys64/clang64/bin"
        PATH_SUFFIXES bin
    )
    if(GRPC_CPP_PLUGIN_BIN)
        message(STATUS "[SecureCloud] Discovered grpc_cpp_plugin executable: ${GRPC_CPP_PLUGIN_BIN}")
    else()
        message(FATAL_ERROR "[SecureCloud] grpc_cpp_plugin compiler executable was not found")
    endif()
endif()

# 2. Discover Protobuf dependency
message(STATUS "[SecureCloud] Discovering Protobuf framework...")
find_package(Protobuf CONFIG QUIET)
if(NOT Protobuf_FOUND AND NOT protobuf_FOUND)
    find_package(Protobuf QUIET)
endif()
if(NOT Protobuf_FOUND AND NOT protobuf_FOUND)
    message(FATAL_ERROR
        "[SecureCloud] Protobuf package was not found.\n"
        "  Active CMAKE_PREFIX_PATH: ${CMAKE_PREFIX_PATH}\n"
        "  Remediation:\n"
        "    - On MSYS2 MinGW64: Run 'pacman -S --needed mingw-w64-x86_64-protobuf'\n"
        "    - On MSYS2 UCRT64:  Run 'pacman -S --needed mingw-w64-ucrt-x86_64-protobuf'\n"
        "    - On MSVC / vcpkg:  Ensure VCPKG_ROOT is set and pass -DCMAKE_TOOLCHAIN_FILE=\"$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake\""
    )
endif()
if(TARGET Protobuf::libprotobuf)
    message(STATUS "[SecureCloud] Discovered Protobuf target: Protobuf::libprotobuf")
elseif(TARGET protobuf::libprotobuf)
    add_library(Protobuf::libprotobuf ALIAS protobuf::libprotobuf)
    message(STATUS "[SecureCloud] Discovered Protobuf target: protobuf::libprotobuf (Aliased to Protobuf::libprotobuf)")
else()
    message(FATAL_ERROR "[SecureCloud] Protobuf package found but libprotobuf target is unavailable")
endif()

# Discover protoc compiler executable
if(TARGET protobuf::protoc)
    get_target_property(PROTOC_BIN protobuf::protoc LOCATION)
    message(STATUS "[SecureCloud] Discovered protoc target: protobuf::protoc (${PROTOC_BIN})")
else()
    find_program(PROTOC_BIN NAMES protoc
        HINTS
        ${CMAKE_PREFIX_PATH}
        "${_COMPILER_PREFIX}/bin"
        "$ENV{MSYSTEM_PREFIX}/bin"
        "C:/msys64/mingw64/bin"
        "C:/msys64/ucrt64/bin"
        "C:/msys64/clang64/bin"
        PATH_SUFFIXES bin
    )
    if(PROTOC_BIN)
        message(STATUS "[SecureCloud] Discovered protoc executable: ${PROTOC_BIN}")
    else()
        message(FATAL_ERROR "[SecureCloud] protoc compiler executable was not found")
    endif()
endif()

# 3. Discover libpqxx dependency
message(STATUS "[SecureCloud] Discovering libpqxx framework...")
find_package(libpqxx CONFIG QUIET)
if(NOT libpqxx_FOUND AND NOT pqxx_FOUND)
    find_package(libpqxx QUIET)
endif()
if(NOT libpqxx_FOUND AND NOT pqxx_FOUND)
    find_package(pqxx QUIET)
endif()
if(NOT libpqxx_FOUND AND NOT pqxx_FOUND)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(PC_LIBPQXX QUIET IMPORTED_TARGET libpqxx)
        if(TARGET PkgConfig::PC_LIBPQXX)
            set(libpqxx_FOUND TRUE)
            message(STATUS "[SecureCloud] Discovered libpqxx via pkg-config: PkgConfig::PC_LIBPQXX")
        endif()
    endif()
endif()

if(NOT libpqxx_FOUND AND NOT pqxx_FOUND)
    message(FATAL_ERROR
            "[SecureCloud] libpqxx package was not found.\n"
            "  Active CMAKE_PREFIX_PATH: ${CMAKE_PREFIX_PATH}\n"
            "  Remediation:\n"
            "    - On macOS (Homebrew): Run 'brew install libpqxx'\n"
            "    - On MSYS2 MinGW64: Run 'pacman -S --needed mingw-w64-x86_64-libpqxx'\n"
            "    - On MSYS2 UCRT64:  Run 'pacman -S --needed mingw-w64-ucrt-x86_64-libpqxx'\n"
            "    - On MSVC / vcpkg:  Ensure VCPKG_ROOT is set and pass -DCMAKE_TOOLCHAIN_FILE=\"$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake\""
    )
endif()

if(NOT TARGET securecloud::libpqxx)
    add_library(securecloud::libpqxx INTERFACE IMPORTED)
    if(TARGET libpqxx::pqxx)
        target_link_libraries(securecloud::libpqxx INTERFACE libpqxx::pqxx)
        message(STATUS "[SecureCloud] Exported target: securecloud::libpqxx (linked to libpqxx::pqxx)")
    elseif(TARGET pqxx)
        target_link_libraries(securecloud::libpqxx INTERFACE pqxx)
        message(STATUS "[SecureCloud] Exported target: securecloud::libpqxx (linked to pqxx)")
    elseif(TARGET PkgConfig::PC_LIBPQXX)
        target_link_libraries(securecloud::libpqxx INTERFACE PkgConfig::PC_LIBPQXX)
        message(STATUS "[SecureCloud] Exported target: securecloud::libpqxx (linked to PkgConfig::PC_LIBPQXX)")
    else()
        message(FATAL_ERROR "[SecureCloud] libpqxx package found but neither libpqxx::pqxx nor pqxx target is available")
    endif()
endif()
endif() # SECURECLOUD_BUILD_BACKEND

# 4. Discover testing dependencies when BUILD_TESTING is enabled
if(BUILD_TESTING)
    message(STATUS "[SecureCloud] Discovering GoogleTest testing framework...")
    find_package(GTest REQUIRED)
    include(GoogleTest)
    if(MSVC)
        # On Windows MSVC (vcpkg dynamic x64-windows triplet), GTest and GMock are built as shared DLLs.
        # Consumers must define GTEST_LINKED_AS_SHARED_LIBRARY=1 to correctly import
        # data symbols like g_gmock_mutex, g_gmock_implicit_sequence, and vtables with __declspec(dllimport).
        # On MinGW (GCC), GTest is built statically or handles import linkage without dllimport decorations.
        if(TARGET GTest::gtest)
            target_compile_definitions(GTest::gtest INTERFACE GTEST_LINKED_AS_SHARED_LIBRARY=1)
        endif()
        if(TARGET GTest::gmock)
            target_compile_definitions(GTest::gmock INTERFACE GTEST_LINKED_AS_SHARED_LIBRARY=1)
        endif()
    endif()
    message(STATUS "[SecureCloud] GoogleTest framework discovered successfully (Targets: GTest::gtest, GTest::gtest_main, GTest::gmock)")
endif()

# 4. Discover OpenSSL framework (needed for TLS transport and cpp-httplib HTTPS support)
if(APPLE AND NOT DEFINED OPENSSL_ROOT_DIR)
    if(EXISTS "/opt/homebrew/opt/openssl@3")
        set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3")
    elseif(EXISTS "/usr/local/opt/openssl@3")
        set(OPENSSL_ROOT_DIR "/usr/local/opt/openssl@3")
    endif()
endif()
find_package(OpenSSL QUIET)
if(TARGET OpenSSL::SSL AND TARGET OpenSSL::Crypto)
    message(STATUS "[SecureCloud] Discovered OpenSSL targets: OpenSSL::SSL, OpenSSL::Crypto (Version: ${OPENSSL_VERSION})")
endif()

# 5. Discover nlohmann_json serialization framework
message(STATUS "[SecureCloud] Discovering nlohmann_json...")
find_package(nlohmann_json CONFIG QUIET)
if(NOT nlohmann_json_FOUND)
    find_package(nlohmann_json QUIET)
endif()

if(TARGET nlohmann_json::nlohmann_json)
    if(NOT TARGET securecloud_json)
        add_library(securecloud_json INTERFACE)
        target_link_libraries(securecloud_json INTERFACE nlohmann_json::nlohmann_json)
        add_library(securecloud::json ALIAS securecloud_json)
    endif()
    message(STATUS "[SecureCloud] Discovered nlohmann_json target: securecloud::json")
else()
    message(FATAL_ERROR
        "[SecureCloud] nlohmann_json package was not found.\n"
        "  Active CMAKE_PREFIX_PATH: ${CMAKE_PREFIX_PATH}\n"
        "  Remediation:\n"
        "    - On macOS: Run 'brew install nlohmann-json'\n"
        "    - On MSYS2 MinGW64: Run 'pacman -S --needed mingw-w64-x86_64-nlohmann-json'\n"
        "    - On MSYS2 UCRT64:  Run 'pacman -S --needed mingw-w64-ucrt-x86_64-nlohmann-json'\n"
        "    - On MSVC / vcpkg:  Ensure vcpkg.json contains \"nlohmann-json\""
    )
endif()

# 6. Discover cpp-httplib HTTP runtime framework (backend-only)
if(SECURECLOUD_BUILD_BACKEND)
message(STATUS "[SecureCloud] Discovering cpp-httplib...")
find_package(httplib CONFIG QUIET)
if(NOT httplib_FOUND)
    find_package(httplib QUIET)
endif()

if(NOT TARGET httplib::httplib AND NOT TARGET httplib)
    # Automatic fallback via FetchContent when system package is unavailable (e.g. MSYS2/MinGW)
    include(FetchContent)
    message(STATUS "[SecureCloud] cpp-httplib not found in system paths; fetching via FetchContent (v0.58.0)...")
    FetchContent_Declare(
        httplib
        GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
        GIT_TAG v0.58.0
        GIT_SHALLOW TRUE
    )
    set(HTTPLIB_COMPILE OFF CACHE INTERNAL "")
    set(HTTPLIB_REQUIRE_OPENSSL OFF CACHE INTERNAL "")
    set(HTTPLIB_REQUIRE_ZLIB OFF CACHE INTERNAL "")
    set(HTTPLIB_REQUIRE_BROTLI OFF CACHE INTERNAL "")
    set(HTTPLIB_USE_NON_BLOCKING_GETADDRINFO OFF CACHE INTERNAL "")
    FetchContent_MakeAvailable(httplib)
endif()

if(TARGET httplib::httplib)
    set(_SECURECLOUD_HTTPLIB_UPSTREAM httplib::httplib)
elseif(TARGET httplib)
    set(_SECURECLOUD_HTTPLIB_UPSTREAM httplib)
else()
    set(_SECURECLOUD_HTTPLIB_UPSTREAM "")
endif()

if(_SECURECLOUD_HTTPLIB_UPSTREAM)
    if(NOT TARGET securecloud_httplib)
        add_library(securecloud_httplib INTERFACE)
        target_link_libraries(securecloud_httplib INTERFACE ${_SECURECLOUD_HTTPLIB_UPSTREAM})
        target_compile_definitions(securecloud_httplib INTERFACE CPPHTTPLIB_OPENSSL_SUPPORT)
        if(TARGET OpenSSL::SSL AND TARGET OpenSSL::Crypto)
            target_link_libraries(securecloud_httplib INTERFACE OpenSSL::SSL OpenSSL::Crypto)
        endif()
        if(WIN32)
            target_link_libraries(securecloud_httplib INTERFACE ws2_32 crypt32)
            target_compile_definitions(securecloud_httplib INTERFACE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
        endif()
        add_library(securecloud::httplib ALIAS securecloud_httplib)
    endif()
    message(STATUS "[SecureCloud] Discovered cpp-httplib target: securecloud::httplib")
else()
    message(FATAL_ERROR
        "[SecureCloud] cpp-httplib package was not found.\n"
        "  Active CMAKE_PREFIX_PATH: ${CMAKE_PREFIX_PATH}\n"
        "  Remediation:\n"
        "    - On macOS: Run 'brew install cpp-httplib'\n"
        "    - On MSVC / vcpkg: Ensure vcpkg.json contains \"cpp-httplib\""
    )
endif()
endif() # SECURECLOUD_BUILD_BACKEND

# 7. Discover SQLCipher encrypted database engine (client-only)
if(SECURECLOUD_BUILD_CLIENT)
message(STATUS "[SecureCloud] Discovering SQLCipher framework...")
find_package(unofficial-sqlcipher CONFIG QUIET)
if(NOT unofficial-sqlcipher_FOUND)
    find_package(sqlcipher CONFIG QUIET)
endif()

if(TARGET unofficial::sqlcipher::sqlcipher)
    set(_SECURECLOUD_SQLCIPHER_TARGET unofficial::sqlcipher::sqlcipher)
elseif(TARGET sqlcipher::sqlcipher)
    set(_SECURECLOUD_SQLCIPHER_TARGET sqlcipher::sqlcipher)
else()
    set(_SECURECLOUD_SQLCIPHER_TARGET "")
endif()

if(_SECURECLOUD_SQLCIPHER_TARGET)
    if(NOT TARGET securecloud_sqlcipher)
        add_library(securecloud_sqlcipher INTERFACE)
        target_link_libraries(securecloud_sqlcipher INTERFACE ${_SECURECLOUD_SQLCIPHER_TARGET})
        target_compile_definitions(securecloud_sqlcipher INTERFACE SQLITE_HAS_CODEC)
        add_library(securecloud::sqlcipher ALIAS securecloud_sqlcipher)
    endif()
    message(STATUS "[SecureCloud] Discovered SQLCipher target: ${_SECURECLOUD_SQLCIPHER_TARGET} (aliased as securecloud::sqlcipher)")
else()
    find_path(SQLCIPHER_INCLUDE_DIR
        NAMES sqlcipher/sqlite3.h sqlite3.h
        PATHS
            /opt/homebrew/opt/sqlcipher/include
            /usr/local/opt/sqlcipher/include
    )
    find_library(SQLCIPHER_LIBRARY
        NAMES sqlcipher
        PATHS
            /opt/homebrew/opt/sqlcipher/lib
            /usr/local/opt/sqlcipher/lib
    )
    if(SQLCIPHER_INCLUDE_DIR AND SQLCIPHER_LIBRARY)
        if(NOT TARGET securecloud_sqlcipher)
            add_library(securecloud_sqlcipher INTERFACE)
            target_include_directories(securecloud_sqlcipher INTERFACE "${SQLCIPHER_INCLUDE_DIR}")
            target_link_libraries(securecloud_sqlcipher INTERFACE "${SQLCIPHER_LIBRARY}")
            if(TARGET OpenSSL::Crypto)
                target_link_libraries(securecloud_sqlcipher INTERFACE OpenSSL::Crypto)
            endif()
            target_compile_definitions(securecloud_sqlcipher INTERFACE SQLITE_HAS_CODEC)
            add_library(securecloud::sqlcipher ALIAS securecloud_sqlcipher)
        endif()
        message(STATUS "[SecureCloud] Discovered SQLCipher library: ${SQLCIPHER_LIBRARY} (include: ${SQLCIPHER_INCLUDE_DIR})")
    else()
        message(FATAL_ERROR
            "[SecureCloud] SQLCipher package was not found.\n"
            "  Active CMAKE_PREFIX_PATH: ${CMAKE_PREFIX_PATH}\n"
            "  Remediation:\n"
            "    - On macOS: Run 'brew install sqlcipher'\n"
            "    - On Ubuntu/Debian: Run 'apt-get install libsqlcipher-dev'\n"
            "    - On MSYS2 UCRT64: Run 'pacman -S --needed mingw-w64-ucrt-x86_64-sqlcipher'\n"
            "    - On MSVC / vcpkg:  Ensure vcpkg.json contains \"sqlcipher\""
        )
    endif()
endif()

# 8. Discover Qt 6 framework for SecureCloud Desktop Client
message(STATUS "[SecureCloud] Discovering Qt 6 framework...")
find_package(Qt6 COMPONENTS Core Gui Qml Quick QuickControls2 Network Test QUIET)
if(Qt6_FOUND)
    message(STATUS "[SecureCloud] Discovered Qt 6 (version ${Qt6_VERSION}): Core Gui Qml Quick QuickControls2 Network Test")
else()
    message(WARNING
        "[SecureCloud] Qt 6 framework components were not found.\n"
        "  Active CMAKE_PREFIX_PATH: ${CMAKE_PREFIX_PATH}\n"
        "  Client targets will be disabled or limited until Qt 6 is installed.\n"
        "  Remediation:\n"
        "    - On macOS: Run 'brew install qt@6' or 'brew install qt'\n"
        "    - On Ubuntu/Debian: Run 'apt-get install qt6-base-dev qt6-declarative-dev'\n"
        "    - On MSYS2 MinGW64/UCRT64: Run 'pacman -S mingw-w64-x86_64-qt6-base mingw-w64-x86_64-qt6-declarative'\n"
        "    - On Windows (vcpkg): Run 'vcpkg install qtbase qtdeclarative'"
    )
endif()
endif() # SECURECLOUD_BUILD_CLIENT

message(STATUS "[SecureCloud] Dependency discovery pipeline established successfully")
