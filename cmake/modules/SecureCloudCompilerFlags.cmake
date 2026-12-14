include_guard(GLOBAL)

# Modern target-based compiler flags and security hardening interface library
add_library(securecloud_compiler_flags INTERFACE)
add_library(securecloud::compiler_flags ALIAS securecloud_compiler_flags)

# Enforce strict C++20 standard target feature requirement
target_compile_features(securecloud_compiler_flags INTERFACE cxx_std_20)

# Position Independent Code (PIE) for security hardening
set_target_properties(securecloud_compiler_flags PROPERTIES
    INTERFACE_POSITION_INDEPENDENT_CODE ON
)

if(MSVC)
    target_compile_options(securecloud_compiler_flags INTERFACE
        /W4
        /WX
        /permissive-
        /volatile:iso
        /EHsc
        /utf-8
        /Zc:inline
    )
    target_compile_definitions(securecloud_compiler_flags INTERFACE
        _CRT_SECURE_NO_WARNINGS
        UNICODE
        _UNICODE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _WIN32_WINNT=0x0A00
        WINVER=0x0A00
    )
else()
    # Clang / AppleClang / GCC compile options
    target_compile_options(securecloud_compiler_flags INTERFACE
        -Wall
        -Wextra
        -Werror
        -Wpedantic
        -Wshadow
        -Wnon-virtual-dtor
        -Wconversion
        -Wunused
        -Woverloaded-virtual
        -fstack-protector-strong
    )

    # ELF symbol visibility hardening (non-Windows only; on Windows PE/COFF,
    # symbols are private by default, and -fvisibility=hidden causes MinGW GCC
    # to emit hidden visibility on template vtables like std::_Sp_counted_ptr_inplace)
    if(NOT WIN32)
        target_compile_options(securecloud_compiler_flags INTERFACE
            -fvisibility=hidden
        )
    endif()

    # Hardening preprocessor definitions
    target_compile_definitions(securecloud_compiler_flags INTERFACE
        _FORTIFY_SOURCE=3
    )

    # GCC 14+ at -O3 (Release Docker builds) emits known libstdc++ false positives
    # on std::set<std::vector<uint8_t>>::insert (-Wstringop-overread) and
    # std::vector<uint8_t>::push_back after reserve (-Wfree-nonheap-object).
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_compile_options(securecloud_compiler_flags INTERFACE
            -Wno-stringop-overread
            -Wno-free-nonheap-object
        )
    endif()
endif()

if(WIN32 AND NOT MSVC)
    target_compile_definitions(securecloud_compiler_flags INTERFACE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _WIN32_WINNT=0x0A00
        WINVER=0x0A00
    )
endif()
