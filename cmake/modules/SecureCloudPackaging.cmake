# SecureCloud Multi-Platform Native Packaging Configuration (CLIENT-016)

include(GNUInstallDirs)

if(TARGET securecloud-client)
    install(TARGETS securecloud-client
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        BUNDLE DESTINATION .
    )
endif()

set(CPACK_PACKAGE_NAME "SecureCloud")
set(CPACK_PACKAGE_VENDOR "SecureCloud")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "SecureCloud Zero-Trust End-to-End Encrypted Desktop Workstation")
set(CPACK_PACKAGE_VERSION_MAJOR ${PROJECT_VERSION_MAJOR})
set(CPACK_PACKAGE_VERSION_MINOR ${PROJECT_VERSION_MINOR})
set(CPACK_PACKAGE_VERSION_PATCH ${PROJECT_VERSION_PATCH})
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/sergey-chukhno/SecureCloud")
if(EXISTS "${CMAKE_SOURCE_DIR}/README.md")
    set(CPACK_RESOURCE_FILE_README "${CMAKE_SOURCE_DIR}/README.md")
endif()

if(APPLE)
    set(CPACK_GENERATOR "DragNDrop;TGZ")
    set(CPACK_DMG_VOLUME_NAME "SecureCloud ${PROJECT_VERSION}")
    set(CPACK_DMG_FORMAT "UDZO")
elseif(WIN32)
    set(CPACK_GENERATOR "ZIP;NSIS")
    set(CPACK_NSIS_DISPLAY_NAME "SecureCloud Desktop")
    set(CPACK_NSIS_PACKAGE_NAME "SecureCloud")
    set(CPACK_NSIS_ENABLE_UNINSTALL_BEFORE_INSTALL ON)
    set(CPACK_NSIS_MODIFY_PATH OFF)
    set(CPACK_PACKAGE_EXECUTABLES "securecloud-client;SecureCloud")
    set(CPACK_CREATE_DESKTOP_LINKS "securecloud-client")
else()
    set(CPACK_GENERATOR "TGZ;DEB")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "SecureCloud Engineering <security@securecloud.local>")
    set(CPACK_DEBIAN_PACKAGE_SECTION "net")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
endif()

include(CPack)
