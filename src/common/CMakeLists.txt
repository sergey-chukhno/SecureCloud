add_library(securecloud_common_core STATIC
    src/version.cpp
    src/configuration/secret_string.cpp
)

add_library(securecloud::common_core ALIAS securecloud_common_core)

target_include_directories(securecloud_common_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(securecloud_common_core PUBLIC
    securecloud::compiler_flags
    OpenSSL::Crypto
)

if(SECURECLOUD_BUILD_BACKEND)
add_library(securecloud_common STATIC
    src/security/mtls_config.cpp
    src/configuration/configuration_source.cpp
    src/configuration/validation_error.cpp
    src/configuration/config_parser.cpp
    src/configuration/common_service_config.cpp
    src/health/health_status_manager.cpp
    src/health/health_service_impl.cpp
    src/health/transport_probe.cpp
    src/grpc/caller_context.cpp
    src/metrics/metrics_registry.cpp
    src/metrics/metrics_http_server.cpp
    src/tracing/trace_context.cpp
    src/tracing/tracer.cpp
    src/logging/json_logger.cpp
)


add_library(securecloud::common ALIAS securecloud_common)

target_include_directories(securecloud_common PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(securecloud_common PUBLIC
    securecloud_common_core
    securecloud::compiler_flags
    securecloud_proto
    gRPC::grpc++
)

if(WIN32)
    target_link_libraries(securecloud_common PUBLIC ws2_32)
endif()
endif() # SECURECLOUD_BUILD_BACKEND
