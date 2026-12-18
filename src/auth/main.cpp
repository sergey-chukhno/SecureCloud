#include "auth/audit/auth_audit_client.hpp"
#include "auth/audit/auth_outbox_metrics.hpp"
#include "auth/audit/auth_outbox_relay.hpp"
#include "auth/crypto/argon2id_hasher.hpp"
#include "auth/crypto/mfa_secret_protector.hpp"
#include "auth/crypto/token_crypto.hpp"
#include "auth/crypto/totp_engine.hpp"
#include "auth/db/postgres_connection_pool.hpp"
#include "auth/repository/auth_outbox_repository.hpp"
#include "auth/repository/device_public_key_repository.hpp"
#include "auth/repository/device_repository.hpp"
#include "auth/repository/mfa_repository.hpp"
#include "auth/repository/refresh_token_repository.hpp"
#include "auth/repository/session_repository.hpp"
#include "auth/repository/user_profile_repository.hpp"
#include "auth/repository/user_repository.hpp"
#include "auth/service/audit_event_publisher.hpp"
#include "auth/service/auth_service_impl.hpp"
#include "auth/service/credential_verifier.hpp"
#include "auth/service/crypto_directory_manager.hpp"
#include "auth/service/device_manager.hpp"
#include "auth/service/mfa_authenticator_interface.hpp"
#include "auth/service/mfa_manager.hpp"
#include "auth/service/prekey_manager.hpp"
#include "auth/service/session_manager.hpp"
#include "auth/service/token_manager.hpp"
#include "auth_config.hpp"
#include "securecloud/common/v1/health.grpc.pb.h"
#include "securecloud/common/version.hpp"
#include "securecloud/configuration/configuration_source.hpp"
#include "securecloud/configuration/validation_error.hpp"
#include "securecloud/health/health_service_impl.hpp"
#include "securecloud/health/health_status_manager.hpp"
#include "securecloud/logging/json_logger.hpp"
#include "securecloud/metrics/metrics_http_server.hpp"
#include "securecloud/metrics/metrics_registry.hpp"
#include "securecloud/security/mtls_config.hpp"
#include "securecloud/tracing/tracer.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <grpcpp/grpcpp.h>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

namespace {

constexpr auto k_poll_interval = std::chrono::milliseconds(100);
constexpr auto k_db_ping_timeout = std::chrono::milliseconds(250);
constexpr auto k_grpc_shutdown_timeout = std::chrono::seconds(5);
constexpr auto k_pool_drain_timeout = std::chrono::seconds(2);

std::atomic<bool> g_shutdown_requested{false};

// Signal handler: Strictly async-signal-safe (relaxed atomic store only).
// No logging, no mutexes, no dynamic memory allocation, no gRPC calls.
void signal_handler(int signal) {
    if (signal == SIGINT || signal == SIGTERM) {
        g_shutdown_requested.store(true, std::memory_order_relaxed);
    }
}

int run_service() {
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    securecloud::common::configuration::ProcessEnvironmentSource env_source;
    securecloud::common::configuration::ValidationResult config_errors;
    auto config = securecloud::auth::AuthConfig::load(env_source, config_errors);

    if (!config_errors.is_valid()) {
        std::cerr << "[SecureCloud] [" << config.common.service_name << "] FATAL: Configuration validation failed:\n"
                  << config_errors.to_string() << "\n";
        return 1;
    }

    std::cout << "[SecureCloud] Starting " << config.common.service_display_name << " (" << config.common.service_name
              << ") v" << securecloud::common::get_version_string() << "\n";

    std::shared_ptr<grpc::ServerCredentials> server_creds;
    try {
        server_creds = securecloud::common::security::MtlsCredentialLoader::create_server_credentials(
            config.common.tls_credentials);
    } catch (const std::exception& ex) {
        std::cerr << "[SecureCloud] [" << config.common.service_name
                  << "] FATAL: Failed to load mTLS server credentials: " << ex.what() << "\n";
        return 1;
    }

    if (!server_creds) {
        std::cerr << "[SecureCloud] [" << config.common.service_name
                  << "] FATAL: Failed to construct mTLS server credentials\n";
        return 1;
    }

    // Initialize database connection pool
    auto pool = config.create_database_pool();

    std::string server_address = config.common.listen_address();
    securecloud::common::health::HealthStatusManager health_manager(config.common.service_name);

    // Bind pool->ping(250ms) to readiness evaluator (fail-closed: catches all exceptions internally)
    health_manager.set_readiness_evaluator([pool]() noexcept {
        try {
            return pool && pool->ping(k_db_ping_timeout);
        } catch (...) {
            return false;
        }
    });

    securecloud::common::health::HealthServiceImpl health_service(config.common.service_name, health_manager);

    // Instantiate wired domain components
    std::shared_ptr<securecloud::auth::service::CredentialVerifier> verifier;
    std::shared_ptr<securecloud::auth::service::SessionManager> session_mgr;
    std::shared_ptr<securecloud::auth::service::TokenManager> token_mgr;
    std::shared_ptr<securecloud::auth::service::MfaManager> mfa_mgr;
    std::shared_ptr<securecloud::auth::service::DeviceManager> device_mgr;
    std::shared_ptr<securecloud::auth::service::CryptoDirectoryManager> crypto_directory_mgr;
    std::shared_ptr<securecloud::auth::service::PrekeyManager> prekey_mgr;
    std::shared_ptr<securecloud::auth::service::IAuditEventPublisher> audit_publisher;
    std::unique_ptr<securecloud::auth::audit::AuthOutboxRelay> outbox_relay;
    std::shared_ptr<securecloud::auth::repository::IUserRepository> user_repo;
    std::shared_ptr<securecloud::auth::repository::IUserProfileRepository> user_profile_repo;

    if (pool) {
        auto outbox_repo = std::make_shared<securecloud::auth::repository::PostgresAuthOutboxRepository>(*pool);
        audit_publisher = std::make_shared<securecloud::auth::service::OutboxAuditEventPublisher>(
            outbox_repo, config.producer_instance);

        if (config.outbox_relay_enabled) {
            securecloud::auth::audit::AuthAuditClientConfig audit_client_cfg;
            audit_client_cfg.target_endpoint = config.audit_endpoint;
            audit_client_cfg.timeout = config.audit_timeout;
            audit_client_cfg.tls_credentials = config.common.tls_credentials;
            audit_client_cfg.expected_peer_san = config.audit_expected_peer_san;

            auto audit_client = std::make_shared<securecloud::auth::audit::AuthAuditClient>(audit_client_cfg);
            outbox_relay = std::make_unique<securecloud::auth::audit::AuthOutboxRelay>(
                outbox_repo, std::move(audit_client), config.outbox_relay, config.producer_instance);
        }

        user_repo = std::make_shared<securecloud::auth::repository::PostgresUserRepository>(*pool);
        user_profile_repo = std::make_shared<securecloud::auth::repository::PostgresUserProfileRepository>(*pool);
        auto device_repo = std::make_shared<securecloud::auth::repository::PostgresDeviceRepository>(*pool);
        auto public_key_repo =
            std::make_shared<securecloud::auth::repository::PostgresDevicePublicKeyRepository>(*pool);
        auto session_repo = std::make_shared<securecloud::auth::repository::PostgresSessionRepository>(*pool);
        auto refresh_token_repo =
            std::make_shared<securecloud::auth::repository::PostgresRefreshTokenRepository>(*pool);
        auto mfa_repo = std::make_shared<securecloud::auth::repository::PostgresMfaRepository>(*pool);
        auto hasher = std::make_shared<securecloud::auth::crypto::OpenSslArgon2idHasher>();
        auto token_signer = std::make_shared<securecloud::auth::crypto::Ed25519TokenSigner>("sc-auth-v1");

        // Resolve 256-bit Key Encryption Key (KEK) for MFA secrets
        const char* env_kek = std::getenv("SECURECLOUD_AUTH_MFA_KEK");
        std::string kek_str = (env_kek && std::strlen(env_kek) > 0)
                                  ? std::string(env_kek)
                                  : "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        auto secret_protector = std::make_shared<securecloud::auth::crypto::MfaSecretProtector>(kek_str);
        auto totp_engine = std::make_shared<securecloud::auth::crypto::TotpEngine>();
        auto authenticator =
            std::make_shared<securecloud::auth::service::TotpAuthenticator>(totp_engine, secret_protector);

        verifier = std::make_shared<securecloud::auth::service::CredentialVerifier>(user_repo, hasher);
        session_mgr = std::make_shared<securecloud::auth::service::SessionManager>(
            session_repo, device_repo, std::chrono::hours(24), audit_publisher, pool.get());
        token_mgr = std::make_shared<securecloud::auth::service::TokenManager>(
            token_signer, refresh_token_repo, session_repo, device_repo, audit_publisher,
            securecloud::auth::service::TokenManagerConfig{}, pool.get());
        mfa_mgr = std::make_shared<securecloud::auth::service::MfaManager>(mfa_repo, session_repo, user_repo,
                                                                           authenticator, totp_engine, secret_protector,
                                                                           audit_publisher, pool.get());
        device_mgr = std::make_shared<securecloud::auth::service::DeviceManager>(
            device_repo, public_key_repo, session_mgr, audit_publisher,
            securecloud::auth::service::DeviceManager::kDefaultPairingTtl, pool.get());
        crypto_directory_mgr = std::make_shared<securecloud::auth::service::CryptoDirectoryManager>(
            device_repo, public_key_repo, audit_publisher, pool.get());
        prekey_mgr =
            std::make_shared<securecloud::auth::service::PrekeyManager>(device_repo, public_key_repo, audit_publisher);
    } else {
        audit_publisher = std::make_shared<securecloud::auth::service::AuditEventPublisher>();
    }

    // Instantiate AuthServiceImpl wired with domain verifier, session manager, audit publisher, token manager, MFA
    // manager, device manager, crypto directory manager, and prekey manager
    securecloud::auth::service::AuthServiceImpl auth_service(verifier, session_mgr, audit_publisher, token_mgr, mfa_mgr,
                                                             device_mgr, crypto_directory_mgr, prekey_mgr, user_repo,
                                                             user_profile_repo);

    grpc::ServerBuilder builder;
    builder.AddListeningPort(server_address, server_creds);

    // Register both Health and Auth services
    builder.RegisterService(&health_service);
    builder.RegisterService(&auth_service);

    std::unique_ptr<grpc::Server> server = builder.BuildAndStart();
    if (!server) {
        std::cerr << "[SecureCloud] [" << config.common.service_name << "] FATAL: Failed to start gRPC mTLS server on "
                  << server_address << "\n";
        return 1;
    }

    if (outbox_relay) {
        outbox_relay->start();
    }

    health_manager.set_live(true);
    health_manager.set_ready(true);

    auto metrics_registry = std::make_shared<securecloud::common::metrics::MetricsRegistry>(config.common.service_name);
    metrics_registry->register_collector(
        "auth_outbox", []() { return securecloud::auth::audit::AuthOutboxMetrics::instance().to_prometheus_text(); });
    std::unique_ptr<securecloud::common::metrics::MetricsHttpServer> metrics_server;
    if (config.common.metrics_port > 0) {
        securecloud::common::metrics::MetricsHttpServerConfig metrics_cfg{
            .bind_host = config.common.metrics_host,
            .port = config.common.metrics_port,
        };
        metrics_server =
            std::make_unique<securecloud::common::metrics::MetricsHttpServer>(metrics_registry, metrics_cfg);
        if (metrics_server->start()) {
            std::cout << "[SecureCloud] [" << config.common.service_name << "] Prometheus /metrics listening on "
                      << config.common.metrics_host << ":" << metrics_server->bound_port() << "\n";
        } else {
            std::cerr << "[SecureCloud] [" << config.common.service_name
                      << "] WARNING: Failed to start Prometheus /metrics server on "
                      << config.common.metrics_listen_address() << "\n";
            metrics_server.reset();
        }
    }

    securecloud::common::tracing::TracerConfig tracer_cfg;
    tracer_cfg.service_name = config.common.service_name;
    tracer_cfg.service_version = std::string(securecloud::common::get_version_string());
    tracer_cfg.otlp_endpoint = config.common.otlp_endpoint;
    tracer_cfg.sample_ratio = config.common.trace_sample_ratio;
    auto tracer = std::make_shared<securecloud::common::tracing::Tracer>(std::move(tracer_cfg));
    tracer->start();
    securecloud::common::tracing::Tracer::set_global_tracer(tracer);

    securecloud::common::logging::JsonLoggerConfig log_cfg;
    log_cfg.service_name = config.common.service_name;
    log_cfg.min_level = securecloud::common::logging::parse_log_level(config.common.log_level);
    log_cfg.format = securecloud::common::logging::parse_log_format(config.common.log_format);
    auto json_logger = std::make_shared<securecloud::common::logging::JsonLogger>(std::move(log_cfg));
    securecloud::common::logging::JsonLogger::set_global_logger(json_logger);
    json_logger->info("Service started", {{"version", std::string(securecloud::common::get_version_string())},
                                          {"grpc_port", std::to_string(config.common.grpc_port)},
                                          {"metrics_port", std::to_string(config.common.metrics_port)}});

    std::cout << "[SecureCloud] [" << config.common.service_name << "] mTLS server listening strictly on "
              << server_address << " with service identity 'DNS:" << config.common.service_name << "'\n";

    // Main event loop waiting for shutdown signal
    while (!g_shutdown_requested.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(k_poll_interval);
    }

    std::cout << "[SecureCloud] [" << config.common.service_name
              << "] Signal received, initiating graceful shutdown...\n";

    // --- Deterministic Bounded Graceful Shutdown Sequence ---

    // Step 1: Set health status to NOT_SERVING (set_shutting_down(true))
    health_manager.set_shutting_down(true);
    metrics_registry->set_up(false);

    // Step 2: Bounded gRPC server shutdown with 5s timeout using std::chrono::system_clock
    const auto grpc_deadline = std::chrono::system_clock::now() + k_grpc_shutdown_timeout;
    server->Shutdown(grpc_deadline);

    // Step 3: Destroy server instance (avoids deadlock-prone server->Wait() call after bounded Shutdown)
    server.reset();

    // Step 4: Stop background outbox relay and perform bounded drain of remaining staged events
    if (outbox_relay) {
        outbox_relay->stop();
        outbox_relay.reset();
    }

    // Step 5: Bounded database pool drain (2s)
    if (pool) {
        pool->shutdown(k_pool_drain_timeout);
    }

    if (metrics_server) {
        metrics_server->stop();
    }
    tracer->shutdown();
    securecloud::common::tracing::Tracer::set_global_tracer(nullptr);
    json_logger->info("Service shutdown complete");
    securecloud::common::logging::JsonLogger::set_global_logger(nullptr);

    // Step 6: Process termination with exit code 0
    std::cout << "[SecureCloud] [" << config.common.service_name << "] Graceful shutdown completed successfully.\n";
    return 0;
}

} // namespace

int main() noexcept {
    try {
        return run_service();
    } catch (const std::exception& ex) {
        std::cerr << "[SecureCloud] [auth] Unhandled exception: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "[SecureCloud] [auth] Unknown fatal error occurred\n";
        return 1;
    }
}
