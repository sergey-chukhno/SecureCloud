#include "audit/audit_delivery_dispatcher.hpp"
#include "audit/audit_producer_metrics.hpp"
#include "audit/bounded_memory_pending_store.hpp"
#include "audit/file_spool_pending_store.hpp"
#include "audit/gateway_audit_event_factory.hpp"
#include "audit/gateway_audit_producer.hpp"
#include "grpc/audit_ingestion_client.hpp"
#include "grpc/auth_service_client.hpp"
#include "grpc/channel_manager.hpp"
#include "grpc/files_service_client.hpp"
#include "grpc/messaging_service_client.hpp"
#include "health/gateway_health_evaluator.hpp"
#include "http/auth/auth_service_token_validator.hpp"
#include "http/auth/authentication_middleware.hpp"
#include "http/auth/authorization_middleware.hpp"
#include "http/auth/gateway_security_policy.hpp"
#include "http/auth/local_token_verifier.hpp"
#include "http/middleware/drain_middleware.hpp"
#include "http/middleware/logging_middleware.hpp"
#include "http/middleware/metrics_middleware.hpp"
#include "http/middleware/rate_limiter_middleware.hpp"
#include "http/middleware/request_id_middleware.hpp"
#include "http/middleware/resource_limiter_middleware.hpp"
#include "http/middleware/tracing_middleware.hpp"
#include "http/proxy/auth_proxy_handler.hpp"
#include "http/proxy/files_proxy_handler.hpp"
#include "http/proxy/messaging_proxy_handler.hpp"
#include "http/resilience/bulkhead_manager.hpp"
#include "http/resilience/circuit_breaker.hpp"
#include "http/resilience/deadline_manager.hpp"
#include "http/resilience/drain_manager.hpp"
#include "http/resilience/retry_policy.hpp"
#include "http/routing/gateway_route_registrar.hpp"
#include "http/routing/router.hpp"
#include "http/server/http_redirect_server.hpp"
#include "http/server/http_server.hpp"
#include "http/server/https_server.hpp"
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
#include <fstream>
#include <grpcpp/grpcpp.h>
#include <httplib.h>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

namespace {

constexpr auto k_rpc_timeout = std::chrono::seconds(5);
constexpr auto k_poll_interval = std::chrono::milliseconds(100);

std::atomic<bool> g_shutdown_requested{false};

void signal_handler(int signal) {
    if (signal == SIGINT || signal == SIGTERM) {
        g_shutdown_requested.store(true);
    }
}

void execute_peer_probe(const securecloud::gateway::GatewayConfig& config) {
    if (config.peer_probe_target.empty() || config.peer_probe_name.empty()) {
        return;
    }

    std::cout << "[SecureCloud] [" << config.common.service_name << "] Initiating mTLS peer probe to target "
              << config.peer_probe_target << " (expected SAN: DNS:" << config.peer_probe_name << ")...\n";
    try {
        auto channel = securecloud::common::security::MtlsCredentialLoader::create_mtls_channel(
            config.peer_probe_target, config.common.tls_credentials, config.peer_probe_name);
        auto stub = securecloud::common::v1::HealthService::NewStub(channel);

        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + k_rpc_timeout);
        securecloud::common::v1::HealthCheckRequest req;
        securecloud::common::v1::HealthCheckResponse resp;

        grpc::Status status = stub->Check(&ctx, req, &resp);
        if (status.ok() && resp.status() == securecloud::common::v1::HealthCheckResponse::SERVING) {
            std::cout << "[SecureCloud] [" << config.common.service_name
                      << "] SUCCESS: Container-to-container mTLS RPC to " << config.peer_probe_target
                      << " verified! Peer identity: " << config.peer_probe_name << "\n";
        } else {
            std::cerr << "[SecureCloud] [" << config.common.service_name
                      << "] ERROR: Peer probe failed: " << status.error_message() << "\n";
        }
    } catch (const std::exception& ex) {
        std::cerr << "[SecureCloud] [" << config.common.service_name << "] ERROR: Peer probe exception: " << ex.what()
                  << "\n";
    }
}

int run_service() {
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    securecloud::common::configuration::ProcessEnvironmentSource env_source;
    securecloud::common::configuration::ValidationResult config_errors;
    auto config = securecloud::gateway::GatewayConfig::load(env_source, config_errors);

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

    std::string server_address = config.common.listen_address();
    securecloud::common::health::HealthStatusManager health_manager(config.common.service_name);
    securecloud::common::health::HealthServiceImpl health_service(config.common.service_name, health_manager);

    securecloud::gateway::grpc::GrpcChannelManager channel_manager(config);
    auto audit_metrics = std::make_shared<securecloud::gateway::audit::AuditProducerMetrics>();
    auto metrics_registry = std::make_shared<securecloud::common::metrics::MetricsRegistry>(config.common.service_name);
    metrics_registry->register_collector("gateway_audit_producer",
                                         [audit_metrics]() { return audit_metrics->to_openmetrics_text(); });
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
    securecloud::gateway::health::GatewayHealthEvaluator health_evaluator(channel_manager, audit_metrics);
    health_manager.set_readiness_evaluator([&health_evaluator] { return health_evaluator.evaluate_readiness(); });

    grpc::ServerBuilder builder;
    builder.AddListeningPort(server_address, server_creds);
    builder.RegisterService(&health_service);

    std::unique_ptr<grpc::Server> server = builder.BuildAndStart();
    if (!server) {
        std::cerr << "[SecureCloud] [" << config.common.service_name << "] FATAL: Failed to start gRPC mTLS server on "
                  << server_address << "\n";
        return 1;
    }

    health_manager.set_live(true);
    health_manager.set_ready(true);

    std::cout << "[SecureCloud] [" << config.common.service_name << "] mTLS server listening strictly on "
              << server_address << " with service identity 'DNS:" << config.common.service_name << "'\n";

    // Configure downstream Auth gRPC client & perimeter validation
    auto auth_channel = channel_manager.get_auth_channel();
    auto auth_client = std::make_shared<securecloud::gateway::grpc::AuthServiceClient>(auth_channel);

    std::shared_ptr<securecloud::gateway::http::ITokenValidator> token_validator;
    if (config.token_verification_mode == "local") {
        std::string public_key_pem = config.auth_public_key_pem;
        if (public_key_pem.empty() && !config.auth_public_key_path.empty()) {
            std::ifstream file(config.auth_public_key_path);
            if (file.is_open()) {
                std::stringstream buffer;
                buffer << file.rdbuf();
                public_key_pem = buffer.str();
            }
        }
        if (public_key_pem.empty()) {
            securecloud::gateway::grpc::ClientCallContext ctx(std::chrono::milliseconds(2000));
            securecloud::auth::v1::GetPublicSigningKeyRequest req;
            auto key_res = auth_client->get_public_signing_key(req, ctx);
            if (key_res.has_value()) {
                public_key_pem = key_res.value().public_key_pem();
                std::cout << "[SecureCloud] [" << config.common.service_name
                          << "] Fetched public signing key from AuthService (key_id: " << key_res.value().key_id()
                          << ")\n";
            } else {
                std::cerr << "[SecureCloud] [" << config.common.service_name
                          << "] WARNING: Failed to fetch public signing key from AuthService: "
                          << key_res.error().message << ". Falling back to remote RPC validation.\n";
            }
        }

        if (!public_key_pem.empty()) {
            try {
                token_validator = securecloud::gateway::http::LocalTokenVerifier::from_public_key_pem(public_key_pem);
                std::cout << "[SecureCloud] [" << config.common.service_name
                          << "] Initialized LocalTokenVerifier for offline Ed25519 token verification\n";
            } catch (const std::exception& ex) {
                std::cerr << "[SecureCloud] [" << config.common.service_name
                          << "] ERROR: Failed to construct LocalTokenVerifier: " << ex.what()
                          << ". Falling back to remote RPC validation.\n";
                token_validator = std::make_shared<securecloud::gateway::http::AuthServiceTokenValidator>(auth_client);
            }
        } else {
            token_validator = std::make_shared<securecloud::gateway::http::AuthServiceTokenValidator>(auth_client);
            std::cout << "[SecureCloud] [" << config.common.service_name
                      << "] Initialized AuthServiceTokenValidator (remote RPC fallback)\n";
        }
    } else {
        token_validator = std::make_shared<securecloud::gateway::http::AuthServiceTokenValidator>(auth_client);
        std::cout << "[SecureCloud] [" << config.common.service_name
                  << "] Initialized AuthServiceTokenValidator for remote gRPC token validation\n";
    }

    auto security_policy = std::make_shared<securecloud::gateway::http::GatewaySecurityPolicy>(
        securecloud::gateway::http::GatewaySecurityPolicy::create_default());

    auto drain_manager = std::make_shared<securecloud::gateway::http::DrainManager>(&health_manager);

    auto deadline_manager = std::make_shared<securecloud::gateway::http::DeadlineManager>(config.deadlines);
    auto retry_policy = std::make_shared<securecloud::gateway::http::RetryPolicy>();
    auto bulkhead_manager = std::make_shared<securecloud::gateway::http::BulkheadManager>(config.bulkhead);
    auto circuit_breaker_registry =
        std::make_shared<securecloud::gateway::http::CircuitBreakerRegistry>(config.circuit_breaker);

    std::shared_ptr<securecloud::gateway::audit::IAuditPendingStore> audit_pending_store;
    if (config.audit_producer.enabled) {
        if (config.audit_producer.mode == "spool") {
            auto file_spool = std::make_shared<securecloud::gateway::audit::FileSpoolPendingStore>(config.audit_spool);
            if (file_spool->is_available()) {
                audit_pending_store = std::move(file_spool);
            } else {
                std::cerr << "[SecureCloud] [" << config.common.service_name
                          << "] WARN: Audit spool directory unavailable; falling back to BoundedMemoryPendingStore\n";
            }
        }
        if (!audit_pending_store) {
            audit_pending_store =
                std::make_shared<securecloud::gateway::audit::BoundedMemoryPendingStore>(10000U, 10U * 1024U * 1024U);
        }
    }

    auto audit_factory =
        std::make_shared<securecloud::gateway::audit::GatewayAuditEventFactory>(config.audit_producer.instance_name);
    auto audit_producer = securecloud::gateway::audit::create_gateway_audit_producer(
        audit_pending_store, audit_factory, config.audit_producer.enabled, config.audit_producer.aggregation_window_sec,
        config.audit_producer.aggregation_max_keys);

    std::unique_ptr<securecloud::gateway::audit::AuditDeliveryDispatcher> audit_dispatcher;
    if (config.audit_producer.enabled && audit_pending_store) {
        auto audit_channel = channel_manager.get_audit_channel();
        auto audit_client = std::make_shared<securecloud::gateway::grpc::AuditIngestionClient>(audit_channel);
        securecloud::gateway::audit::AuditDeliveryDispatcherConfig dispatcher_cfg{
            .batch_max_records = config.audit_producer.batch_size,
            .audit_timeout_ms = 1000U,
            .audit_drain_budget_ms = config.audit_producer.drain_budget_ms,
            .poll_interval_ms = config.audit_producer.backoff_ms,
        };
        audit_dispatcher = std::make_unique<securecloud::gateway::audit::AuditDeliveryDispatcher>(
            audit_pending_store, std::move(audit_client), circuit_breaker_registry->get("audit"), audit_metrics,
            dispatcher_cfg);
        audit_dispatcher->start();
    }

    // Assemble deterministic perimeter middleware pipeline:
    // 1. RequestIdMiddleware: assigns/propagates standard correlation ID
    // 2. LoggingMiddleware: measures request duration & logs all responses
    // 3. DrainMiddleware: rejects new requests with 503 SERVER_SHUTTING_DOWN during graceful drain (GW-009-T04)
    // 4. ResourceLimiterMiddleware: enforces transport header/body limits & concurrency boundary (GW-002)
    // 5. AuthenticationMiddleware: verifies Bearer token/MFA, establishes AuthenticatedContext
    // 6. RateLimiterMiddleware: token-bucket per-client/IP rate limiting & memory bounds (GW-009-T02)
    // 7. AuthorizationMiddleware: evaluates Enterprise Route Matrix, scopes, and device binding (GW-007)
    securecloud::common::tracing::TracerConfig tracer_cfg;
    tracer_cfg.service_name = config.common.service_name;
    tracer_cfg.service_version = std::string(securecloud::common::get_version_string());
    tracer_cfg.otlp_endpoint = config.common.otlp_endpoint;
    tracer_cfg.sample_ratio = config.common.trace_sample_ratio;
    auto tracer = std::make_shared<securecloud::common::tracing::Tracer>(std::move(tracer_cfg));
    tracer->start();
    securecloud::common::tracing::Tracer::set_global_tracer(tracer);
    if (!config.common.otlp_endpoint.empty()) {
        std::cout << "[SecureCloud] [" << config.common.service_name << "] OpenTelemetry OTLP trace exporter active -> "
                  << config.common.otlp_endpoint << "\n";
    }

    securecloud::common::logging::JsonLoggerConfig log_cfg;
    log_cfg.service_name = config.common.service_name;
    log_cfg.min_level = securecloud::common::logging::parse_log_level(config.common.log_level);
    log_cfg.format = securecloud::common::logging::parse_log_format(config.common.log_format);
    auto json_logger = std::make_shared<securecloud::common::logging::JsonLogger>(std::move(log_cfg));
    securecloud::common::logging::JsonLogger::set_global_logger(json_logger);
    json_logger->info("Service started", {{"version", std::string(securecloud::common::get_version_string())},
                                          {"grpc_port", std::to_string(config.common.grpc_port)},
                                          {"metrics_port", std::to_string(config.common.metrics_port)}});

    securecloud::gateway::http::Router router;
    // Note: RequestIdMiddleware is pre-registered at position #1 by Router's constructor.
    router.use(std::make_shared<securecloud::gateway::http::TracingMiddleware>(tracer));
    router.use(std::make_shared<securecloud::gateway::http::LoggingMiddleware>(json_logger));
    router.use(std::make_shared<securecloud::gateway::http::MetricsMiddleware>(metrics_registry));
    router.use(std::make_shared<securecloud::gateway::http::DrainMiddleware>(drain_manager));
    router.use(std::make_shared<securecloud::gateway::http::ResourceLimiterMiddleware>(config));
    router.use(std::make_shared<securecloud::gateway::http::AuthenticationMiddleware>(security_policy, token_validator,
                                                                                      audit_producer));
    router.use(std::make_shared<securecloud::gateway::http::RateLimiterMiddleware>(config, audit_producer));
    router.use(std::make_shared<securecloud::gateway::http::AuthorizationMiddleware>(security_policy));

    // Register all perimeter routes (Health, Auth proxy, and Phase 2 service stubs)
    auto auth_proxy = std::make_shared<securecloud::gateway::http::AuthProxyHandler>(
        auth_client, deadline_manager, retry_policy, bulkhead_manager, circuit_breaker_registry->get("auth"));

    auto messaging_channel = channel_manager.get_messaging_channel();
    auto messaging_client = std::make_shared<securecloud::gateway::grpc::MessagingServiceClient>(messaging_channel);
    auto messaging_proxy = std::make_shared<securecloud::gateway::http::MessagingProxyHandler>(
        messaging_client, deadline_manager, retry_policy, bulkhead_manager, circuit_breaker_registry->get("messaging"));

    auto files_channel = channel_manager.get_files_channel();
    auto files_client = std::make_shared<securecloud::gateway::grpc::FilesServiceClient>(files_channel);
    auto files_proxy = std::make_shared<securecloud::gateway::http::FilesProxyHandler>(
        files_client, deadline_manager, retry_policy, bulkhead_manager, circuit_breaker_registry->get("files"),
        config.streaming, messaging_client);

    securecloud::gateway::http::GatewayRouteRegistrar route_registrar(auth_proxy, health_manager, bulkhead_manager,
                                                                      files_proxy, messaging_proxy);
    route_registrar.register_all_routes(router);

    std::unique_ptr<securecloud::gateway::http::HttpServer> http_server;
    std::unique_ptr<securecloud::gateway::http::HttpRedirectServer> redirect_server;
    std::unique_ptr<securecloud::gateway::http::HttpsServer> https_server;

    if (config.tls.enabled) {
        // Enforce Gateway Design 3.24 Invariant 1 (GW-002-TC-05):
        // Cleartext HTTP listener strictly redirects to HTTPS via HTTP 308 with HSTS headers.
        redirect_server = std::make_unique<securecloud::gateway::http::HttpRedirectServer>(config);
        if (!redirect_server->start_async()) {
            std::cerr << "[SecureCloud] [" << config.common.service_name
                      << "] FATAL: Failed to start HTTP redirect server on " << config.http_listen_endpoint() << "\n";
            server->Shutdown();
            return 1;
        }
        std::cout << "[SecureCloud] [" << config.common.service_name << "] HTTP redirect server listening on "
                  << config.http_listen_endpoint() << " (redirecting to HTTPS port " << config.tls.https_listen_port
                  << " via HTTP 308)\n";

        https_server = std::make_unique<securecloud::gateway::http::HttpsServer>(config);
        router.register_into(*https_server);
        if (!https_server->start_async()) {
            std::cerr << "[SecureCloud] [" << config.common.service_name << "] FATAL: Failed to start HTTPS server on "
                      << config.http_listen_address << ":" << config.tls.https_listen_port << "\n";
            redirect_server->stop();
            server->Shutdown();
            return 1;
        }
        std::cout << "[SecureCloud] [" << config.common.service_name << "] HTTPS server listening on "
                  << config.http_listen_address << ":" << config.tls.https_listen_port << " (TLS 1.3 strict)\n";
    } else {
        http_server = std::make_unique<securecloud::gateway::http::HttpServer>(config);
        router.register_into(*http_server);
        if (!http_server->start_async()) {
            std::cerr << "[SecureCloud] [" << config.common.service_name << "] FATAL: Failed to start HTTP server on "
                      << config.http_listen_endpoint() << "\n";
            server->Shutdown();
            return 1;
        }
        std::cout << "[SecureCloud] [" << config.common.service_name << "] HTTP server listening on "
                  << config.http_listen_endpoint() << "\n";
    }

    execute_peer_probe(config);

    if (audit_producer) {
        securecloud::gateway::audit::GatewayAuditObservation start_obs;
        start_obs.type = securecloud::gateway::audit::GatewayAuditEventType::LifecycleStarted;
        start_obs.target_id = config.common.service_name;
        start_obs.client_ip = "127.0.0.1";
        start_obs.route_class = "lifecycle";
        start_obs.http_method = "INTERNAL";
        start_obs.metadata["version"] = securecloud::common::get_version_string();
        (void)audit_producer->record_observation(start_obs);
        if (audit_dispatcher) {
            audit_dispatcher->notify_new_records();
        }
    }

    while (!g_shutdown_requested.load()) {
        std::this_thread::sleep_for(k_poll_interval);
    }

    std::cout << "[SecureCloud] [" << config.common.service_name
              << "] Shutdown signal received: starting coordinated graceful drain...\n";
    if (audit_producer) {
        securecloud::gateway::audit::GatewayAuditObservation drain_obs;
        drain_obs.type = securecloud::gateway::audit::GatewayAuditEventType::LifecycleDrainStarted;
        drain_obs.target_id = config.common.service_name;
        drain_obs.client_ip = "127.0.0.1";
        drain_obs.route_class = "lifecycle";
        drain_obs.http_method = "INTERNAL";
        if (audit_pending_store) {
            drain_obs.metadata["pending_audit_events"] = std::to_string(audit_pending_store->stats().total_records);
        }
        (void)audit_producer->record_observation(drain_obs);
        audit_producer->flush();
    }
    drain_manager->start_drain(std::chrono::milliseconds(5000));
    health_manager.set_shutting_down(true);
    metrics_registry->set_up(false);

    if (https_server) {
        std::cout << "[SecureCloud] [" << config.common.service_name << "] Shutting down HTTPS server...\n";
        https_server->stop();
    }
    if (redirect_server) {
        std::cout << "[SecureCloud] [" << config.common.service_name << "] Shutting down HTTP redirect server...\n";
        redirect_server->stop();
    }
    if (http_server) {
        std::cout << "[SecureCloud] [" << config.common.service_name << "] Shutting down HTTP server...\n";
        http_server->stop();
    }
    if (audit_dispatcher) {
        audit_dispatcher->stop();
    }
    if (metrics_server) {
        metrics_server->stop();
    }
    tracer->shutdown();
    securecloud::common::tracing::Tracer::set_global_tracer(nullptr);
    json_logger->info("Service shutdown complete");
    securecloud::common::logging::JsonLogger::set_global_logger(nullptr);
    channel_manager.reset();
    std::cout << "[SecureCloud] [" << config.common.service_name << "] Shutting down mTLS server...\n";
    server->Shutdown();
    return 0;
}

} // namespace

int main() noexcept {
    try {
        return run_service();
    } catch (const std::exception& ex) {
        std::cerr << "[SecureCloud] [gateway] Unhandled exception: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "[SecureCloud] [gateway] Unknown fatal error occurred\n";
        return 1;
    }
}
