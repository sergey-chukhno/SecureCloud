#pragma once

#include "securecloud/metrics/metrics_registry.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>

namespace securecloud::common::metrics {

struct MetricsHttpServerConfig {
    std::string bind_host{"0.0.0.0"};
    uint16_t port{0}; // 0 = OS-assigned ephemeral port (for tests)
    int read_timeout_ms{2000};
    size_t max_request_bytes{4096};
};

/// Lightweight, zero-dependency internal HTTP/1.1 server exposing Prometheus /metrics and /healthz.
///
/// Designed strictly for internal service-network scraping (ports 9101-9105).
/// Runs on a dedicated background thread with clean RAII shutdown.
class MetricsHttpServer {
  public:
    MetricsHttpServer(std::shared_ptr<MetricsRegistry> registry, MetricsHttpServerConfig config = {});
    ~MetricsHttpServer();

    MetricsHttpServer(const MetricsHttpServer&) = delete;
    MetricsHttpServer& operator=(const MetricsHttpServer&) = delete;
    MetricsHttpServer(MetricsHttpServer&&) = delete;
    MetricsHttpServer& operator=(MetricsHttpServer&&) = delete;

    /// Binds the TCP socket and starts the background HTTP scrape loop.
    /// Returns false if socket creation, bind, or listen fails.
    [[nodiscard]] bool start();

    /// Stops the background scrape loop and closes the listening socket. Idempotent.
    void stop();

    [[nodiscard]] bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }
    [[nodiscard]] uint16_t bound_port() const noexcept { return bound_port_.load(std::memory_order_acquire); }

  private:
    void accept_loop();
    void handle_client(intptr_t client_fd);
    [[nodiscard]] std::string build_http_response(const std::string& raw_request) const;

    std::shared_ptr<MetricsRegistry> registry_;
    MetricsHttpServerConfig config_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    intptr_t listen_fd_{-1};
    std::thread server_thread_;
};

} // namespace securecloud::common::metrics
