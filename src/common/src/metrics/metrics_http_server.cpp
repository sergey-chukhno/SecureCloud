#include "securecloud/metrics/metrics_http_server.hpp"

#include <array>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace securecloud::common::metrics {

namespace {

constexpr int k_ms_per_second = 1000;
constexpr int k_us_per_ms = 1000;
constexpr int k_listen_backlog = 32;
constexpr int k_poll_interval_ms = 50;
constexpr size_t k_initial_request_reserve = 512;
constexpr size_t k_read_buffer_size = 1024;
constexpr int k_http_ok = 200;
constexpr int k_http_bad_request = 400;
constexpr int k_http_not_found = 404;
constexpr int k_http_method_not_allowed = 405;

#ifdef _WIN32
using native_socket_t = SOCKET;
constexpr intptr_t k_invalid_fd = static_cast<intptr_t>(INVALID_SOCKET);

void ensure_winsock_ready() noexcept {
    struct WinsockInit {
        WinsockInit() noexcept {
            WSADATA wsa_data{};
            (void)::WSAStartup(MAKEWORD(2, 2), &wsa_data);
        }
        ~WinsockInit() noexcept { ::WSACleanup(); }
    };
    static WinsockInit init;
}

void close_native_socket(intptr_t fd) noexcept {
    if (fd != k_invalid_fd) {
        ::closesocket(static_cast<native_socket_t>(fd));
    }
}

void set_socket_timeout(intptr_t fd, int timeout_ms) noexcept {
    const DWORD tv = static_cast<DWORD>(timeout_ms > 0 ? timeout_ms : 1000);
    (void)::setsockopt(static_cast<native_socket_t>(fd), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv),
                       sizeof(tv));
    (void)::setsockopt(static_cast<native_socket_t>(fd), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv),
                       sizeof(tv));
}

bool wait_readable(intptr_t fd, int timeout_ms) noexcept {
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(static_cast<native_socket_t>(fd), &readfds);
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return ::select(0, &readfds, nullptr, nullptr, &tv) > 0;
}

ptrdiff_t socket_recv(intptr_t fd, char* buf, size_t len) noexcept {
    return ::recv(static_cast<native_socket_t>(fd), buf, static_cast<int>(len), 0);
}

ptrdiff_t socket_send(intptr_t fd, const char* buf, size_t len) noexcept {
    return ::send(static_cast<native_socket_t>(fd), buf, static_cast<int>(len), 0);
}
#else
constexpr intptr_t k_invalid_fd = -1;

void ensure_winsock_ready() noexcept {}

void close_native_socket(intptr_t fd) noexcept {
    if (fd >= 0) {
        ::close(static_cast<int>(fd));
    }
}

void set_socket_timeout(intptr_t fd, int timeout_ms) noexcept {
    timeval tv{};
    tv.tv_sec = timeout_ms / k_ms_per_second;
    tv.tv_usec = (timeout_ms % k_ms_per_second) * k_us_per_ms;
    (void)::setsockopt(static_cast<int>(fd), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(static_cast<int>(fd), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool wait_readable(intptr_t fd, int timeout_ms) noexcept {
    pollfd pfd{};
    pfd.fd = static_cast<int>(fd);
    pfd.events = POLLIN;
    const int rc = ::poll(&pfd, 1, timeout_ms);
    return rc > 0 && ((static_cast<unsigned short>(pfd.revents) & static_cast<unsigned short>(POLLIN)) != 0);
}

ptrdiff_t socket_recv(intptr_t fd, char* buf, size_t len) noexcept {
    return ::recv(static_cast<int>(fd), buf, len, 0);
}

ptrdiff_t socket_send(intptr_t fd, const char* buf, size_t len) noexcept {
#ifdef MSG_NOSIGNAL
    return ::send(static_cast<int>(fd), buf, len, MSG_NOSIGNAL);
#else
    return ::send(static_cast<int>(fd), buf, len, 0);
#endif
}
#endif

std::string make_http_response(int status_code, std::string_view reason, std::string_view content_type,
                               std::string_view body, std::string_view extra_headers = {}) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status_code << " " << reason << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "Connection: close\r\n";
    if (!extra_headers.empty()) {
        oss << extra_headers;
    }
    oss << "\r\n" << body;
    return oss.str();
}

} // namespace

MetricsHttpServer::MetricsHttpServer(std::shared_ptr<MetricsRegistry> registry, MetricsHttpServerConfig config)
    : registry_(std::move(registry)), config_(std::move(config)), listen_fd_(k_invalid_fd) {}

MetricsHttpServer::~MetricsHttpServer() {
    stop();
}

bool MetricsHttpServer::start() {
    if (running_.load(std::memory_order_acquire)) {
        return true;
    }
    if (!registry_) {
        return false;
    }

    ensure_winsock_ready();

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    const std::string port_str = std::to_string(config_.port);
    const char* host_ptr =
        (config_.bind_host.empty() || config_.bind_host == "0.0.0.0") ? nullptr : config_.bind_host.c_str();

    addrinfo* res = nullptr;
    if (::getaddrinfo(host_ptr, port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
        return false;
    }

    intptr_t sock = k_invalid_fd;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
#ifdef _WIN32
        const SOCKET s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) {
            continue;
        }
        const int reuse = 1;
        (void)::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        if (::bind(s, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0 && ::listen(s, k_listen_backlog) == 0) {
            sock = static_cast<intptr_t>(s);
            break;
        }
        ::closesocket(s);
#else
        const int s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s < 0) {
            continue;
        }
        const int reuse = 1;
        (void)::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        if (::bind(s, p->ai_addr, p->ai_addrlen) == 0 && ::listen(s, k_listen_backlog) == 0) {
            sock = static_cast<intptr_t>(s);
            break;
        }
        ::close(s);
#endif
    }
    ::freeaddrinfo(res);

    if (sock == k_invalid_fd) {
        return false;
    }

    sockaddr_in bound_addr{};
#ifdef _WIN32
    int addr_len = sizeof(bound_addr);
    if (::getsockname(static_cast<native_socket_t>(sock), reinterpret_cast<sockaddr*>(&bound_addr), &addr_len) == 0) {
        bound_port_.store(ntohs(bound_addr.sin_port), std::memory_order_release);
    }
#else
    socklen_t addr_len = sizeof(bound_addr);
    if (::getsockname(static_cast<int>(sock), reinterpret_cast<sockaddr*>(&bound_addr), &addr_len) == 0) {
        bound_port_.store(ntohs(bound_addr.sin_port), std::memory_order_release);
    }
#endif

    listen_fd_ = sock;
    running_.store(true, std::memory_order_release);
    server_thread_ = std::thread(&MetricsHttpServer::accept_loop, this);
    return true;
}

void MetricsHttpServer::stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        if (listen_fd_ != k_invalid_fd) {
            close_native_socket(listen_fd_);
            listen_fd_ = k_invalid_fd;
        }
        return;
    }

    if (server_thread_.joinable()) {
        server_thread_.join();
    }
    if (listen_fd_ != k_invalid_fd) {
        close_native_socket(listen_fd_);
        listen_fd_ = k_invalid_fd;
    }
    bound_port_.store(0, std::memory_order_release);
}

void MetricsHttpServer::accept_loop() {
    while (running_.load(std::memory_order_acquire)) {
        if (!wait_readable(listen_fd_, k_poll_interval_ms)) {
            continue;
        }
        sockaddr_storage client_addr{};
#ifdef _WIN32
        int client_len = sizeof(client_addr);
        const SOCKET client_sock =
            ::accept(static_cast<native_socket_t>(listen_fd_), reinterpret_cast<sockaddr*>(&client_addr), &client_len);
        if (client_sock == INVALID_SOCKET) {
            continue;
        }
        const auto client_fd = static_cast<intptr_t>(client_sock);
#else
        socklen_t client_len = sizeof(client_addr);
        const int client_sock =
            ::accept(static_cast<int>(listen_fd_), reinterpret_cast<sockaddr*>(&client_addr), &client_len);
        if (client_sock < 0) {
            continue;
        }
        const auto client_fd = static_cast<intptr_t>(client_sock);
#endif
        handle_client(client_fd);
        close_native_socket(client_fd);
    }
}

void MetricsHttpServer::handle_client(intptr_t client_fd) {
    set_socket_timeout(client_fd, config_.read_timeout_ms);

    std::string request;
    request.reserve(k_initial_request_reserve);
    std::array<char, k_read_buffer_size> buf{};

    while (request.size() < config_.max_request_bytes) {
        const size_t to_read = std::min(buf.size(), config_.max_request_bytes - request.size());
        const ptrdiff_t n = socket_recv(client_fd, buf.data(), to_read);
        if (n <= 0) {
            break;
        }
        request.append(buf.data(), static_cast<size_t>(n));
        if (request.find("\r\n\r\n") != std::string::npos || request.find("\n\n") != std::string::npos) {
            break;
        }
    }

    if (request.empty()) {
        return;
    }

    const std::string response = build_http_response(request);
    size_t sent = 0;
    while (sent < response.size()) {
        const ptrdiff_t n = socket_send(client_fd, response.data() + sent, response.size() - sent);
        if (n <= 0) {
            break;
        }
        sent += static_cast<size_t>(n);
    }
}

std::string MetricsHttpServer::build_http_response(const std::string& raw_request) const {
    const size_t line_end = raw_request.find('\n');
    std::string first_line = (line_end == std::string::npos) ? raw_request : raw_request.substr(0, line_end);
    if (!first_line.empty() && first_line.back() == '\r') {
        first_line.pop_back();
    }

    std::istringstream iss(first_line);
    std::string method;
    std::string target;
    iss >> method >> target;

    if (method.empty() || target.empty()) {
        return make_http_response(k_http_bad_request, "Bad Request", "text/plain; charset=utf-8", "Bad Request\n");
    }

    // Strip query string if present
    const size_t qpos = target.find('?');
    const std::string path = (qpos == std::string::npos) ? target : target.substr(0, qpos);

    if (path != "/metrics" && path != "/healthz") {
        return make_http_response(k_http_not_found, "Not Found", "text/plain; charset=utf-8", "Not Found\n");
    }

    if (method != "GET" && method != "HEAD") {
        return make_http_response(k_http_method_not_allowed, "Method Not Allowed", "text/plain; charset=utf-8",
                                  "Method Not Allowed\n", "Allow: GET, HEAD\r\n");
    }

    if (path == "/healthz") {
        const std::string body =
            std::string(R"({"status":"ok","service":")") + escape_label_value(registry_->service_name()) + "\"}\n";
        if (method == "HEAD") {
            return make_http_response(k_http_ok, "OK", "application/json", "");
        }
        return make_http_response(k_http_ok, "OK", "application/json", body);
    }

    const std::string payload = registry_->render_prometheus_text();
    if (method == "HEAD") {
        std::ostringstream oss;
        oss << "HTTP/1.1 200 OK\r\n"
            << "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
            << "Content-Length: " << payload.size() << "\r\n"
            << "Cache-Control: no-store\r\n"
            << "Connection: close\r\n\r\n";
        return oss.str();
    }
    return make_http_response(k_http_ok, "OK", "text/plain; version=0.0.4; charset=utf-8", payload);
}

} // namespace securecloud::common::metrics
