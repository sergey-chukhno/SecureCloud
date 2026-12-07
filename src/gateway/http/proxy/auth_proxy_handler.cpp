#include "http/proxy/auth_proxy_handler.hpp"

#include "grpc/client_call_context.hpp"
#include "http/auth/request_context.hpp"
#include "http/errors/error_mapper.hpp"
#include "http/routing/router.hpp"

#include <cctype>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace securecloud::gateway::http {
namespace {

constexpr const char* k_content_type_json = "application/json";

[[nodiscard]] bool is_printable_ascii(std::string_view raw) noexcept {
    for (char raw_ch : raw) {
        const auto ch = static_cast<unsigned char>(raw_ch);
        if (ch < 0x20U || ch > 0x7EU) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] int hex_nibble(char ch) noexcept {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    if (ch >= 'A' && ch <= 'F') {
        return 10 + (ch - 'A');
    }
    return -1;
}

[[nodiscard]] bool try_decode_hex(std::string_view encoded, std::string& out) {
    if (encoded.empty() || (encoded.size() % 2U) != 0U) {
        return false;
    }
    std::string decoded;
    decoded.reserve(encoded.size() / 2U);
    for (std::size_t i = 0; i < encoded.size(); i += 2U) {
        const int hi = hex_nibble(encoded[i]);
        const int lo = hex_nibble(encoded[i + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        decoded.push_back(static_cast<char>((hi << 4) | lo));
    }
    out = std::move(decoded);
    return true;
}

[[nodiscard]] int base64_value(unsigned char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return ch - 'A';
    }
    if (ch >= 'a' && ch <= 'z') {
        return 26 + (ch - 'a');
    }
    if (ch >= '0' && ch <= '9') {
        return 52 + (ch - '0');
    }
    if (ch == '+') {
        return 62;
    }
    if (ch == '/') {
        return 63;
    }
    return -1;
}

[[nodiscard]] bool try_decode_base64(std::string_view encoded, std::string& out) {
    if (encoded.empty() || (encoded.size() % 4U) != 0U) {
        return false;
    }
    std::string decoded;
    decoded.reserve((encoded.size() / 4U) * 3U);
    for (std::size_t i = 0; i < encoded.size(); i += 4U) {
        const unsigned char c0 = static_cast<unsigned char>(encoded[i]);
        const unsigned char c1 = static_cast<unsigned char>(encoded[i + 1U]);
        const unsigned char c2 = static_cast<unsigned char>(encoded[i + 2U]);
        const unsigned char c3 = static_cast<unsigned char>(encoded[i + 3U]);
        const int v0 = base64_value(c0);
        const int v1 = base64_value(c1);
        if (v0 < 0 || v1 < 0) {
            return false;
        }
        const bool pad2 = (c2 == '=');
        const bool pad3 = (c3 == '=');
        if (pad2 && !pad3) {
            return false;
        }
        if ((pad2 || pad3) && (i + 4U) != encoded.size()) {
            return false;
        }
        const int v2 = pad2 ? 0 : base64_value(c2);
        const int v3 = pad3 ? 0 : base64_value(c3);
        if (v2 < 0 || v3 < 0) {
            return false;
        }
        const uint32_t triple = (static_cast<uint32_t>(v0) << 18U) | (static_cast<uint32_t>(v1) << 12U) |
                                (static_cast<uint32_t>(v2) << 6U) | static_cast<uint32_t>(v3);
        decoded.push_back(static_cast<char>((triple >> 16U) & 0xFFU));
        if (!pad2) {
            decoded.push_back(static_cast<char>((triple >> 8U) & 0xFFU));
        }
        if (!pad3) {
            decoded.push_back(static_cast<char>(triple & 0xFFU));
        }
    }
    out = std::move(decoded);
    return true;
}

[[nodiscard]] std::string decode_key_bytes(std::string_view value, std::size_t expected_len) {
    std::string decoded;
    if (value.size() == expected_len * 2U && try_decode_hex(value, decoded) && decoded.size() == expected_len) {
        return decoded;
    }
    if (try_decode_base64(value, decoded) && decoded.size() == expected_len) {
        return decoded;
    }
    return std::string(value);
}

[[nodiscard]] std::string encode_key_bytes_for_json(std::string_view raw) {
    if (raw.empty() || is_printable_ascii(raw)) {
        return std::string(raw);
    }
    static constexpr char k_hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2U);
    for (char raw_ch : raw) {
        const auto byte = static_cast<unsigned char>(raw_ch);
        out.push_back(k_hex[(byte >> 4U) & 0x0FU]);
        out.push_back(k_hex[byte & 0x0FU]);
    }
    return out;
}

class ActiveCallGuard {
  public:
    ActiveCallGuard(AuthProxyHandler& handler, const std::string& request_id, grpc::ClientCallContext& ctx)
        : handler_(handler), request_id_(request_id) {
        if (!request_id_.empty()) {
            handler_.register_active_call(request_id_, &ctx);
        }
    }
    ~ActiveCallGuard() {
        if (!request_id_.empty()) {
            handler_.unregister_active_call(request_id_);
        }
    }

  private:
    AuthProxyHandler& handler_;
    std::string request_id_;
};

} // namespace

AuthProxyHandler::AuthProxyHandler(std::shared_ptr<grpc::IAuthClient> auth_client,
                                   std::shared_ptr<DeadlineManager> deadline_manager,
                                   std::shared_ptr<RetryPolicy> retry_policy,
                                   std::shared_ptr<BulkheadManager> bulkhead_manager,
                                   std::shared_ptr<CircuitBreaker> circuit_breaker)
    : auth_client_(std::move(auth_client)),
      deadline_manager_(deadline_manager ? std::move(deadline_manager) : std::make_shared<DeadlineManager>()),
      retry_policy_(retry_policy ? std::move(retry_policy) : std::make_shared<RetryPolicy>()),
      bulkhead_manager_(bulkhead_manager ? std::move(bulkhead_manager) : std::make_shared<BulkheadManager>()),
      circuit_breaker_(std::move(circuit_breaker)) {
    if (!auth_client_) {
        throw std::invalid_argument("AuthProxyHandler: auth_client must not be null");
    }
}

void AuthProxyHandler::register_active_call(const std::string& request_id, grpc::ClientCallContext* ctx) {
    if (request_id.empty() || !ctx) {
        return;
    }
    std::lock_guard<std::mutex> lock(active_calls_mutex_);
    active_calls_[request_id] = ctx;
}

void AuthProxyHandler::unregister_active_call(const std::string& request_id) {
    if (request_id.empty()) {
        return;
    }
    std::lock_guard<std::mutex> lock(active_calls_mutex_);
    active_calls_.erase(request_id);
}

bool AuthProxyHandler::cancel_request(const std::string& request_id) {
    if (request_id.empty()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(active_calls_mutex_);
    auto it = active_calls_.find(request_id);
    if (it != active_calls_.end() && it->second != nullptr) {
        it->second->cancel();
        return true;
    }
    return false;
}

void AuthProxyHandler::register_routes(Router& router) {
    router.post("/api/v1/auth/login",
                [this](const httplib::Request& req, httplib::Response& res) { handle_login(req, res); });

    router.post("/api/v1/auth/refresh",
                [this](const httplib::Request& req, httplib::Response& res) { handle_refresh(req, res); });

    router.post_authenticated("/api/v1/auth/revoke",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_revoke(req, res, ctx); });

    router.get_authenticated("/api/v1/users/me",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_get_me(req, res, ctx); });

    router.put_authenticated("/api/v1/users/me",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_update_me(req, res, ctx); });

    router.get_authenticated("/api/v1/users/directory",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_list_user_directory(req, res, ctx); });

    router.get_authenticated("/api/v1/users/:user_id",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_get_user_by_id(req, res, ctx); });

    router.post_authenticated("/api/v1/devices",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_register_device(req, res, ctx); });

    router.get_authenticated(
        "/api/v1/users/:user_id/devices/crypto-directory",
        [this](const httplib::Request& req, httplib::Response& res, const AuthenticatedContext& ctx) {
            handle_get_device_crypto_directory(req, res, ctx);
        });

    router.get_authenticated("/api/v1/devices/:device_id/crypto-identity",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_get_crypto_identity(req, res, ctx); });

    router.post_authenticated("/api/v1/devices/:device_id/prekeys",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_update_crypto_prekeys(req, res, ctx); });

    router.get_authenticated("/api/v1/devices/:device_id/prekeys/inventory",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_get_prekey_inventory(req, res, ctx); });

    router.post_authenticated("/api/v1/devices/:device_id/prekeys/claim",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_claim_device_prekey(req, res, ctx); });

    router.post_authenticated("/api/v1/auth/mfa/enroll", [this](const httplib::Request& req, httplib::Response& res,
                                                                const AuthenticatedContext& ctx) {
        handle_initiate_mfa_enrollment(req, res, ctx);
    });

    router.post_authenticated("/api/v1/auth/mfa/confirm", [this](const httplib::Request& req, httplib::Response& res,
                                                                 const AuthenticatedContext& ctx) {
        handle_confirm_mfa_enrollment(req, res, ctx);
    });

    router.post_authenticated("/api/v1/auth/mfa/verify",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_verify_mfa_challenge(req, res, ctx); });

    router.post_authenticated("/api/v1/auth/mfa/challenge",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_verify_mfa_challenge(req, res, ctx); });

    router.post_authenticated("/api/v1/auth/mfa/disable",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_disable_mfa(req, res, ctx); });

    router.get_authenticated("/api/v1/devices",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_list_devices(req, res, ctx); });

    router.get_authenticated("/api/v1/devices/:device_id",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_get_device(req, res, ctx); });

    router.post_authenticated("/api/v1/devices/pairing", [this](const httplib::Request& req, httplib::Response& res,
                                                                const AuthenticatedContext& ctx) {
        handle_initiate_device_pairing(req, res, ctx);
    });

    router.post_authenticated("/api/v1/devices/pair", [this](const httplib::Request& req, httplib::Response& res,
                                                             const AuthenticatedContext& ctx) {
        handle_initiate_device_pairing(req, res, ctx);
    });

    router.post_authenticated("/api/v1/devices/:device_id/authorize",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_authorize_device(req, res, ctx); });

    router.del_authenticated("/api/v1/devices/:device_id",
                             [this](const httplib::Request& req, httplib::Response& res,
                                    const AuthenticatedContext& ctx) { handle_revoke_device(req, res, ctx); });

    router.post_authenticated("/api/v1/devices/:device_id/revoke",
                              [this](const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) { handle_revoke_device(req, res, ctx); });
}

std::string AuthProxyHandler::extract_request_id(const httplib::Request& req) {
    if (const auto* rc = RequestContext::current()) {
        if (!rc->request_id().empty()) {
            return rc->request_id();
        }
    }
    if (req.has_header("X-Request-ID")) {
        return req.get_header_value("X-Request-ID");
    }
    return "";
}

void AuthProxyHandler::handle_login(const httplib::Request& req, httplib::Response& res) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Request body must be a JSON object", request_id);
        return;
    }

    std::string identifier;
    if (body.contains("identifier") && body["identifier"].is_string()) {
        identifier = body["identifier"].get<std::string>();
    } else if (body.contains("credential_identifier") && body["credential_identifier"].is_string()) {
        identifier = body["credential_identifier"].get<std::string>();
    }

    std::string credential;
    if (body.contains("credential") && body["credential"].is_string()) {
        credential = body["credential"].get<std::string>();
    } else if (body.contains("password") && body["password"].is_string()) {
        credential = body["password"].get<std::string>();
    }

    if (identifier.empty() || credential.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing identifier or credential", request_id);
        return;
    }

    securecloud::auth::v1::AuthenticateRequest auth_req;
    auth_req.set_credential_identifier(identifier);
    auth_req.set_password(credential);

    if (body.contains("device_id") && body["device_id"].is_string()) {
        auth_req.set_device_id(body["device_id"].get<std::string>());
    }

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &auth_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->authenticate(auth_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {{"session_id", val.session_id()},
                               {"access_token", val.access_token()},
                               {"refresh_token", val.refresh_token()},
                               {"authentication_level", static_cast<int>(val.authentication_level())},
                               {"expires_at_epoch_ms", val.expires_at_epoch_ms()},
                               {"user_id", val.user_id()},
                               {"mfa_required", val.mfa_required()}};

    if (!val.device_id().empty()) {
        res_json["device_id"] = val.device_id();
    }
    if (!val.mfa_challenge_id().empty()) {
        res_json["mfa_challenge_id"] = val.mfa_challenge_id();
    }

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_refresh(const httplib::Request& req, httplib::Response& res) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object() || !body.contains("refresh_token") || !body["refresh_token"].is_string() ||
        body["refresh_token"].get<std::string>().empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing or empty refresh_token", request_id);
        return;
    }

    securecloud::auth::v1::RefreshSessionRequest refresh_req;
    refresh_req.set_refresh_token(body["refresh_token"].get<std::string>());

    if (body.contains("device_id") && body["device_id"].is_string()) {
        refresh_req.set_device_id(body["device_id"].get<std::string>());
    }

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &refresh_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->refresh_session(refresh_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {{"session_id", val.session_id()},
                               {"access_token", val.access_token()},
                               {"refresh_token", val.new_refresh_token()},
                               {"expires_at_epoch_ms", val.expires_at_epoch_ms()}};

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_revoke(const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    std::string session_id = ctx.session_id();
    std::string reason = "User logout";

    if (!req.body.empty()) {
        try {
            auto body = nlohmann::json::parse(req.body);
            if (body.is_object()) {
                if (body.contains("session_id") && body["session_id"].is_string() &&
                    !body["session_id"].get<std::string>().empty()) {
                    session_id = body["session_id"].get<std::string>();
                }
                if (body.contains("reason") && body["reason"].is_string()) {
                    reason = body["reason"].get<std::string>();
                }
            }
        } catch (const nlohmann::json::exception&) {
            ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
            return;
        }
    }

    if (session_id.empty() && req.has_header("x-session-id")) {
        session_id = req.get_header_value("x-session-id");
    }

    if (session_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing session_id to revoke", request_id);
        return;
    }

    securecloud::auth::v1::RevokeSessionRequest revoke_req;
    revoke_req.set_session_id(session_id);
    revoke_req.set_reason(reason);

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &revoke_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->revoke_session(revoke_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    nlohmann::json res_json = {{"revoked", rpc_res.value().revoked()}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_get_me(const httplib::Request& req, httplib::Response& res,
                                     const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    const std::string& user_id = ctx.user_id();
    if (user_id.empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    securecloud::auth::v1::GetUserRequest user_req;
    user_req.set_user_id(user_id);

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::SAFE_READONLY,
                                          [this, &user_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->get_user(user_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& user = rpc_res.value().user();
    const std::string effective_display =
        user.display_name().empty() ? user.credential_identifier() : user.display_name();
    const std::string effective_handle =
        user.public_handle().empty() ? user.credential_identifier() : user.public_handle();
    nlohmann::json res_json = {{"user",
                                {{"user_id", user.user_id()},
                                 {"credential_identifier", user.credential_identifier()},
                                 {"account_status", static_cast<int>(user.account_status())},
                                 {"created_at_epoch_ms", user.created_at_epoch_ms()},
                                 {"updated_at_epoch_ms", user.updated_at_epoch_ms()},
                                 {"display_name", effective_display},
                                 {"public_handle", user.public_handle()},
                                 {"handle", effective_handle},
                                 {"bio_status", user.bio_status()},
                                 {"avatar_file_id", user.avatar_file_id()},
                                 {"avatar_sha256", user.avatar_sha256()},
                                 {"allow_handle_discovery", user.allow_handle_discovery()},
                                 {"profile_version", user.profile_version()}}}};

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_update_me(const httplib::Request& req, httplib::Response& res,
                                        const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    const std::string& user_id = ctx.user_id();
    if (user_id.empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }
    if (!body.is_object()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Request body must be a JSON object", request_id);
        return;
    }

    securecloud::auth::v1::UpdateUserProfileRequest update_req;
    update_req.set_user_id(user_id);
    if (body.contains("display_name") && body["display_name"].is_string()) {
        update_req.set_display_name(body["display_name"].get<std::string>());
    }
    if (body.contains("public_handle") && body["public_handle"].is_string()) {
        update_req.set_public_handle(body["public_handle"].get<std::string>());
    } else if (body.contains("handle") && body["handle"].is_string()) {
        update_req.set_public_handle(body["handle"].get<std::string>());
    }
    if (body.contains("bio_status") && body["bio_status"].is_string()) {
        update_req.set_bio_status(body["bio_status"].get<std::string>());
    }
    if (body.contains("avatar_file_id") && body["avatar_file_id"].is_string()) {
        update_req.set_avatar_file_id(body["avatar_file_id"].get<std::string>());
    }
    if (body.contains("avatar_sha256") && body["avatar_sha256"].is_string()) {
        update_req.set_avatar_sha256(body["avatar_sha256"].get<std::string>());
    }
    update_req.set_allow_handle_discovery(body.value("allow_handle_discovery", true));
    if (body.contains("expected_version") && body["expected_version"].is_number_unsigned()) {
        update_req.set_expected_version(body["expected_version"].get<uint64_t>());
    }

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &update_req, &request_id, &ctx](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              call_ctx.add_metadata("x-user-id", ctx.user_id());
                                              if (!ctx.device_id().empty()) {
                                                  call_ctx.add_metadata("x-device-id", ctx.device_id());
                                              }
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->update_user_profile(update_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& user = rpc_res.value().user();
    const std::string effective_display =
        user.display_name().empty() ? user.credential_identifier() : user.display_name();
    const std::string effective_handle =
        user.public_handle().empty() ? user.credential_identifier() : user.public_handle();
    nlohmann::json res_json = {{"user",
                                {{"user_id", user.user_id()},
                                 {"credential_identifier", user.credential_identifier()},
                                 {"account_status", static_cast<int>(user.account_status())},
                                 {"created_at_epoch_ms", user.created_at_epoch_ms()},
                                 {"updated_at_epoch_ms", user.updated_at_epoch_ms()},
                                 {"display_name", effective_display},
                                 {"public_handle", user.public_handle()},
                                 {"handle", effective_handle},
                                 {"bio_status", user.bio_status()},
                                 {"avatar_file_id", user.avatar_file_id()},
                                 {"avatar_sha256", user.avatar_sha256()},
                                 {"allow_handle_discovery", user.allow_handle_discovery()},
                                 {"profile_version", user.profile_version()}}}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_list_user_directory(const httplib::Request& req, httplib::Response& res,
                                                  const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    securecloud::auth::v1::ListUserDirectoryRequest dir_req;
    if (req.has_param("q")) {
        dir_req.set_query(req.get_param_value("q"));
    }
    int32_t limit = 20;
    if (req.has_param("limit")) {
        try {
            limit = std::stoi(req.get_param_value("limit"));
        } catch (...) {
            limit = 20;
        }
    }
    dir_req.set_limit(limit);

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::SAFE_READONLY,
                                          [this, &dir_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->list_user_directory(dir_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    nlohmann::json users_arr = nlohmann::json::array();
    for (const auto& user : rpc_res.value().users()) {
        const std::string effective_display =
            user.display_name().empty() ? user.credential_identifier() : user.display_name();
        const std::string effective_handle =
            user.public_handle().empty() ? user.credential_identifier() : user.public_handle();
        users_arr.push_back({{"user_id", user.user_id()},
                             {"credential_identifier", user.credential_identifier()},
                             {"display_name", effective_display},
                             {"public_handle", user.public_handle()},
                             {"handle", effective_handle},
                             {"bio_status", user.bio_status()},
                             {"avatar_file_id", user.avatar_file_id()},
                             {"avatar_sha256", user.avatar_sha256()},
                             {"allow_handle_discovery", user.allow_handle_discovery()},
                             {"updated_at_epoch_ms", user.updated_at_epoch_ms()}});
    }

    nlohmann::json res_json = {{"users", std::move(users_arr)}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_get_user_by_id(const httplib::Request& req, httplib::Response& res,
                                             const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    const std::string target_user_id = Router::get_path_param(req, "user_id");
    if (target_user_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing user_id path parameter", request_id);
        return;
    }

    securecloud::auth::v1::GetUserRequest user_req;
    user_req.set_user_id(target_user_id);

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::SAFE_READONLY,
                                          [this, &user_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->get_user(user_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& user = rpc_res.value().user();
    const std::string effective_display =
        user.display_name().empty() ? user.credential_identifier() : user.display_name();
    const std::string effective_handle =
        user.public_handle().empty() ? user.credential_identifier() : user.public_handle();
    nlohmann::json res_json = {{"user",
                                {{"user_id", user.user_id()},
                                 {"credential_identifier", user.credential_identifier()},
                                 {"account_status", static_cast<int>(user.account_status())},
                                 {"created_at_epoch_ms", user.created_at_epoch_ms()},
                                 {"updated_at_epoch_ms", user.updated_at_epoch_ms()},
                                 {"display_name", effective_display},
                                 {"public_handle", user.public_handle()},
                                 {"handle", effective_handle},
                                 {"bio_status", user.bio_status()},
                                 {"avatar_file_id", user.avatar_file_id()},
                                 {"avatar_sha256", user.avatar_sha256()},
                                 {"allow_handle_discovery", user.allow_handle_discovery()},
                                 {"profile_version", user.profile_version()}}}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_register_device(const httplib::Request& req, httplib::Response& res,
                                              const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Request body must be a JSON object", request_id);
        return;
    }

    securecloud::auth::v1::RegisterDeviceRequest dev_req;
    dev_req.set_user_id(ctx.user_id());

    if (body.contains("identity_key") && body["identity_key"].is_string()) {
        dev_req.set_identity_key(decode_key_bytes(body["identity_key"].get<std::string>(), 32));
    }
    if (body.contains("signed_prekey") && body["signed_prekey"].is_string()) {
        dev_req.set_signed_prekey(decode_key_bytes(body["signed_prekey"].get<std::string>(), 32));
    }
    if (body.contains("signed_prekey_signature") && body["signed_prekey_signature"].is_string()) {
        dev_req.set_signed_prekey_signature(decode_key_bytes(body["signed_prekey_signature"].get<std::string>(), 64));
    }
    if (body.contains("one_time_prekeys") && body["one_time_prekeys"].is_array()) {
        for (const auto& item : body["one_time_prekeys"]) {
            if (item.is_string()) {
                dev_req.add_one_time_prekeys(decode_key_bytes(item.get<std::string>(), 32));
            }
        }
    }

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::NON_IDEMPOTENT,
        [this, &dev_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->register_device(dev_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {{"device_id", val.device_id()},
                               {"status", static_cast<int>(val.status())},
                               {"registered_at_epoch_ms", val.registered_at_epoch_ms()}};
    if (!val.pairing_code().empty()) {
        res_json["pairing_code"] = val.pairing_code();
    }

    res.status = 201;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_get_device_crypto_directory(const httplib::Request& req, httplib::Response& res,
                                                          const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    std::string user_id = Router::get_path_param(req, "user_id");
    if (user_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing user_id path parameter", request_id);
        return;
    }

    securecloud::auth::v1::GetDeviceCryptoDirectoryRequest dir_req;
    dir_req.set_user_id(user_id);

    if (req.has_param("device_ids")) {
        std::string raw_ids = req.get_param_value("device_ids");
        size_t start = 0;
        while (start < raw_ids.size()) {
            size_t comma = raw_ids.find(',', start);
            std::string id =
                (comma == std::string::npos) ? raw_ids.substr(start) : raw_ids.substr(start, comma - start);
            if (!id.empty()) {
                dir_req.add_device_ids(id);
            }
            if (comma == std::string::npos)
                break;
            start = comma + 1;
        }
    }

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::NON_IDEMPOTENT,
        [this, &dir_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->get_device_crypto_directory(dir_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json devices_json = nlohmann::json::array();
    for (const auto& dev : val.devices()) {
        nlohmann::json record = {
            {"device_id", dev.device_id()},
            {"identity_key", encode_key_bytes_for_json(dev.identity_key())},
            {"signed_prekey", encode_key_bytes_for_json(dev.signed_prekey())},
            {"signed_prekey_signature", encode_key_bytes_for_json(dev.signed_prekey_signature())},
            {"one_time_prekey", encode_key_bytes_for_json(dev.one_time_prekey())},
            {"one_time_prekey_id", dev.one_time_prekey_id()},
            {"status", static_cast<int>(dev.status())},
            {"identity_key_fingerprint", dev.identity_key_fingerprint()},
            {"signed_prekey_created_at_epoch_ms", dev.signed_prekey_created_at_epoch_ms()},
            {"remaining_one_time_prekeys", dev.remaining_one_time_prekeys()},
        };
        devices_json.push_back(std::move(record));
    }

    nlohmann::json res_json = {{"user_id", user_id}, {"devices", std::move(devices_json)}};

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_get_crypto_identity(const httplib::Request& req, httplib::Response& res,
                                                  const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    std::string device_id = Router::get_path_param(req, "device_id");
    if (device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id path parameter", request_id);
        return;
    }

    securecloud::auth::v1::GetCryptoIdentityRequest ident_req;
    ident_req.set_device_id(device_id);

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::SAFE_READONLY,
        [this, &ident_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->get_crypto_identity(ident_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {
        {"device_id", val.device_id()},
        {"user_id", val.user_id()},
        {"identity_key", encode_key_bytes_for_json(val.identity_key())},
        {"signed_prekey", encode_key_bytes_for_json(val.signed_prekey())},
        {"signed_prekey_signature", encode_key_bytes_for_json(val.signed_prekey_signature())},
        {"status", static_cast<int>(val.status())},
        {"identity_key_fingerprint", val.identity_key_fingerprint()},
        {"signed_prekey_created_at_epoch_ms", val.signed_prekey_created_at_epoch_ms()},
    };

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_update_crypto_prekeys(const httplib::Request& req, httplib::Response& res,
                                                    const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    std::string device_id = Router::get_path_param(req, "device_id");
    if (device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id path parameter", request_id);
        return;
    }

    if (!ctx.device_id().empty() && ctx.device_id() != device_id) {
        ErrorMapper::write_error(res, 403, "DEVICE_MISMATCH",
                                 "Caller device does not match target device for prekey update", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Request body must be a JSON object", request_id);
        return;
    }

    securecloud::auth::v1::UpdateCryptoPrekeysRequest upd_req;
    upd_req.set_device_id(device_id);

    if (body.contains("signed_prekey") && body["signed_prekey"].is_string()) {
        upd_req.set_signed_prekey(decode_key_bytes(body["signed_prekey"].get<std::string>(), 32));
    }
    if (body.contains("signed_prekey_signature") && body["signed_prekey_signature"].is_string()) {
        upd_req.set_signed_prekey_signature(decode_key_bytes(body["signed_prekey_signature"].get<std::string>(), 64));
    }
    if (body.contains("one_time_prekeys") && body["one_time_prekeys"].is_array()) {
        for (const auto& item : body["one_time_prekeys"]) {
            if (item.is_string()) {
                upd_req.add_one_time_prekeys(decode_key_bytes(item.get<std::string>(), 32));
            }
        }
    }

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::NON_IDEMPOTENT,
        [this, &upd_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->update_crypto_prekeys(upd_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {
        {"device_id", device_id},
        {"active_one_time_prekey_count", val.active_one_time_prekey_count()},
        {"updated_at_epoch_ms", val.updated_at_epoch_ms()},
    };

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_get_prekey_inventory(const httplib::Request& req, httplib::Response& res,
                                                   const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    std::string device_id = Router::get_path_param(req, "device_id");
    if (device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id path parameter", request_id);
        return;
    }

    if (!ctx.device_id().empty() && ctx.device_id() != device_id) {
        ErrorMapper::write_error(res, 403, "DEVICE_MISMATCH",
                                 "Caller device does not match target device for prekey inventory inspection",
                                 request_id);
        return;
    }

    securecloud::auth::v1::GetPrekeyInventoryStatusRequest inv_req;
    inv_req.set_device_id(device_id);

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::SAFE_READONLY,
        [this, &inv_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->get_prekey_inventory_status(inv_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {
        {"device_id", val.device_id()},
        {"active_one_time_prekeys", val.active_one_time_prekeys()},
        {"claimed_one_time_prekeys", val.claimed_one_time_prekeys()},
        {"low_inventory_threshold", val.low_inventory_threshold()},
        {"is_low_inventory", val.is_low_inventory()},
        {"is_exhausted", val.is_exhausted()},
        {"signed_prekey_created_at_epoch_ms", val.signed_prekey_created_at_epoch_ms()},
        {"signed_prekey_age_seconds", val.signed_prekey_age_seconds()},
        {"signed_prekey_needs_rotation", val.signed_prekey_needs_rotation()},
    };

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_claim_device_prekey(const httplib::Request& req, httplib::Response& res,
                                                  const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    std::string device_id = Router::get_path_param(req, "device_id");
    if (device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id path parameter", request_id);
        return;
    }

    securecloud::auth::v1::ClaimPrekeyBundleRequest claim_req;
    claim_req.set_device_id(device_id);

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::NON_IDEMPOTENT,
        [this, &claim_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->claim_prekey_bundle(claim_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    std::string exhaustion_str = "UNSPECIFIED";
    switch (val.exhaustion_state()) {
    case securecloud::auth::v1::PREKEY_EXHAUSTION_STATE_HEALTHY:
        exhaustion_str = "HEALTHY";
        break;
    case securecloud::auth::v1::PREKEY_EXHAUSTION_STATE_LOW:
        exhaustion_str = "LOW";
        break;
    case securecloud::auth::v1::PREKEY_EXHAUSTION_STATE_EXHAUSTED:
        exhaustion_str = "EXHAUSTED";
        break;
    default:
        break;
    }

    nlohmann::json bundle_json = {
        {"device_id", val.bundle().device_id()},
        {"identity_key", encode_key_bytes_for_json(val.bundle().identity_key())},
        {"identity_key_fingerprint", val.bundle().identity_key_fingerprint()},
        {"signed_prekey", encode_key_bytes_for_json(val.bundle().signed_prekey())},
        {"signed_prekey_signature", encode_key_bytes_for_json(val.bundle().signed_prekey_signature())},
        {"signed_prekey_created_at_epoch_ms", val.bundle().signed_prekey_created_at_epoch_ms()},
        {"status", "Active"},
    };

    if (!val.bundle().one_time_prekey().empty()) {
        bundle_json["one_time_prekey"] = encode_key_bytes_for_json(val.bundle().one_time_prekey());
    }
    if (!val.bundle().one_time_prekey_id().empty()) {
        bundle_json["one_time_prekey_id"] = val.bundle().one_time_prekey_id();
    }

    nlohmann::json res_json = {
        {"bundle", std::move(bundle_json)},
        {"exhaustion_state", exhaustion_str},
    };

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_initiate_mfa_enrollment(const httplib::Request& req, httplib::Response& res,
                                                      const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    securecloud::auth::v1::InitiateMfaEnrollmentRequest rpc_req;
    rpc_req.set_user_id(ctx.user_id());
    rpc_req.set_issuer("SecureCloud");

    if (!req.body.empty()) {
        try {
            auto body = nlohmann::json::parse(req.body);
            if (body.is_object()) {
                if (body.contains("issuer") && body["issuer"].is_string() &&
                    !body["issuer"].get<std::string>().empty()) {
                    rpc_req.set_issuer(body["issuer"].get<std::string>());
                }
                if (body.contains("account_name") && body["account_name"].is_string()) {
                    rpc_req.set_account_name(body["account_name"].get<std::string>());
                }
            }
        } catch (const nlohmann::json::exception&) {
            ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
            return;
        }
    }

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &rpc_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->initiate_mfa_enrollment(rpc_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {{"mfa_configuration_id", val.mfa_configuration_id()},
                               {"secret", val.secret()},
                               {"otpauth_uri", val.otpauth_uri()}};

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_confirm_mfa_enrollment(const httplib::Request& req, httplib::Response& res,
                                                     const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object() || !body.contains("code") || !body["code"].is_string() ||
        body["code"].get<std::string>().empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing or empty 'code'", request_id);
        return;
    }

    securecloud::auth::v1::ConfirmMfaEnrollmentRequest rpc_req;
    rpc_req.set_user_id(ctx.user_id());
    rpc_req.set_code(body["code"].get<std::string>());

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &rpc_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->confirm_mfa_enrollment(rpc_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    std::vector<std::string> recovery_codes;
    recovery_codes.reserve(static_cast<size_t>(val.recovery_codes_size()));
    for (int i = 0; i < val.recovery_codes_size(); ++i) {
        recovery_codes.push_back(val.recovery_codes(i));
    }

    nlohmann::json res_json = {{"success", val.success()}, {"recovery_codes", recovery_codes}};

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_verify_mfa_challenge(const httplib::Request& req, httplib::Response& res,
                                                   const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object() || !body.contains("code") || !body["code"].is_string() ||
        body["code"].get<std::string>().empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing or empty 'code'", request_id);
        return;
    }

    securecloud::auth::v1::VerifyMfaChallengeRequest rpc_req;
    rpc_req.set_code(body["code"].get<std::string>());

    if (body.contains("challenge_id") && body["challenge_id"].is_string() &&
        !body["challenge_id"].get<std::string>().empty()) {
        rpc_req.set_challenge_id(body["challenge_id"].get<std::string>());
    } else if (!ctx.session_id().empty()) {
        rpc_req.set_challenge_id(ctx.session_id());
    }

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &rpc_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->verify_mfa_challenge(rpc_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    std::string auth_level_str = val.authentication_level() == securecloud::auth::v1::AUTHENTICATION_LEVEL_MFA_VERIFIED
                                     ? "MFA_VERIFIED"
                                     : "PRIMARY";

    nlohmann::json res_json = {{"session_id", val.session_id()},
                               {"access_token", val.access_token()},
                               {"refresh_token", val.refresh_token()},
                               {"authentication_level", auth_level_str},
                               {"authentication_level_code", static_cast<int>(val.authentication_level())},
                               {"expires_at_epoch_ms", val.expires_at_epoch_ms()}};

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_disable_mfa(const httplib::Request& req, httplib::Response& res,
                                          const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    // Defense-in-depth: Ensure caller has MFA_VERIFIED assurance level
    if (!ctx.is_mfa_verified()) {
        ErrorMapper::write_error(res, 403, "MFA_REQUIRED",
                                 "Operation requires multi-factor authentication (MFA_VERIFIED)", request_id);
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);

    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object() || !body.contains("code") || !body["code"].is_string() ||
        body["code"].get<std::string>().empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing or empty 'code'", request_id);
        return;
    }

    securecloud::auth::v1::DisableMfaRequest rpc_req;
    rpc_req.set_user_id(ctx.user_id());
    rpc_req.set_code(body["code"].get<std::string>());

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &rpc_req, &request_id](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              return auth_client_->disable_mfa(rpc_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {{"success", val.success()}};

    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_list_devices(const httplib::Request& req, httplib::Response& res,
                                           const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);
    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    bool include_revoked = false;
    if (req.has_param("include_revoked")) {
        const std::string param_val = req.get_param_value("include_revoked");
        include_revoked = (param_val == "true" || param_val == "1");
    }

    securecloud::auth::v1::ListUserDevicesRequest rpc_req;
    rpc_req.set_user_id(ctx.user_id());
    rpc_req.set_include_revoked(include_revoked);

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::SAFE_READONLY,
        [this, &rpc_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->list_user_devices(rpc_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json devices_json = nlohmann::json::array();
    for (const auto& dev : val.devices()) {
        devices_json.push_back({{"device_id", dev.device_id()},
                                {"user_id", dev.user_id()},
                                {"device_status", securecloud::auth::v1::DeviceStatus_Name(dev.device_status())},
                                {"registered_at_epoch_ms", dev.registered_at_epoch_ms()},
                                {"revoked_at_epoch_ms", dev.revoked_at_epoch_ms()},
                                {"revocation_reason", dev.revocation_reason()},
                                {"last_authenticated_at_epoch_ms", dev.last_authenticated_at_epoch_ms()}});
    }

    nlohmann::json res_json = {{"devices", std::move(devices_json)}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_get_device(const httplib::Request& req, httplib::Response& res,
                                         const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);
    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    std::string device_id = Router::get_path_param(req, "device_id");
    if (device_id.empty() && req.path_params.contains("device_id")) {
        device_id = req.path_params.at("device_id");
    }
    if (device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id path parameter", request_id);
        return;
    }

    securecloud::auth::v1::GetDeviceRequest rpc_req;
    rpc_req.set_device_id(device_id);

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::SAFE_READONLY,
        [this, &rpc_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->get_device(rpc_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    const auto& dev = rpc_res.value().device();
    if (!dev.user_id().empty() && dev.user_id() != ctx.user_id()) {
        ErrorMapper::write_error(res, 403, "PERMISSION_DENIED", "Caller not authorized to view device", request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    nlohmann::json dev_obj = {{"device_id", dev.device_id()},
                              {"user_id", dev.user_id()},
                              {"device_status", securecloud::auth::v1::DeviceStatus_Name(dev.device_status())},
                              {"registered_at_epoch_ms", dev.registered_at_epoch_ms()},
                              {"revoked_at_epoch_ms", dev.revoked_at_epoch_ms()},
                              {"revocation_reason", dev.revocation_reason()},
                              {"last_authenticated_at_epoch_ms", dev.last_authenticated_at_epoch_ms()}};

    nlohmann::json res_json = {{"device", std::move(dev_obj)}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_initiate_device_pairing(const httplib::Request& req, httplib::Response& res,
                                                      const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);
    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    std::string target_device_id = ctx.device_id();
    if (!req.body.empty()) {
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
            if (body.is_object() && body.contains("device_id") && body["device_id"].is_string()) {
                target_device_id = body["device_id"].get<std::string>();
            }
        } catch (const nlohmann::json::exception&) {
            ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
            return;
        }
    }

    if (target_device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id for pairing", request_id);
        return;
    }

    securecloud::auth::v1::InitiateDevicePairingRequest rpc_req;
    rpc_req.set_user_id(ctx.user_id());
    rpc_req.set_device_id(target_device_id);

    auto rpc_res = retry_policy_->execute(
        *deadline_manager_, start_tp, effective_deadline, service_timeout, OperationIdempotency::NON_IDEMPOTENT,
        [this, &rpc_req, &request_id, &ctx](std::chrono::milliseconds budget) {
            grpc::ClientCallContext call_ctx(request_id, budget);
            call_ctx.add_metadata("x-correlation-id", request_id);
            ActiveCallGuard guard(*this, request_id, call_ctx);
            call_ctx.add_metadata("x-user-id", ctx.user_id());
            if (!ctx.device_id().empty()) {
                call_ctx.add_metadata("x-device-id", ctx.device_id());
            }
            call_ctx.add_metadata("x-auth-level", ctx.is_mfa_verified() ? "mfa_verified" : "primary");
            return auth_client_->initiate_device_pairing(rpc_req, call_ctx);
        });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {{"pairing_code", val.pairing_code()},
                               {"expires_at_epoch_ms", val.expires_at_epoch_ms()}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_authorize_device(const httplib::Request& req, httplib::Response& res,
                                               const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);
    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    if (!ctx.is_mfa_verified()) {
        ErrorMapper::write_error(res, 403, "MFA_REQUIRED", "MFA verification required to authorize device pairing",
                                 request_id);
        return;
    }

    std::string device_id = Router::get_path_param(req, "device_id");
    if (device_id.empty() && req.path_params.contains("device_id")) {
        device_id = req.path_params.at("device_id");
    }

    if (req.body.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing request body", request_id);
        return;
    }

    nlohmann::json body;
    try {
        body = nlohmann::json::parse(req.body);
    } catch (const nlohmann::json::exception&) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
        return;
    }

    if (!body.is_object()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Request body must be a JSON object", request_id);
        return;
    }

    if (device_id.empty() && body.contains("device_id") && body["device_id"].is_string()) {
        device_id = body["device_id"].get<std::string>();
    }

    if (device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id", request_id);
        return;
    }

    if (!body.contains("pairing_code") || !body["pairing_code"].is_string() ||
        body["pairing_code"].get<std::string>().empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing or empty pairing_code", request_id);
        return;
    }

    securecloud::auth::v1::AuthorizeDeviceRequest rpc_req;
    rpc_req.set_user_id(ctx.user_id());
    rpc_req.set_device_id(device_id);
    rpc_req.set_pairing_code(body["pairing_code"].get<std::string>());

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &rpc_req, &request_id, &ctx](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              call_ctx.add_metadata("x-user-id", ctx.user_id());
                                              if (!ctx.device_id().empty()) {
                                                  call_ctx.add_metadata("x-device-id", ctx.device_id());
                                              }
                                              call_ctx.add_metadata("x-auth-level", "mfa_verified");
                                              return auth_client_->authorize_device(rpc_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {{"authorized", val.authorized()},
                               {"status", securecloud::auth::v1::DeviceStatus_Name(val.status())},
                               {"authorized_at_epoch_ms", val.authorized_at_epoch_ms()}};
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

void AuthProxyHandler::handle_revoke_device(const httplib::Request& req, httplib::Response& res,
                                            const AuthenticatedContext& ctx) {
    const auto start_tp = deadline_manager_->now();
    const std::string request_id = extract_request_id(req);

    auto bulkhead_lease = bulkhead_manager_->acquire(WorkloadCategory::Auth);
    if (!bulkhead_lease) {
        BulkheadManager::write_rejection(res, request_id);
        return;
    }

    if (circuit_breaker_ && !circuit_breaker_->allow_request()) {
        CircuitBreaker::write_rejection(res, request_id, circuit_breaker_->remaining_recovery_time_sec());
        return;
    }

    const auto service_timeout = std::chrono::milliseconds(deadline_manager_->config().auth_timeout_ms);
    const auto effective_deadline = deadline_manager_->compute_effective_deadline(req, service_timeout);
    if (!deadline_manager_->has_sufficient_budget(start_tp, effective_deadline)) {
        ErrorMapper::write_error(res, 504, "GATEWAY_TIMEOUT", "Request deadline exceeded before dispatch", request_id);
        return;
    }

    if (ctx.user_id().empty()) {
        ErrorMapper::write_error(res, 401, "UNAUTHORIZED", "Unauthenticated context", request_id);
        return;
    }

    if (!ctx.is_mfa_verified()) {
        ErrorMapper::write_error(res, 403, "MFA_REQUIRED", "MFA verification required to revoke device", request_id);
        return;
    }

    std::string device_id = Router::get_path_param(req, "device_id");
    if (device_id.empty() && req.path_params.contains("device_id")) {
        device_id = req.path_params.at("device_id");
    }

    std::string reason = "User requested revocation";
    if (!req.body.empty()) {
        try {
            auto body = nlohmann::json::parse(req.body);
            if (body.is_object()) {
                if (device_id.empty() && body.contains("device_id") && body["device_id"].is_string()) {
                    device_id = body["device_id"].get<std::string>();
                }
                if (body.contains("reason") && body["reason"].is_string()) {
                    reason = body["reason"].get<std::string>();
                }
            }
        } catch (const nlohmann::json::exception&) {
            ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Malformed JSON request body", request_id);
            return;
        }
    }

    if (device_id.empty()) {
        ErrorMapper::write_error(res, 400, "BAD_REQUEST", "Missing device_id", request_id);
        return;
    }

    securecloud::auth::v1::RevokeDeviceRequest rpc_req;
    rpc_req.set_device_id(device_id);
    rpc_req.set_user_id(ctx.user_id());
    rpc_req.set_reason(reason);

    auto rpc_res = retry_policy_->execute(*deadline_manager_, start_tp, effective_deadline, service_timeout,
                                          OperationIdempotency::NON_IDEMPOTENT,
                                          [this, &rpc_req, &request_id, &ctx](std::chrono::milliseconds budget) {
                                              grpc::ClientCallContext call_ctx(request_id, budget);
                                              call_ctx.add_metadata("x-correlation-id", request_id);
                                              ActiveCallGuard guard(*this, request_id, call_ctx);
                                              call_ctx.add_metadata("x-user-id", ctx.user_id());
                                              if (!ctx.device_id().empty()) {
                                                  call_ctx.add_metadata("x-device-id", ctx.device_id());
                                              }
                                              call_ctx.add_metadata("x-auth-level", "mfa_verified");
                                              return auth_client_->revoke_device(rpc_req, call_ctx);
                                          });

    if (!rpc_res) {
        if (circuit_breaker_) {
            circuit_breaker_->record_status(rpc_res.error().grpc_code);
        }
        const auto& err = rpc_res.error();
        int http_status = ErrorMapper::grpc_to_http_status(err.grpc_code);
        std::string error_code(ErrorMapper::grpc_to_error_code(err.grpc_code));
        ErrorMapper::write_error(res, http_status, error_code, err.message, request_id);
        return;
    }

    if (circuit_breaker_) {
        circuit_breaker_->record_success();
    }

    const auto& val = rpc_res.value();
    nlohmann::json res_json = {
        {"revoked", val.revoked()},
        {"success", val.revoked()},
        {"revoked_at_epoch_ms", val.revoked_at_epoch_ms()},
    };
    res.status = 200;
    res.set_content(res_json.dump(), k_content_type_json);
}

} // namespace securecloud::gateway::http
