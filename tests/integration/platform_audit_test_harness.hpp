#pragma once

#include "audit_config.hpp"
#include "domain/audit_event.hpp"
#include "domain/enums.hpp"
#include "domain/event_id.hpp"
#include "ingestion/audit_ingestion_pipeline.hpp"
#include "ingestion/deduplication_cache.hpp"
#include "query/audit_page_cursor.hpp"
#include "query/audit_query_application_service.hpp"
#include "query/audit_query_types.hpp"
#include "repository/audit_event_repository_interface.hpp"
#include "securecloud/audit/v1/audit.grpc.pb.h"
#include "securecloud/security/mtls_config.hpp"
#include "security/internal_security_event_recorder.hpp"
#include "service/audit_ingestion_service.hpp"
#include "service/audit_query_service_impl.hpp"
#include "service/audit_service_impl.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <grpcpp/grpcpp.h>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace securecloud::audit::platform_test {

inline std::filesystem::path find_pki_root() {
#ifdef SECURECLOUD_DEV_PKI_DIR
    std::filesystem::path defined_path(SECURECLOUD_DEV_PKI_DIR);
    if (std::filesystem::exists(defined_path / "ca" / "ca.crt")) {
        return defined_path;
    }
#endif
    auto curr = std::filesystem::current_path();
    while (!curr.empty() && curr != curr.root_path()) {
        if (std::filesystem::exists(curr / "deploy" / "dev-pki" / "ca" / "ca.crt")) {
            return curr / "deploy" / "dev-pki";
        }
        curr = curr.parent_path();
    }
    return "deploy/dev-pki";
}

/// Thread-safe in-memory IAuditEventRepository faithfully emulating ClickHouse MergeTree
/// ordering, keyset cursor pagination, duplicate inspection, and fault injection.
class InMemoryAuditEventRepository final : public repository::IAuditEventRepository {
  public:
    bool insert_batch(const std::vector<domain::AuditEvent>& events) override {
        return insert_batch_classified(events).status == repository::RepositoryWriteStatus::Committed;
    }

    repository::RepositoryBatchWriteResult
    insert_batch_classified(const std::vector<domain::AuditEvent>& events) override {
        const auto delay_ms = write_delay_ms_.load(std::memory_order_relaxed);
        if (delay_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        }

        const auto mode = write_mode_.load(std::memory_order_acquire);
        if (mode == repository::RepositoryWriteStatus::DeterministicFailure) {
            failed_writes_.fetch_add(1, std::memory_order_relaxed);
            return repository::RepositoryBatchWriteResult{.status =
                                                              repository::RepositoryWriteStatus::DeterministicFailure,
                                                          .error_code = "CH_UNAVAILABLE",
                                                          .sanitized_reason = "Simulated ClickHouse outage"};
        }
        if (mode == repository::RepositoryWriteStatus::AmbiguousOutcome) {
            failed_writes_.fetch_add(1, std::memory_order_relaxed);
            return repository::RepositoryBatchWriteResult{.status = repository::RepositoryWriteStatus::AmbiguousOutcome,
                                                          .error_code = "CH_AMBIGUOUS_TIMEOUT",
                                                          .sanitized_reason = "Simulated ClickHouse socket timeout"};
        }

        const auto now = std::chrono::system_clock::now();
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto ev : events) {
            if (!ev.received_at.has_value()) {
                ev.received_at = now;
            }
            events_.push_back(std::move(ev));
        }
        committed_batches_.fetch_add(1, std::memory_order_relaxed);
        return repository::RepositoryBatchWriteResult{
            .status = repository::RepositoryWriteStatus::Committed, .error_code = "", .sanitized_reason = ""};
    }

    std::vector<domain::AuditEvent> query_by_time_range(std::chrono::system_clock::time_point start,
                                                        std::chrono::system_clock::time_point end,
                                                        uint32_t limit) override {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<domain::AuditEvent> result;
        for (const auto& ev : events_) {
            if (ev.occurred_at >= start && ev.occurred_at <= end) {
                result.push_back(ev);
                if (result.size() >= limit) {
                    break;
                }
            }
        }
        return result;
    }

    std::vector<domain::AuditEvent> query_by_producer(const std::string& producer_service,
                                                      std::chrono::system_clock::time_point start,
                                                      std::chrono::system_clock::time_point end,
                                                      uint32_t limit) override {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<domain::AuditEvent> result;
        for (const auto& ev : events_) {
            if (domain::to_string(ev.producer_service) == producer_service && ev.occurred_at >= start &&
                ev.occurred_at <= end) {
                result.push_back(ev);
                if (result.size() >= limit) {
                    break;
                }
            }
        }
        return result;
    }

    std::vector<domain::AuditEvent> query_by_correlation_id(const std::string& correlation_id,
                                                            uint32_t limit) override {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<domain::AuditEvent> result;
        for (const auto& ev : events_) {
            if (ev.correlation_id == correlation_id) {
                result.push_back(ev);
                if (result.size() >= limit) {
                    break;
                }
            }
        }
        return result;
    }

    std::vector<domain::AuditEvent> execute_paged_query(const query::AuditQueryFilter& filter,
                                                        const std::optional<query::AuditPageCursor>& cursor,
                                                        uint32_t /*timeout_sec*/, size_t /*max_bytes*/) override {
        const auto delay_ms = query_delay_ms_.load(std::memory_order_relaxed);
        if (delay_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        }

        std::vector<domain::AuditEvent> filtered;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& ev : events_) {
                if (!matches_filter(ev, filter)) {
                    continue;
                }
                if (cursor.has_value() && !matches_cursor(ev, *cursor, filter.sort_order)) {
                    continue;
                }
                filtered.push_back(ev);
            }
        }

        auto make_key = [](const domain::AuditEvent& e) {
            const int64_t ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(e.occurred_at.time_since_epoch()).count();
            return std::make_tuple(ms, std::string(domain::to_string(e.producer_service)), e.event_type,
                                   e.event_id.to_string());
        };

        std::sort(filtered.begin(), filtered.end(), [&](const domain::AuditEvent& a, const domain::AuditEvent& b) {
            if (filter.sort_order == query::SortOrder::Ascending) {
                return make_key(a) < make_key(b);
            }
            return make_key(a) > make_key(b);
        });

        const size_t lookahead_limit = static_cast<size_t>(filter.page_size) + 1;
        if (filtered.size() > lookahead_limit) {
            filtered.resize(lookahead_limit);
        }
        return filtered;
    }

    std::optional<domain::AuditEvent> find_by_event_id(const domain::EventId& event_id) override {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& ev : events_) {
            if (ev.event_id == event_id) {
                return ev;
            }
        }
        return std::nullopt;
    }

    std::vector<repository::DuplicateEventCount> find_duplicate_event_counts(uint32_t limit) override {
        std::lock_guard<std::mutex> lock(mutex_);
        std::unordered_map<std::string, uint64_t> counts;
        std::unordered_map<std::string, domain::EventId> ids;
        for (const auto& ev : events_) {
            const auto key = ev.event_id.to_string();
            counts[key]++;
            ids[key] = ev.event_id;
        }
        std::vector<repository::DuplicateEventCount> dups;
        for (const auto& [key, count] : counts) {
            if (count > 1) {
                dups.push_back(repository::DuplicateEventCount{.event_id = ids[key], .occurrences = count});
                if (dups.size() >= limit) {
                    break;
                }
            }
        }
        return dups;
    }

    void set_write_mode(repository::RepositoryWriteStatus mode) noexcept {
        write_mode_.store(mode, std::memory_order_release);
    }

    void set_write_delay_ms(int64_t delay_ms) noexcept { write_delay_ms_.store(delay_ms, std::memory_order_relaxed); }

    void set_query_delay_ms(int64_t delay_ms) noexcept { query_delay_ms_.store(delay_ms, std::memory_order_relaxed); }

    [[nodiscard]] size_t event_count() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return events_.size();
    }

    [[nodiscard]] std::vector<domain::AuditEvent> snapshot_events() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return events_;
    }

    [[nodiscard]] uint64_t committed_batches() const noexcept {
        return committed_batches_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] uint64_t failed_writes() const noexcept { return failed_writes_.load(std::memory_order_relaxed); }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        events_.clear();
    }

  private:
    static bool matches_filter(const domain::AuditEvent& ev, const query::AuditQueryFilter& filter) {
        if (filter.start_occurred_at.has_value() && ev.occurred_at < *filter.start_occurred_at) {
            return false;
        }
        if (filter.end_occurred_at.has_value() && ev.occurred_at > *filter.end_occurred_at) {
            return false;
        }
        if (!filter.producer_services.empty() &&
            std::find(filter.producer_services.begin(), filter.producer_services.end(), ev.producer_service) ==
                filter.producer_services.end()) {
            return false;
        }
        if (!filter.event_types.empty() && std::find(filter.event_types.begin(), filter.event_types.end(),
                                                     ev.event_type) == filter.event_types.end()) {
            return false;
        }
        if (!filter.severities.empty() &&
            std::find(filter.severities.begin(), filter.severities.end(), ev.severity) == filter.severities.end()) {
            return false;
        }
        if (filter.actor_type.has_value() && ev.actor_type != *filter.actor_type) {
            return false;
        }
        if (filter.actor_id.has_value() && ev.actor_id != *filter.actor_id) {
            return false;
        }
        if (filter.target_type.has_value() && ev.target_type != *filter.target_type) {
            return false;
        }
        if (filter.target_id.has_value() && ev.target_id != *filter.target_id) {
            return false;
        }
        if (filter.correlation_id.has_value() && ev.correlation_id != *filter.correlation_id) {
            return false;
        }
        return true;
    }

    static bool matches_cursor(const domain::AuditEvent& ev, const query::AuditPageCursor& cursor,
                               query::SortOrder sort_order) {
        const int64_t ev_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(ev.occurred_at.time_since_epoch()).count();
        const auto ev_tuple = std::make_tuple(ev_ms, std::string(domain::to_string(ev.producer_service)), ev.event_type,
                                              ev.event_id.to_string());
        const auto cur_tuple = std::make_tuple(cursor.last_occurred_at_ms, cursor.last_producer_service,
                                               cursor.last_event_type, cursor.last_event_id.to_string());
        if (sort_order == query::SortOrder::Ascending) {
            return ev_tuple > cur_tuple;
        }
        return ev_tuple < cur_tuple;
    }

    mutable std::mutex mutex_;
    std::vector<domain::AuditEvent> events_;
    std::atomic<repository::RepositoryWriteStatus> write_mode_{repository::RepositoryWriteStatus::Committed};
    std::atomic<int64_t> write_delay_ms_{0};
    std::atomic<int64_t> query_delay_ms_{0};
    std::atomic<uint64_t> committed_batches_{0};
    std::atomic<uint64_t> failed_writes_{0};
};

/// Real mTLS gRPC Audit Cluster hosting AuditIngestionService + AuditQueryService
/// backed by InMemoryAuditEventRepository, BoundedDeduplicationCache, and AuditIngestionPipeline.
class PlatformAuditTestCluster {
  public:
    PlatformAuditTestCluster(std::filesystem::path pki_root, IngestionConfig ingestion_cfg = default_ingestion_config(),
                             QueryConfig query_cfg = QueryConfig{})
        : pki_root_(std::move(pki_root)), ingestion_cfg_(ingestion_cfg), query_cfg_(query_cfg) {
        repository_ = std::make_shared<InMemoryAuditEventRepository>();
        dedup_cache_ = std::make_shared<ingestion::BoundedDeduplicationCache>(
            ingestion_cfg_.dedup_cache_capacity, std::chrono::milliseconds(ingestion_cfg_.dedup_cache_ttl_ms),
            ingestion_cfg_.dedup_cache_shards);
        pipeline_ = std::make_shared<ingestion::AuditIngestionPipeline>(ingestion_cfg_, repository_, dedup_cache_);
        pipeline_->start();

        ingestion_service_ = std::make_shared<service::AuditIngestionService>(
            repository_, dedup_cache_, std::chrono::milliseconds(ingestion_cfg_.in_flight_ack_timeout_ms), pipeline_);
        security_recorder_ =
            std::make_shared<security::InternalSecurityEventRecorder>(ingestion_service_, "audit-test-01");
        audit_service_ = std::make_unique<service::AuditServiceImpl>(ingestion_service_, security_recorder_);

        query_app_service_ = std::make_shared<query::AuditQueryApplicationService>(repository_, query_cfg_);
        query_service_ = std::make_unique<service::AuditQueryServiceImpl>(query_app_service_);

        common::security::SecurityCredentialsConfig server_tls{
            .ca_cert_path = pki_root_ / "ca" / "ca.crt",
            .service_cert_path = pki_root_ / "services" / "audit" / "audit.crt",
            .service_key_path = pki_root_ / "services" / "audit" / "audit.key",
        };
        auto server_creds = common::security::MtlsCredentialLoader::create_server_credentials(server_tls);

        grpc::ServerBuilder builder;
        builder.AddListeningPort("127.0.0.1:0", server_creds, &bound_port_);
        builder.RegisterService(audit_service_.get());
        builder.RegisterService(query_service_.get());
        server_ = builder.BuildAndStart();
        if (!server_ || bound_port_ == 0) {
            throw std::runtime_error("Failed to start PlatformAuditTestCluster mTLS gRPC server");
        }
    }

    ~PlatformAuditTestCluster() { shutdown(); }

    void shutdown() {
        if (shutdown_called_.exchange(true)) {
            return;
        }
        if (audit_service_) {
            audit_service_->set_draining(true);
        }
        if (server_) {
            server_->Shutdown(std::chrono::system_clock::now() + std::chrono::seconds(2));
            server_->Wait();
        }
        if (pipeline_) {
            pipeline_->shutdown(std::chrono::milliseconds(3000));
        }
    }

    [[nodiscard]] int port() const noexcept { return bound_port_; }

    [[nodiscard]] std::shared_ptr<grpc::Channel> create_mtls_channel(const std::string& service_name) const {
        common::security::SecurityCredentialsConfig client_tls{
            .ca_cert_path = pki_root_ / "ca" / "ca.crt",
            .service_cert_path = pki_root_ / "services" / service_name / (service_name + ".crt"),
            .service_key_path = pki_root_ / "services" / service_name / (service_name + ".key"),
        };
        return common::security::MtlsCredentialLoader::create_mtls_channel("127.0.0.1:" + std::to_string(bound_port_),
                                                                           client_tls, "audit");
    }

    [[nodiscard]] std::shared_ptr<grpc::Channel> create_insecure_channel() const {
        return grpc::CreateChannel("127.0.0.1:" + std::to_string(bound_port_), grpc::InsecureChannelCredentials());
    }

    [[nodiscard]] std::shared_ptr<InMemoryAuditEventRepository> repository() const noexcept { return repository_; }
    [[nodiscard]] std::shared_ptr<ingestion::AuditIngestionPipeline> pipeline() const noexcept { return pipeline_; }
    [[nodiscard]] std::shared_ptr<ingestion::BoundedDeduplicationCache> dedup_cache() const noexcept {
        return dedup_cache_;
    }
    [[nodiscard]] service::AuditServiceImpl& audit_service() noexcept { return *audit_service_; }
    [[nodiscard]] std::shared_ptr<query::AuditQueryApplicationService> query_app_service() const noexcept {
        return query_app_service_;
    }
    [[nodiscard]] std::shared_ptr<security::InternalSecurityEventRecorder> security_recorder() const noexcept {
        return security_recorder_;
    }

    static IngestionConfig default_ingestion_config() {
        IngestionConfig cfg;
        cfg.workers = 4;
        cfg.max_queued_events = 2000;
        cfg.batch_size = 50;
        cfg.batch_flush_interval_ms = 25;
        cfg.in_flight_ack_timeout_ms = 5000;
        return cfg;
    }

  private:
    std::filesystem::path pki_root_;
    IngestionConfig ingestion_cfg_;
    QueryConfig query_cfg_;
    std::shared_ptr<InMemoryAuditEventRepository> repository_;
    std::shared_ptr<ingestion::BoundedDeduplicationCache> dedup_cache_;
    std::shared_ptr<ingestion::AuditIngestionPipeline> pipeline_;
    std::shared_ptr<service::AuditIngestionService> ingestion_service_;
    std::shared_ptr<security::InternalSecurityEventRecorder> security_recorder_;
    std::unique_ptr<service::AuditServiceImpl> audit_service_;
    std::shared_ptr<query::AuditQueryApplicationService> query_app_service_;
    std::unique_ptr<service::AuditQueryServiceImpl> query_service_;
    std::unique_ptr<grpc::Server> server_;
    int bound_port_{0};
    std::atomic<bool> shutdown_called_{false};
};

inline v1::AuditEventProto
make_proto_event(v1::ProducerServiceProto producer, const std::string& producer_instance, const std::string& event_type,
                 v1::SeverityProto severity, const std::string& correlation_id, const std::string& actor_id,
                 const std::string& target_id,
                 std::chrono::system_clock::time_point occurred_at = std::chrono::system_clock::now(),
                 const std::string& event_id_override = "") {
    v1::AuditEventProto proto;
    proto.set_event_id(event_id_override.empty() ? domain::EventId::generate_v7().to_string() : event_id_override);

    const auto total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(occurred_at.time_since_epoch()).count();
    proto.set_occurred_at_ms(total_ms);

    proto.set_event_type(event_type);
    proto.set_severity(severity);
    proto.set_producer_service(producer);
    proto.set_producer_instance(producer_instance);
    proto.set_actor_type(v1::ACTOR_TYPE_USER);
    proto.set_actor_id(actor_id);
    proto.set_target_type(v1::TARGET_TYPE_CONVERSATION);
    proto.set_target_id(target_id);
    proto.set_correlation_id(correlation_id);
    return proto;
}

} // namespace securecloud::audit::platform_test
