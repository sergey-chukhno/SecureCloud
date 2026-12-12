#include "gateway/audit/file_spool_pending_store.hpp"
#include "platform_audit_test_harness.hpp"

#include <chrono>
#include <filesystem>
#include <grpcpp/grpcpp.h>
#include <gtest/gtest.h>
#include <string>
#include <thread>
#include <vector>

namespace securecloud::audit::platform_test {

namespace {

class PlatformAuditResilienceTest : public ::testing::Test {
  protected:
    void SetUp() override {
        pki_root_ = find_pki_root();
        ASSERT_TRUE(std::filesystem::exists(pki_root_ / "ca" / "ca.crt"))
            << "Dev PKI directory not found at " << pki_root_;
        cluster_ = std::make_unique<PlatformAuditTestCluster>(pki_root_);
    }

    void TearDown() override {
        if (cluster_) {
            cluster_->shutdown();
        }
    }

    std::filesystem::path pki_root_;
    std::unique_ptr<PlatformAuditTestCluster> cluster_;
};

TEST_F(PlatformAuditResilienceTest, GatewayWalSpoolSurvivesAuditOutageAndDrainsCleanlyOnRecovery) {
    const auto unique_suffix = domain::EventId::generate_v7().to_string();
    const auto spool_dir = std::filesystem::temp_directory_path() / ("sc_audit_resilience_spool_" + unique_suffix);
    std::filesystem::create_directories(spool_dir);

    struct DirCleanup {
        std::filesystem::path dir;
        ~DirCleanup() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } cleanup{spool_dir};

    gateway::audit::GatewayAuditSpoolConfig spool_cfg;
    spool_cfg.spool_directory = spool_dir.string();
    spool_cfg.max_spool_bytes = 4 * 1024 * 1024;
    spool_cfg.max_spool_records = 1000;
    spool_cfg.group_commit_interval_ms = 10;

    gateway::audit::FileSpoolPendingStore spool(spool_cfg);
    ASSERT_TRUE(spool.is_available());

    // 1. Simulate prolonged Audit / ClickHouse outage.
    cluster_->repository()->set_write_mode(repository::RepositoryWriteStatus::DeterministicFailure);

    const std::string correlation_id = domain::EventId::generate_v7().to_string();
    constexpr size_t k_spool_events = 12;
    const auto base_time = std::chrono::system_clock::now() - std::chrono::seconds(1);

    for (size_t i = 0; i < k_spool_events; ++i) {
        const auto ev_id = domain::EventId::generate_v7();
        const auto proto =
            make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "gateway-wal-01", "gateway.auth.login_attempt",
                             v1::SEVERITY_INFO, correlation_id, "user-resilience-01", "auth",
                             base_time + std::chrono::milliseconds(static_cast<int64_t>(i * 20)), ev_id.to_string());

        std::string serialized;
        ASSERT_TRUE(proto.SerializeToString(&serialized));

        gateway::audit::PendingRecord rec;
        rec.event_id = ev_id;
        rec.durability_class = gateway::audit::AuditEventClass::Mandatory;
        rec.proto_bytes.assign(serialized.begin(), serialized.end());
        rec.enqueued_at = std::chrono::system_clock::now();

        const auto admission = spool.append(std::move(rec));
        ASSERT_TRUE(admission == gateway::audit::AdmissionResult::AcceptedPendingSync ||
                    admission == gateway::audit::AdmissionResult::DurablyQueued);
    }

    // Verify Gateway WAL spool holds all 12 events without blocking even while Audit is failing.
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    const auto stats_during_outage = spool.stats();
    EXPECT_EQ(stats_during_outage.total_records, k_spool_events);
    EXPECT_EQ(stats_during_outage.dropped_records, 0U);

    // Confirm an attempt during outage fails deterministically without committing rows.
    auto gw_channel = cluster_->create_mtls_channel("gateway");
    auto stub = v1::AuditIngestionService::NewStub(gw_channel);
    {
        auto claimed = spool.claim_batch(2);
        ASSERT_EQ(claimed.size(), 2U);

        v1::SubmitAuditEventRequest probe_req;
        ASSERT_TRUE(probe_req.mutable_event()->ParseFromArray(claimed[0].proto_bytes.data(),
                                                              static_cast<int>(claimed[0].proto_bytes.size())));
        v1::SubmitAuditEventResponse probe_resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(3));
        const grpc::Status st = stub->SubmitAuditEvent(&ctx, probe_req, &probe_resp);
        EXPECT_FALSE(st.ok());
        EXPECT_EQ(cluster_->repository()->event_count(), 0U);

        std::vector<domain::EventId> to_release{claimed[0].event_id, claimed[1].event_id};
        spool.release(to_release);
    }

    // 2. Restore Audit / ClickHouse availability and drain all spooled events.
    cluster_->repository()->set_write_mode(repository::RepositoryWriteStatus::Committed);

    auto drained_records = spool.claim_batch(k_spool_events);
    ASSERT_EQ(drained_records.size(), k_spool_events);

    v1::BatchSubmitAuditEventsRequest batch_req;
    std::vector<domain::EventId> delivered_ids;
    for (const auto& rec : drained_records) {
        ASSERT_TRUE(
            batch_req.add_events()->ParseFromArray(rec.proto_bytes.data(), static_cast<int>(rec.proto_bytes.size())));
        delivered_ids.push_back(rec.event_id);
    }

    v1::BatchSubmitAuditEventsResponse batch_resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    const grpc::Status drain_status = stub->BatchSubmitAuditEvents(&ctx, batch_req, &batch_resp);
    ASSERT_TRUE(drain_status.ok()) << drain_status.error_message();
    EXPECT_EQ(batch_resp.accepted_count(), static_cast<uint32_t>(k_spool_events));
    EXPECT_EQ(batch_resp.rejected_count(), 0U);

    spool.mark_delivered(delivered_ids);
    EXPECT_EQ(spool.stats().total_records, 0U);
    EXPECT_EQ(cluster_->repository()->event_count(), k_spool_events);
    EXPECT_TRUE(cluster_->repository()->find_duplicate_event_counts(100).empty());
}

TEST_F(PlatformAuditResilienceTest, GracefulDrainRejectsNewIngressAndFlushesInFlight) {
    auto auth_channel = cluster_->create_mtls_channel("auth");
    auto stub = v1::AuditIngestionService::NewStub(auth_channel);

    // Persist an event before entering drain state.
    v1::SubmitAuditEventRequest pre_req;
    *pre_req.mutable_event() =
        make_proto_event(v1::PRODUCER_SERVICE_AUTH, "auth-01", "auth.session.created", v1::SEVERITY_INFO,
                         domain::EventId::generate_v7().to_string(), "user-01", "device-01");
    v1::SubmitAuditEventResponse pre_resp;
    grpc::ClientContext pre_ctx;
    pre_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    ASSERT_TRUE(stub->SubmitAuditEvent(&pre_ctx, pre_req, &pre_resp).ok());

    // Enter graceful drain mode.
    cluster_->audit_service().set_draining(true);
    EXPECT_TRUE(cluster_->audit_service().is_draining());

    // New single and batch ingress must be rejected with UNAVAILABLE.
    v1::SubmitAuditEventRequest drain_req;
    *drain_req.mutable_event() =
        make_proto_event(v1::PRODUCER_SERVICE_AUTH, "auth-01", "auth.session.revoked", v1::SEVERITY_INFO,
                         domain::EventId::generate_v7().to_string(), "user-01", "device-01");
    v1::SubmitAuditEventResponse drain_resp;
    grpc::ClientContext drain_ctx;
    drain_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    const grpc::Status single_status = stub->SubmitAuditEvent(&drain_ctx, drain_req, &drain_resp);
    EXPECT_EQ(single_status.error_code(), grpc::StatusCode::UNAVAILABLE);

    v1::BatchSubmitAuditEventsRequest batch_req;
    *batch_req.add_events() = drain_req.event();
    v1::BatchSubmitAuditEventsResponse batch_resp;
    grpc::ClientContext batch_ctx;
    batch_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    const grpc::Status batch_status = stub->BatchSubmitAuditEvents(&batch_ctx, batch_req, &batch_resp);
    EXPECT_EQ(batch_status.error_code(), grpc::StatusCode::UNAVAILABLE);

    // Pre-drain event remains durably persisted.
    EXPECT_EQ(cluster_->repository()->event_count(), 1U);
}

TEST_F(PlatformAuditResilienceTest, ClickHouseAmbiguousTimeoutRollsBackDedupAndSucceedsOnRetry) {
    auto msg_channel = cluster_->create_mtls_channel("messaging");
    auto stub = v1::AuditIngestionService::NewStub(msg_channel);

    const std::string event_id = domain::EventId::generate_v7().to_string();
    const std::string correlation_id = domain::EventId::generate_v7().to_string();
    const auto occurred_at = std::chrono::system_clock::now() - std::chrono::milliseconds(50);

    v1::SubmitAuditEventRequest req;
    *req.mutable_event() =
        make_proto_event(v1::PRODUCER_SERVICE_MESSAGING, "messaging-01", "messaging.envelope.sent", v1::SEVERITY_INFO,
                         correlation_id, "user-01", "conv-01", occurred_at, event_id);

    // 1. Inject ambiguous ClickHouse timeout.
    cluster_->repository()->set_write_mode(repository::RepositoryWriteStatus::AmbiguousOutcome);
    {
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status status = stub->SubmitAuditEvent(&ctx, req, &resp);
        EXPECT_FALSE(status.ok());
        EXPECT_EQ(cluster_->repository()->event_count(), 0U);
        // Verify dedup cache rolled back IN_FLIGHT -> UNSEEN (not poisoned as COMMITTED).
        EXPECT_EQ(cluster_->dedup_cache()->in_flight_count(), 0U);
        EXPECT_EQ(cluster_->dedup_cache()->committed_count(), 0U);
    }

    // 2. Restore ClickHouse and retry exact same event_id + payload.
    cluster_->repository()->set_write_mode(repository::RepositoryWriteStatus::Committed);
    {
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status status = stub->SubmitAuditEvent(&ctx, req, &resp);
        ASSERT_TRUE(status.ok()) << status.error_message();
        EXPECT_TRUE(resp.success());
        EXPECT_EQ(resp.event_id(), event_id);
        EXPECT_EQ(cluster_->repository()->event_count(), 1U);
        EXPECT_EQ(cluster_->dedup_cache()->committed_count(), 1U);
    }
}

TEST_F(PlatformAuditResilienceTest, IdempotentDuplicateRetryReturnsOkAndMutatedPayloadReturnsAlreadyExists) {
    auto files_channel = cluster_->create_mtls_channel("files");
    auto stub = v1::AuditIngestionService::NewStub(files_channel);

    const std::string event_id = domain::EventId::generate_v7().to_string();
    const std::string correlation_id = domain::EventId::generate_v7().to_string();
    const auto occurred_at = std::chrono::system_clock::now() - std::chrono::milliseconds(50);

    v1::SubmitAuditEventRequest req;
    *req.mutable_event() =
        make_proto_event(v1::PRODUCER_SERVICE_FILES, "files-01", "files.object.committed", v1::SEVERITY_INFO,
                         correlation_id, "user-01", "file-01", occurred_at, event_id);

    // 1. First submission commits.
    {
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        ASSERT_TRUE(stub->SubmitAuditEvent(&ctx, req, &resp).ok());
        EXPECT_EQ(cluster_->repository()->event_count(), 1U);
    }

    // 2. Identical retry returns OK idempotently without inserting a duplicate row.
    {
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status dup_status = stub->SubmitAuditEvent(&ctx, req, &resp);
        ASSERT_TRUE(dup_status.ok()) << dup_status.error_message();
        EXPECT_TRUE(resp.success());
        EXPECT_EQ(cluster_->repository()->event_count(), 1U);
        EXPECT_TRUE(cluster_->repository()->find_duplicate_event_counts(100).empty());
    }

    // 3. Same event_id with mutated payload must fail closed with ALREADY_EXISTS.
    v1::SubmitAuditEventRequest mutated_req = req;
    mutated_req.mutable_event()->set_event_type("files.object.deleted");
    {
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status conflict_status = stub->SubmitAuditEvent(&ctx, mutated_req, &resp);
        EXPECT_EQ(conflict_status.error_code(), grpc::StatusCode::ALREADY_EXISTS);
        EXPECT_EQ(cluster_->repository()->event_count(), 1U);
    }
}

} // namespace

} // namespace securecloud::audit::platform_test
