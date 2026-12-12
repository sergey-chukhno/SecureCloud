#include "platform_audit_test_harness.hpp"
#include "telemetry/audit_metrics.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <future>
#include <grpcpp/grpcpp.h>
#include <gtest/gtest.h>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace securecloud::audit::platform_test {

namespace {

TEST(PlatformAuditCapacityBenchmark, SustainedMultiProducerThroughputAndLatencyPercentiles) {
    const auto pki_root = find_pki_root();
    ASSERT_TRUE(std::filesystem::exists(pki_root / "ca" / "ca.crt"));

    telemetry::AuditMetrics::instance().reset();
    PlatformAuditTestCluster cluster(pki_root);

    struct ProducerSpec {
        std::string cert_name;
        v1::ProducerServiceProto proto;
        std::string event_type;
    };

    const std::vector<ProducerSpec> producers = {
        {"gateway", v1::PRODUCER_SERVICE_GATEWAY, "gateway.bench.req"},
        {"auth", v1::PRODUCER_SERVICE_AUTH, "auth.bench.token"},
        {"messaging", v1::PRODUCER_SERVICE_MESSAGING, "messaging.bench.msg"},
        {"files", v1::PRODUCER_SERVICE_FILES, "files.bench.blob"},
    };

    constexpr int k_batches_per_producer = 5;
    constexpr int k_events_per_batch = 10;
    constexpr int k_expected_total = 4 * k_batches_per_producer * k_events_per_batch;

    std::mutex lat_mutex;
    std::vector<double> latencies_ms;
    latencies_ms.reserve(4 * k_batches_per_producer);
    std::atomic<int> accepted_total{0};

    const auto wall_start = std::chrono::steady_clock::now();

    std::vector<std::thread> threads;
    threads.reserve(producers.size());
    for (const auto& spec : producers) {
        threads.emplace_back([&, spec]() {
            auto channel = cluster.create_mtls_channel(spec.cert_name);
            auto stub = v1::AuditIngestionService::NewStub(channel);
            const std::string corr = domain::EventId::generate_v7().to_string();

            for (int b = 0; b < k_batches_per_producer; ++b) {
                v1::BatchSubmitAuditEventsRequest req;
                const auto now = std::chrono::system_clock::now();
                for (int e = 0; e < k_events_per_batch; ++e) {
                    *req.add_events() = make_proto_event(spec.proto, spec.cert_name + "-bench", spec.event_type,
                                                         v1::SEVERITY_INFO, corr, "bench-actor", "bench-target", now);
                }

                v1::BatchSubmitAuditEventsResponse resp;
                grpc::ClientContext ctx;
                ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));
                const auto t0 = std::chrono::steady_clock::now();
                const grpc::Status st = stub->BatchSubmitAuditEvents(&ctx, req, &resp);
                const auto t1 = std::chrono::steady_clock::now();

                EXPECT_TRUE(st.ok()) << spec.cert_name << " batch failed: " << st.error_message();
                if (st.ok()) {
                    accepted_total.fetch_add(static_cast<int>(resp.accepted_count()), std::memory_order_relaxed);
                }

                const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
                std::lock_guard<std::mutex> lock(lat_mutex);
                latencies_ms.push_back(ms);
            }
        });
    }

    for (auto& t : threads) {
        t.join();
    }

    const auto wall_end = std::chrono::steady_clock::now();
    const double wall_sec = std::chrono::duration<double>(wall_end - wall_start).count();
    const double throughput_eps = static_cast<double>(accepted_total.load()) / std::max(wall_sec, 0.001);

    std::sort(latencies_ms.begin(), latencies_ms.end());
    const auto pct = [&](double p) -> double {
        if (latencies_ms.empty()) {
            return 0.0;
        }
        const size_t idx =
            std::min(latencies_ms.size() - 1, static_cast<size_t>(p * static_cast<double>(latencies_ms.size() - 1)));
        return latencies_ms[idx];
    };

    std::cout << "[AUDIT-016-T06][Benchmark] events=" << accepted_total.load() << " elapsed_s=" << wall_sec
              << " throughput_eps=" << throughput_eps << " batch_p50_ms=" << pct(0.50) << " batch_p95_ms=" << pct(0.95)
              << " batch_p99_ms=" << pct(0.99) << "\n";

    EXPECT_EQ(accepted_total.load(), k_expected_total);
    EXPECT_EQ(cluster.repository()->event_count(), static_cast<size_t>(k_expected_total));
    EXPECT_TRUE(cluster.repository()->find_duplicate_event_counts(100).empty());

    cluster.shutdown();
}

TEST(PlatformAuditCapacityBenchmark, BoundedQueueSaturationReturnsResourceExhaustedWithoutCrash) {
    const auto pki_root = find_pki_root();
    ASSERT_TRUE(std::filesystem::exists(pki_root / "ca" / "ca.crt"));

    IngestionConfig tight_cfg;
    tight_cfg.workers = 1;
    tight_cfg.max_queued_events = 2;
    tight_cfg.batch_size = 1;
    tight_cfg.batch_flush_interval_ms = 10;
    tight_cfg.in_flight_ack_timeout_ms = 3000;

    PlatformAuditTestCluster cluster(pki_root, tight_cfg);
    // Slow down ClickHouse persistence so input_queue (2) + validated_queue (2) + batch_queue (32) saturate cleanly.
    cluster.repository()->set_write_delay_ms(120);

    auto channel = cluster.create_mtls_channel("gateway");
    auto stub = v1::AuditIngestionService::NewStub(channel);

    std::atomic<int> resource_exhausted_count{0};
    std::atomic<int> ok_count{0};
    std::vector<std::thread> callers;
    callers.reserve(56);

    const std::string corr = domain::EventId::generate_v7().to_string();
    for (int t = 0; t < 56; ++t) {
        callers.emplace_back([&, t]() {
            v1::SubmitAuditEventRequest req;
            *req.mutable_event() =
                make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "gw-sat-" + std::to_string(t), "gateway.saturation.test",
                                 v1::SEVERITY_INFO, corr, "actor", "target");
            v1::SubmitAuditEventResponse resp;
            grpc::ClientContext ctx;
            ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(4));
            const grpc::Status st = stub->SubmitAuditEvent(&ctx, req, &resp);
            if (st.error_code() == grpc::StatusCode::RESOURCE_EXHAUSTED) {
                resource_exhausted_count.fetch_add(1, std::memory_order_relaxed);
            } else if (st.ok()) {
                ok_count.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    for (auto& c : callers) {
        c.join();
    }

    // Verify bounded queue backpressure actively rejected overflow with RESOURCE_EXHAUSTED while persisting accepted
    // events cleanly without crash.
    EXPECT_GT(resource_exhausted_count.load(), 0);
    EXPECT_GT(ok_count.load(), 0);
    cluster.repository()->set_write_delay_ms(0);
    cluster.shutdown();
}

TEST(PlatformAuditCapacityBenchmark, QueryBulkheadIsolationSaturatesFifthQueryWithoutStarvingIngestion) {
    const auto pki_root = find_pki_root();
    ASSERT_TRUE(std::filesystem::exists(pki_root / "ca" / "ca.crt"));

    QueryConfig qcfg;
    qcfg.workers = 4;

    PlatformAuditTestCluster cluster(pki_root, PlatformAuditTestCluster::default_ingestion_config(), qcfg);
    // Hold each query inside the bulkhead for 350ms so 4 concurrent scans occupy all 4 slots.
    cluster.repository()->set_query_delay_ms(350);

    auto audit_channel = cluster.create_mtls_channel("audit");
    auto qstub = v1::AuditQueryService::NewStub(audit_channel);

    std::vector<std::future<grpc::Status>> active_queries;
    active_queries.reserve(4);
    for (int i = 0; i < 4; ++i) {
        active_queries.push_back(std::async(std::launch::async, [&]() {
            v1::QueryAuditEventsRequest req;
            req.set_page_size(10);
            v1::QueryAuditEventsResponse resp;
            grpc::ClientContext ctx;
            ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
            return qstub->QueryAuditEvents(&ctx, req, &resp);
        }));
    }

    // Give the 4 queries time to enter the repository and hold all 4 bulkhead slots.
    std::this_thread::sleep_for(std::chrono::milliseconds(80));

    // 5th concurrent query must be rejected immediately with RESOURCE_EXHAUSTED.
    {
        v1::QueryAuditEventsRequest req;
        req.set_page_size(10);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status fifth_status = qstub->QueryAuditEvents(&ctx, req, &resp);
        EXPECT_EQ(fifth_status.error_code(), grpc::StatusCode::RESOURCE_EXHAUSTED);
    }

    // Simultaneously verify the ingestion write path is completely unstarved.
    {
        auto gw_stub = v1::AuditIngestionService::NewStub(cluster.create_mtls_channel("gateway"));
        v1::SubmitAuditEventRequest req;
        *req.mutable_event() =
            make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "gateway-01", "gateway.bulkhead.unstarved",
                             v1::SEVERITY_INFO, domain::EventId::generate_v7().to_string(), "actor", "target");
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status ingest_status = gw_stub->SubmitAuditEvent(&ctx, req, &resp);
        ASSERT_TRUE(ingest_status.ok()) << ingest_status.error_message();
        EXPECT_TRUE(resp.success());
    }

    for (auto& fut : active_queries) {
        EXPECT_TRUE(fut.get().ok());
    }

    cluster.shutdown();
}

TEST(PlatformAuditCapacityBenchmark, OpenMetricsExpositionZeroHighCardinalityLabelsAndMigrationEnforces36MonthTtl) {
    const auto pki_root = find_pki_root();
    ASSERT_TRUE(std::filesystem::exists(pki_root / "ca" / "ca.crt"));

    telemetry::AuditMetrics::instance().reset();
    PlatformAuditTestCluster cluster(pki_root);

    auto gw_stub = v1::AuditIngestionService::NewStub(cluster.create_mtls_channel("gateway"));
    v1::SubmitAuditEventRequest req;
    *req.mutable_event() = make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "gateway-01", "gateway.metrics.probe",
                                            v1::SEVERITY_INFO, domain::EventId::generate_v7().to_string(),
                                            "sensitive-actor-id-123", "sensitive-target-id-456");
    v1::SubmitAuditEventResponse resp;
    grpc::ClientContext ctx;
    ASSERT_TRUE(gw_stub->SubmitAuditEvent(&ctx, req, &resp).ok());

    const std::string metrics_text = telemetry::AuditMetrics::instance().to_prometheus_text();
    EXPECT_NE(metrics_text.find("audit_ingestion_requests_total"), std::string::npos);
    EXPECT_NE(metrics_text.find("audit_ingested_events_total"), std::string::npos);
    EXPECT_EQ(metrics_text.find("event_id="), std::string::npos);
    EXPECT_EQ(metrics_text.find("actor_id="), std::string::npos);
    EXPECT_EQ(metrics_text.find("target_id="), std::string::npos);
    EXPECT_EQ(metrics_text.find("correlation_id="), std::string::npos);
    EXPECT_EQ(metrics_text.find("sensitive-actor-id-123"), std::string::npos);
    EXPECT_EQ(metrics_text.find("sensitive-target-id-456"), std::string::npos);

    // Verify authoritative ClickHouse DDL migration enforces 36-month TTL on occurred_at.
    std::filesystem::path ddl_path =
        pki_root.parent_path().parent_path() / "src" / "audit" / "migrations" / "001_create_audit_events_table.sql";
    ASSERT_TRUE(std::filesystem::exists(ddl_path)) << "Migration DDL not found at " << ddl_path;

    std::ifstream ddl_file(ddl_path);
    std::stringstream buffer;
    buffer << ddl_file.rdbuf();
    const std::string ddl = buffer.str();

    EXPECT_NE(ddl.find("ENGINE = MergeTree"), std::string::npos);
    EXPECT_NE(ddl.find("PARTITION BY toYYYYMM(occurred_at)"), std::string::npos);
    EXPECT_NE(ddl.find("TTL toDateTime(occurred_at) + INTERVAL 36 MONTH DELETE"), std::string::npos);

    cluster.shutdown();
}

} // namespace

} // namespace securecloud::audit::platform_test
