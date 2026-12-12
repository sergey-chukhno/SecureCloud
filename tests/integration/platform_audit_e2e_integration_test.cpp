#include "platform_audit_test_harness.hpp"

#include <algorithm>
#include <chrono>
#include <grpcpp/grpcpp.h>
#include <gtest/gtest.h>
#include <set>
#include <string>
#include <vector>

namespace securecloud::audit::platform_test {

namespace {

class PlatformAuditE2eIntegrationTest : public ::testing::Test {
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

TEST_F(PlatformAuditE2eIntegrationTest, AllFourProducersCorrelateEndToEndOverMtls) {
    const std::string root_correlation_id = domain::EventId::generate_v7().to_string();
    const std::string actor_id = "01930000-0000-7000-8000-000000000001";
    const std::string target_id = "01930000-0000-7000-8000-000000000099";
    const auto base_time = std::chrono::system_clock::now() - std::chrono::seconds(2);

    struct ProducerSubmission {
        std::string cert_name;
        v1::ProducerServiceProto producer;
        std::string instance;
        std::string event_type;
        v1::SeverityProto severity;
        int offset_ms;
    };

    const std::vector<ProducerSubmission> submissions = {
        {"gateway", v1::PRODUCER_SERVICE_GATEWAY, "gateway-01", "gateway.http.request_accepted", v1::SEVERITY_INFO, 0},
        {"auth", v1::PRODUCER_SERVICE_AUTH, "auth-01", "auth.token.validated", v1::SEVERITY_INFO, 100},
        {"messaging", v1::PRODUCER_SERVICE_MESSAGING, "messaging-01", "messaging.envelope.submitted", v1::SEVERITY_INFO,
         200},
        {"files", v1::PRODUCER_SERVICE_FILES, "files-01", "files.blob.uploaded", v1::SEVERITY_INFO, 300},
    };

    std::vector<std::string> submitted_ids;
    for (const auto& sub : submissions) {
        auto channel = cluster_->create_mtls_channel(sub.cert_name);
        auto stub = v1::AuditIngestionService::NewStub(channel);

        v1::SubmitAuditEventRequest req;
        *req.mutable_event() =
            make_proto_event(sub.producer, sub.instance, sub.event_type, sub.severity, root_correlation_id, actor_id,
                             target_id, base_time + std::chrono::milliseconds(sub.offset_ms));
        (*req.mutable_event()->mutable_metadata())["route"] = "/api/v1/e2e";
        submitted_ids.push_back(req.event().event_id());

        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status status = stub->SubmitAuditEvent(&ctx, req, &resp);

        ASSERT_TRUE(status.ok()) << "Producer " << sub.cert_name << " failed: " << status.error_message();
        EXPECT_TRUE(resp.success());
        EXPECT_EQ(resp.event_id(), req.event().event_id());
        EXPECT_GE(resp.received_at_ms(), req.event().occurred_at_ms());
    }

    // Reconstruct the unified 4-service timeline via AuditQueryService using global audit.crt identity.
    auto audit_channel = cluster_->create_mtls_channel("audit");
    auto query_stub = v1::AuditQueryService::NewStub(audit_channel);

    v1::QueryAuditEventsRequest query_req;
    query_req.set_correlation_id(root_correlation_id);
    query_req.set_page_size(50);
    query_req.set_sort_order(v1::SORT_ORDER_ASC);

    v1::QueryAuditEventsResponse query_resp;
    grpc::ClientContext query_ctx;
    query_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    const grpc::Status query_status = query_stub->QueryAuditEvents(&query_ctx, query_req, &query_resp);

    ASSERT_TRUE(query_status.ok()) << query_status.error_message();
    ASSERT_EQ(query_resp.events_size(), 4);
    EXPECT_FALSE(query_resp.has_more());

    std::set<v1::ProducerServiceProto> observed_producers;
    for (int i = 0; i < query_resp.events_size(); ++i) {
        const auto& persisted = query_resp.events(i);
        observed_producers.insert(persisted.event().producer_service());
        EXPECT_EQ(persisted.event().correlation_id(), root_correlation_id);
        EXPECT_EQ(persisted.event().actor_id(), actor_id);
        EXPECT_EQ(persisted.event().target_id(), target_id);
        EXPECT_LE(persisted.event().occurred_at_ms(), persisted.received_at_ms());
    }

    EXPECT_EQ(observed_producers.size(), 4U);
    EXPECT_TRUE(observed_producers.count(v1::PRODUCER_SERVICE_GATEWAY) == 1);
    EXPECT_TRUE(observed_producers.count(v1::PRODUCER_SERVICE_AUTH) == 1);
    EXPECT_TRUE(observed_producers.count(v1::PRODUCER_SERVICE_MESSAGING) == 1);
    EXPECT_TRUE(observed_producers.count(v1::PRODUCER_SERVICE_FILES) == 1);

    // Verify GetAuditEventById point lookup for each submitted event.
    for (const auto& id : submitted_ids) {
        v1::GetAuditEventByIdRequest get_req;
        get_req.set_event_id(id);
        v1::GetAuditEventByIdResponse get_resp;
        grpc::ClientContext get_ctx;
        get_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status get_status = query_stub->GetAuditEventById(&get_ctx, get_req, &get_resp);
        ASSERT_TRUE(get_status.ok()) << get_status.error_message();
        ASSERT_TRUE(get_resp.has_event());
        EXPECT_EQ(get_resp.event().event().event_id(), id);
    }

    EXPECT_TRUE(cluster_->repository()->find_duplicate_event_counts(100).empty());
}

TEST_F(PlatformAuditE2eIntegrationTest, KeysetPaginationDescAndAscZeroGapsZeroDuplicates) {
    const std::string correlation_id = domain::EventId::generate_v7().to_string();
    const auto base_time = std::chrono::system_clock::now() - std::chrono::seconds(5);
    constexpr int k_total_events = 25;

    auto gw_channel = cluster_->create_mtls_channel("gateway");
    auto stub = v1::AuditIngestionService::NewStub(gw_channel);

    v1::BatchSubmitAuditEventsRequest batch_req;
    for (int i = 0; i < k_total_events; ++i) {
        *batch_req.add_events() =
            make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "gateway-01", "gateway.request.completed", v1::SEVERITY_INFO,
                             correlation_id, "actor-01", "target-01", base_time + std::chrono::milliseconds(i * 50));
    }

    v1::BatchSubmitAuditEventsResponse batch_resp;
    grpc::ClientContext batch_ctx;
    batch_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    const grpc::Status batch_status = stub->BatchSubmitAuditEvents(&batch_ctx, batch_req, &batch_resp);
    ASSERT_TRUE(batch_status.ok()) << batch_status.error_message();
    EXPECT_EQ(batch_resp.accepted_count(), static_cast<uint32_t>(k_total_events));
    EXPECT_EQ(batch_resp.rejected_count(), 0U);

    auto audit_channel = cluster_->create_mtls_channel("audit");
    auto query_stub = v1::AuditQueryService::NewStub(audit_channel);

    const auto window_start_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>((base_time - std::chrono::seconds(10)).time_since_epoch())
            .count();
    const auto window_end_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   (std::chrono::system_clock::now() + std::chrono::seconds(10)).time_since_epoch())
                                   .count();

    auto collect_all_pages = [&](v1::SortOrderProto order) {
        std::vector<std::string> ids;
        std::string page_token;
        int pages = 0;
        do {
            v1::QueryAuditEventsRequest req;
            req.set_start_occurred_at_ms(window_start_ms);
            req.set_end_occurred_at_ms(window_end_ms);
            req.set_correlation_id(correlation_id);
            req.set_page_size(7);
            req.set_sort_order(order);
            if (!page_token.empty()) {
                req.set_page_token(page_token);
            }

            v1::QueryAuditEventsResponse resp;
            grpc::ClientContext ctx;
            ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
            const grpc::Status st = query_stub->QueryAuditEvents(&ctx, req, &resp);
            EXPECT_TRUE(st.ok()) << st.error_message();

            for (const auto& ev : resp.events()) {
                ids.push_back(ev.event().event_id());
            }
            page_token = resp.has_more() ? resp.next_page_token() : "";
            ++pages;
        } while (!page_token.empty() && pages < 20);
        return ids;
    };

    const auto asc_ids = collect_all_pages(v1::SORT_ORDER_ASC);
    const auto desc_ids = collect_all_pages(v1::SORT_ORDER_DESC);

    ASSERT_EQ(asc_ids.size(), static_cast<size_t>(k_total_events));
    ASSERT_EQ(desc_ids.size(), static_cast<size_t>(k_total_events));

    std::set<std::string> unique_asc(asc_ids.begin(), asc_ids.end());
    EXPECT_EQ(unique_asc.size(), static_cast<size_t>(k_total_events));

    std::vector<std::string> reversed_desc(desc_ids.rbegin(), desc_ids.rend());
    EXPECT_EQ(asc_ids, reversed_desc);
}

} // namespace

} // namespace securecloud::audit::platform_test
