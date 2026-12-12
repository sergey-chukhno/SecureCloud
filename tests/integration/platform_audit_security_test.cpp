#include "platform_audit_test_harness.hpp"

#include <chrono>
#include <grpcpp/grpcpp.h>
#include <gtest/gtest.h>
#include <string>
#include <thread>
#include <vector>

namespace securecloud::audit::platform_test {

namespace {

class PlatformAuditSecurityTest : public ::testing::Test {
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

TEST_F(PlatformAuditSecurityTest, UnauthenticatedInsecureChannelIsRejected) {
    auto insecure = cluster_->create_insecure_channel();
    auto ingest_stub = v1::AuditIngestionService::NewStub(insecure);
    auto query_stub = v1::AuditQueryService::NewStub(insecure);

    v1::SubmitAuditEventRequest req;
    *req.mutable_event() =
        make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "rogue-01", "gateway.rogue.event", v1::SEVERITY_INFO,
                         domain::EventId::generate_v7().to_string(), "attacker", "target");
    v1::SubmitAuditEventResponse resp;
    grpc::ClientContext ingest_ctx;
    ingest_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(2));
    const grpc::Status ingest_status = ingest_stub->SubmitAuditEvent(&ingest_ctx, req, &resp);
    EXPECT_FALSE(ingest_status.ok());

    v1::QueryAuditEventsRequest qreq;
    qreq.set_page_size(10);
    v1::QueryAuditEventsResponse qresp;
    grpc::ClientContext query_ctx;
    query_ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(2));
    const grpc::Status query_status = query_stub->QueryAuditEvents(&query_ctx, qreq, &qresp);
    EXPECT_FALSE(query_status.ok());
}

TEST_F(PlatformAuditSecurityTest, CrossServiceProducerImpersonationMatrixDeniedAndAudited) {
    struct SpoofAttempt {
        std::string cert_name;
        v1::ProducerServiceProto claimed_producer;
    };

    const std::vector<SpoofAttempt> spoof_matrix = {
        {"files", v1::PRODUCER_SERVICE_AUTH},
        {"messaging", v1::PRODUCER_SERVICE_GATEWAY},
        {"gateway", v1::PRODUCER_SERVICE_MESSAGING},
        {"auth", v1::PRODUCER_SERVICE_FILES},
    };

    const uint64_t initial_recorded = cluster_->security_recorder()->events_recorded_count();

    for (const auto& attempt : spoof_matrix) {
        auto channel = cluster_->create_mtls_channel(attempt.cert_name);
        auto stub = v1::AuditIngestionService::NewStub(channel);

        v1::SubmitAuditEventRequest req;
        *req.mutable_event() = make_proto_event(attempt.claimed_producer, "spoofed-instance",
                                                "auth.impersonation.attempt", v1::SEVERITY_SECURITY,
                                                domain::EventId::generate_v7().to_string(), "actor-01", "target-01");
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status status = stub->SubmitAuditEvent(&ctx, req, &resp);

        EXPECT_EQ(status.error_code(), grpc::StatusCode::PERMISSION_DENIED)
            << "Cert " << attempt.cert_name << " impersonating "
            << v1::ProducerServiceProto_Name(attempt.claimed_producer) << " should be denied";
    }

    // InternalSecurityEventRecorder records producer_identity_mismatch asynchronously.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    EXPECT_GE(cluster_->security_recorder()->events_recorded_count(), initial_recorded + spoof_matrix.size());

    // Confirm internal security events were persisted under PRODUCER_SERVICE_AUDIT and none of the spoofed payloads
    // entered the store.
    const auto all_events = cluster_->repository()->snapshot_events();
    size_t mismatch_events = 0;
    for (const auto& ev : all_events) {
        EXPECT_NE(ev.event_type, "auth.impersonation.attempt");
        if (ev.producer_service == domain::ProducerService::Audit &&
            ev.event_type == "audit.security.auth.producer_identity_mismatch") {
            ++mismatch_events;
        }
    }
    EXPECT_GE(mismatch_events, spoof_matrix.size());
}

TEST_F(PlatformAuditSecurityTest, QueryAuthorizerEnforcesSelfScopingAndGatewayOperatorBlocker) {
    // Seed one event from AUTH and one from GATEWAY.
    const std::string corr = domain::EventId::generate_v7().to_string();
    {
        auto auth_ch = cluster_->create_mtls_channel("auth");
        auto stub = v1::AuditIngestionService::NewStub(auth_ch);
        v1::SubmitAuditEventRequest req;
        *req.mutable_event() = make_proto_event(v1::PRODUCER_SERVICE_AUTH, "auth-01", "auth.login.succeeded",
                                                v1::SEVERITY_INFO, corr, "user-01", "session-01");
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ASSERT_TRUE(stub->SubmitAuditEvent(&ctx, req, &resp).ok());
    }
    {
        auto gw_ch = cluster_->create_mtls_channel("gateway");
        auto stub = v1::AuditIngestionService::NewStub(gw_ch);
        v1::SubmitAuditEventRequest req;
        *req.mutable_event() = make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "gateway-01", "gateway.route.allowed",
                                                v1::SEVERITY_INFO, corr, "user-01", "route-01");
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ASSERT_TRUE(stub->SubmitAuditEvent(&ctx, req, &resp).ok());
    }

    // 1. Auth querying its own scope -> OK.
    {
        auto qstub = v1::AuditQueryService::NewStub(cluster_->create_mtls_channel("auth"));
        v1::QueryAuditEventsRequest req;
        req.add_producer_services(v1::PRODUCER_SERVICE_AUTH);
        req.set_correlation_id(corr);
        req.set_page_size(10);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        const grpc::Status st = qstub->QueryAuditEvents(&ctx, req, &resp);
        ASSERT_TRUE(st.ok()) << st.error_message();
        EXPECT_EQ(resp.events_size(), 1);
    }

    // 2. Auth querying unscoped or MESSAGING -> PERMISSION_DENIED (ForbiddenScope).
    {
        auto qstub = v1::AuditQueryService::NewStub(cluster_->create_mtls_channel("auth"));
        v1::QueryAuditEventsRequest req;
        req.add_producer_services(v1::PRODUCER_SERVICE_MESSAGING);
        req.set_page_size(10);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        const grpc::Status st = qstub->QueryAuditEvents(&ctx, req, &resp);
        EXPECT_EQ(st.error_code(), grpc::StatusCode::PERMISSION_DENIED);
    }

    // 3. Gateway querying cross-service -> PERMISSION_DENIED (ForbiddenOperatorContractNotEnabled).
    {
        auto qstub = v1::AuditQueryService::NewStub(cluster_->create_mtls_channel("gateway"));
        v1::QueryAuditEventsRequest req;
        req.add_producer_services(v1::PRODUCER_SERVICE_AUTH);
        req.set_page_size(10);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        const grpc::Status st = qstub->QueryAuditEvents(&ctx, req, &resp);
        EXPECT_EQ(st.error_code(), grpc::StatusCode::PERMISSION_DENIED);
        EXPECT_NE(st.error_message().find("ForbiddenOperatorContractNotEnabled"), std::string::npos);
    }

    // 4. Audit service global identity querying unscoped -> OK (sees both AUTH and GATEWAY).
    {
        auto qstub = v1::AuditQueryService::NewStub(cluster_->create_mtls_channel("audit"));
        v1::QueryAuditEventsRequest req;
        req.set_correlation_id(corr);
        req.set_page_size(10);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        const grpc::Status st = qstub->QueryAuditEvents(&ctx, req, &resp);
        ASSERT_TRUE(st.ok()) << st.error_message();
        EXPECT_EQ(resp.events_size(), 2);
    }
}

TEST_F(PlatformAuditSecurityTest, SqlInjectionAndTamperedPageTokenRejected) {
    const std::string corr_a = domain::EventId::generate_v7().to_string();
    const std::string corr_b = domain::EventId::generate_v7().to_string();
    const auto base = std::chrono::system_clock::now() - std::chrono::seconds(2);

    auto gw_stub = v1::AuditIngestionService::NewStub(cluster_->create_mtls_channel("gateway"));
    for (int i = 0; i < 4; ++i) {
        v1::SubmitAuditEventRequest req;
        *req.mutable_event() =
            make_proto_event(v1::PRODUCER_SERVICE_GATEWAY, "gateway-01", "gateway.page.event", v1::SEVERITY_INFO,
                             corr_a, "user-01", "target-01", base + std::chrono::milliseconds(i * 30));
        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ASSERT_TRUE(gw_stub->SubmitAuditEvent(&ctx, req, &resp).ok());
    }

    auto qstub = v1::AuditQueryService::NewStub(cluster_->create_mtls_channel("audit"));

    // 1. SQL injection in event_type filter must fail validation with INVALID_ARGUMENT.
    {
        v1::QueryAuditEventsRequest req;
        req.add_event_types("auth.login'; DROP TABLE securecloud_audit.audit_events; --");
        req.set_page_size(10);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        const grpc::Status st = qstub->QueryAuditEvents(&ctx, req, &resp);
        EXPECT_EQ(st.error_code(), grpc::StatusCode::INVALID_ARGUMENT);
    }

    // 2. Obtain a valid page_token for corr_a, then replay it with corr_b (cross-filter cursor tampering).
    std::string valid_token;
    {
        v1::QueryAuditEventsRequest req;
        req.set_correlation_id(corr_a);
        req.set_page_size(2);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        ASSERT_TRUE(qstub->QueryAuditEvents(&ctx, req, &resp).ok());
        ASSERT_TRUE(resp.has_more());
        valid_token = resp.next_page_token();
        ASSERT_FALSE(valid_token.empty());
    }

    {
        v1::QueryAuditEventsRequest tampered_req;
        tampered_req.set_correlation_id(corr_b);
        tampered_req.set_page_size(2);
        tampered_req.set_page_token(valid_token);
        v1::QueryAuditEventsResponse resp;
        grpc::ClientContext ctx;
        const grpc::Status st = qstub->QueryAuditEvents(&ctx, tampered_req, &resp);
        EXPECT_EQ(st.error_code(), grpc::StatusCode::INVALID_ARGUMENT);
    }
}

TEST_F(PlatformAuditSecurityTest, SensitiveDataGuardRejectsSecretsWithoutReflectionAndZeroPlaintextSweep) {
    auto auth_stub = v1::AuditIngestionService::NewStub(cluster_->create_mtls_channel("auth"));

    struct SecretCanary {
        std::string key;
        std::string value;
    };

    const std::vector<SecretCanary> canaries = {
        {"password", "CANARY_SECRET_PASSWORD_9911"},
        {"authorization", "Bearer eyJhbGciOiJFZERTQSJ9.CANARY_JWT_PAYLOAD.signature"},
        {"private_key", "-----BEGIN PRIVATE KEY-----CANARY_PRIVKEY_8822-----END PRIVATE KEY-----"},
        {"plaintext_body", "CANARY_E2EE_MESSAGE_BODY_7733"},
    };

    for (const auto& canary : canaries) {
        v1::SubmitAuditEventRequest req;
        *req.mutable_event() =
            make_proto_event(v1::PRODUCER_SERVICE_AUTH, "auth-01", "auth.canary.probe", v1::SEVERITY_INFO,
                             domain::EventId::generate_v7().to_string(), "user-01", "target-01");
        (*req.mutable_event()->mutable_metadata())[canary.key] = canary.value;

        v1::SubmitAuditEventResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        const grpc::Status st = auth_stub->SubmitAuditEvent(&ctx, req, &resp);

        EXPECT_EQ(st.error_code(), grpc::StatusCode::INVALID_ARGUMENT)
            << "Secret canary key '" << canary.key << "' must be rejected";
        // Error message MUST NOT reflect the secret value back over the wire.
        EXPECT_EQ(st.error_message().find(canary.value), std::string::npos)
            << "Error message leaked secret canary value!";
    }

    // Whole-stack zero-plaintext sweep over persisted rows (including any internal security events).
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const auto persisted = cluster_->repository()->snapshot_events();
    for (const auto& ev : persisted) {
        for (const auto& canary : canaries) {
            EXPECT_EQ(ev.event_type.find(canary.value), std::string::npos);
            EXPECT_EQ(ev.actor_id.find(canary.value), std::string::npos);
            EXPECT_EQ(ev.target_id.find(canary.value), std::string::npos);
            for (const auto& [k, v] : ev.metadata) {
                EXPECT_EQ(k.find(canary.value), std::string::npos);
                EXPECT_EQ(v.find(canary.value), std::string::npos);
            }
        }
    }
}

} // namespace

} // namespace securecloud::audit::platform_test
