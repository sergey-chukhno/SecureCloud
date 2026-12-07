#include "auth/domain/audit_event.hpp"
#include "auth/domain/entities.hpp"
#include "auth/repository/user_profile_repository.hpp"
#include "auth/repository/user_repository.hpp"
#include "auth/service/audit_event_publisher.hpp"
#include "auth/service/auth_service_impl.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <gtest/gtest.h>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace securecloud::auth::service {
namespace {

[[nodiscard]] std::string to_lower_copy(std::string_view input) {
    std::string out(input);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return out;
}

class InMemoryUserRepository final : public repository::IUserRepository {
  public:
    void create_user(const domain::UserEntity& user) override { users_[user.user_id.to_string()] = user; }
    void create_user(const domain::UserEntity& user, pqxx::transaction_base& /*tx*/) override { create_user(user); }

    std::optional<domain::UserEntity> find_by_id(const domain::Uuid& user_id) override {
        auto it = users_.find(user_id.to_string());
        if (it == users_.end()) {
            return std::nullopt;
        }
        return it->second;
    }
    std::optional<domain::UserEntity> find_by_id(const domain::Uuid& user_id, pqxx::transaction_base& /*tx*/) override {
        return find_by_id(user_id);
    }

    std::optional<domain::UserEntity> find_by_credential_identifier(std::string_view cred) override {
        for (const auto& [_, u] : users_) {
            if (u.credential_identifier == cred) {
                return u;
            }
        }
        return std::nullopt;
    }
    std::optional<domain::UserEntity> find_by_credential_identifier(std::string_view cred,
                                                                    pqxx::transaction_base& /*tx*/) override {
        return find_by_credential_identifier(cred);
    }

    void update_user(const domain::UserEntity& user) override { users_[user.user_id.to_string()] = user; }
    void update_user(const domain::UserEntity& user, pqxx::transaction_base& /*tx*/) override { update_user(user); }

    void set_account_status(const domain::Uuid& user_id, domain::AccountStatus status,
                            uint64_t /*expected_version*/) override {
        auto it = users_.find(user_id.to_string());
        if (it != users_.end()) {
            it->second.account_status = status;
        }
    }
    void set_account_status(const domain::Uuid& user_id, domain::AccountStatus status, uint64_t expected_version,
                            pqxx::transaction_base& /*tx*/) override {
        set_account_status(user_id, status, expected_version);
    }

    const std::unordered_map<std::string, domain::UserEntity>& all_users() const noexcept { return users_; }

  private:
    std::unordered_map<std::string, domain::UserEntity> users_;
};

class InMemoryUserProfileRepository final : public repository::IUserProfileRepository {
  public:
    explicit InMemoryUserProfileRepository(std::shared_ptr<InMemoryUserRepository> users) : users_(std::move(users)) {}

    std::optional<domain::UserProfileEntity> find_by_user_id(const domain::Uuid& user_id) override {
        auto it = profiles_.find(user_id.to_string());
        if (it == profiles_.end()) {
            return std::nullopt;
        }
        return it->second;
    }
    std::optional<domain::UserProfileEntity> find_by_user_id(const domain::Uuid& user_id,
                                                             pqxx::transaction_base& /*tx*/) override {
        return find_by_user_id(user_id);
    }

    domain::UserProfileEntity upsert_profile(const domain::UserProfileEntity& profile,
                                             uint64_t expected_version) override {
        const std::string key = profile.user_id.to_string();
        if (!profile.public_handle.empty()) {
            const std::string handle_lc = to_lower_copy(profile.public_handle);
            for (const auto& [uid, existing] : profiles_) {
                if (uid != key && !existing.public_handle.empty() &&
                    to_lower_copy(existing.public_handle) == handle_lc) {
                    throw repository::DuplicateEntityException("Public handle already in use");
                }
            }
        }

        auto it = profiles_.find(key);
        domain::UserProfileEntity saved = profile;
        saved.updated_at = std::chrono::system_clock::now();
        if (it != profiles_.end()) {
            if (expected_version > 0 && it->second.version != expected_version) {
                throw repository::OptimisticLockException("Version conflict");
            }
            saved.created_at = it->second.created_at;
            saved.version = it->second.version + 1;
        } else {
            if (expected_version > 1) {
                throw repository::OptimisticLockException("Missing profile for expected version");
            }
            saved.created_at = saved.updated_at;
            saved.version = 1;
        }
        profiles_[key] = saved;
        return saved;
    }

    domain::UserProfileEntity upsert_profile(const domain::UserProfileEntity& profile, uint64_t expected_version,
                                             pqxx::transaction_base& /*tx*/) override {
        return upsert_profile(profile, expected_version);
    }

    std::vector<domain::DirectoryUserRecord> search_directory(std::string_view query, std::size_t limit) override {
        const std::string q_lc = to_lower_copy(query);
        std::vector<domain::DirectoryUserRecord> out;
        for (const auto& [uid, user] : users_->all_users()) {
            if (user.account_status != domain::AccountStatus::Active) {
                continue;
            }
            auto pit = profiles_.find(uid);
            const bool discoverable = (pit == profiles_.end()) ? true : pit->second.allow_handle_discovery;
            if (!discoverable) {
                continue;
            }
            const std::string disp = (pit != profiles_.end()) ? pit->second.display_name : "";
            const std::string handle = (pit != profiles_.end()) ? pit->second.public_handle : "";
            const bool matches = q_lc.empty() ||
                                 to_lower_copy(user.credential_identifier).find(q_lc) != std::string::npos ||
                                 to_lower_copy(disp).find(q_lc) != std::string::npos ||
                                 to_lower_copy(handle).find(q_lc) != std::string::npos;
            if (!matches) {
                continue;
            }
            domain::DirectoryUserRecord rec;
            rec.user = user;
            if (pit != profiles_.end()) {
                rec.profile = pit->second;
            }
            out.push_back(std::move(rec));
            if (out.size() >= limit) {
                break;
            }
        }
        return out;
    }

  private:
    std::shared_ptr<InMemoryUserRepository> users_;
    std::unordered_map<std::string, domain::UserProfileEntity> profiles_;
};

class CapturingAuditPublisher final : public IAuditEventPublisher {
  public:
    void publish(const domain::AuditEvent& event) noexcept override {
        try {
            events_.push_back(event);
        } catch (...) {
        }
    }
    const std::vector<domain::AuditEvent>& events() const noexcept { return events_; }

  private:
    std::vector<domain::AuditEvent> events_;
};

class AuthServiceUserProfileTest : public ::testing::Test {
  protected:
    void SetUp() override {
        user_repo_ = std::make_shared<InMemoryUserRepository>();
        profile_repo_ = std::make_shared<InMemoryUserProfileRepository>(user_repo_);
        audit_pub_ = std::make_shared<CapturingAuditPublisher>();

        alice_id_ = domain::Uuid::generate_v7();
        bob_id_ = domain::Uuid::generate_v7();

        const auto now = std::chrono::system_clock::now();
        user_repo_->create_user(domain::UserEntity{
            .user_id = alice_id_,
            .credential_identifier = "alice@securecloud.local",
            .password_verifier = "$argon2id$dummy",
            .password_algorithm = "argon2id",
            .password_updated_at = now,
            .account_status = domain::AccountStatus::Active,
            .created_at = now,
            .updated_at = now,
            .version = 1,
        });
        user_repo_->create_user(domain::UserEntity{
            .user_id = bob_id_,
            .credential_identifier = "bob@securecloud.local",
            .password_verifier = "$argon2id$dummy",
            .password_algorithm = "argon2id",
            .password_updated_at = now,
            .account_status = domain::AccountStatus::Active,
            .created_at = now,
            .updated_at = now,
            .version = 1,
        });

        svc_ = std::make_unique<AuthServiceImpl>(nullptr, nullptr, audit_pub_, nullptr, nullptr, nullptr, nullptr,
                                                 nullptr, user_repo_, profile_repo_);
    }

    std::shared_ptr<InMemoryUserRepository> user_repo_;
    std::shared_ptr<InMemoryUserProfileRepository> profile_repo_;
    std::shared_ptr<CapturingAuditPublisher> audit_pub_;
    std::unique_ptr<AuthServiceImpl> svc_;
    domain::Uuid alice_id_;
    domain::Uuid bob_id_;
};

TEST_F(AuthServiceUserProfileTest, UpdateAndGetUserProfileRoundTripEmitsAuditEvent) {
    svc_->set_caller_identity_for_testing(alice_id_, std::nullopt);

    securecloud::auth::v1::UpdateUserProfileRequest upd_req;
    upd_req.set_user_id(alice_id_.to_string());
    upd_req.set_display_name("Alice Commander");
    upd_req.set_public_handle("alice_ops");
    upd_req.set_bio_status("Field Lead");
    upd_req.set_avatar_file_id("01930000-0000-7000-8000-0000000000aa");
    upd_req.set_avatar_sha256(std::string(64, 'a'));
    upd_req.set_allow_handle_discovery(true);

    securecloud::auth::v1::UpdateUserProfileResponse upd_resp;
    ::grpc::ServerContext ctx;
    const auto status = svc_->UpdateUserProfile(&ctx, &upd_req, &upd_resp);
    ASSERT_TRUE(status.ok()) << status.error_message();
    EXPECT_EQ(upd_resp.user().display_name(), "Alice Commander");
    EXPECT_EQ(upd_resp.user().public_handle(), "alice_ops");
    EXPECT_EQ(upd_resp.user().bio_status(), "Field Lead");
    EXPECT_EQ(upd_resp.user().profile_version(), 1U);

    ASSERT_EQ(audit_pub_->events().size(), 1U);
    EXPECT_EQ(audit_pub_->events().front().event_type, domain::AuditEventType::UserProfileUpdated);

    securecloud::auth::v1::GetUserRequest get_req;
    get_req.set_user_id(alice_id_.to_string());
    securecloud::auth::v1::GetUserResponse get_resp;
    const auto get_status = svc_->GetUser(&ctx, &get_req, &get_resp);
    ASSERT_TRUE(get_status.ok());
    EXPECT_EQ(get_resp.user().display_name(), "Alice Commander");
    EXPECT_EQ(get_resp.user().public_handle(), "alice_ops");
    EXPECT_EQ(get_resp.user().bio_status(), "Field Lead");
}

TEST_F(AuthServiceUserProfileTest, CrossUserProfileUpdateRejectedWithPermissionDenied) {
    svc_->set_caller_identity_for_testing(bob_id_, std::nullopt);

    securecloud::auth::v1::UpdateUserProfileRequest upd_req;
    upd_req.set_user_id(alice_id_.to_string());
    upd_req.set_display_name("Hijacked Name");
    securecloud::auth::v1::UpdateUserProfileResponse upd_resp;
    ::grpc::ServerContext ctx;

    const auto status = svc_->UpdateUserProfile(&ctx, &upd_req, &upd_resp);
    EXPECT_EQ(status.error_code(), ::grpc::StatusCode::PERMISSION_DENIED);
}

TEST_F(AuthServiceUserProfileTest, DuplicateHandleAndVersionConflictAndDirectoryPrivacy) {
    ::grpc::ServerContext ctx;

    // Alice claims handle "field_lead" and opts in to discovery
    svc_->set_caller_identity_for_testing(alice_id_, std::nullopt);
    securecloud::auth::v1::UpdateUserProfileRequest a_req;
    a_req.set_user_id(alice_id_.to_string());
    a_req.set_display_name("Alice Ops");
    a_req.set_public_handle("field_lead");
    a_req.set_allow_handle_discovery(true);
    securecloud::auth::v1::UpdateUserProfileResponse a_resp;
    ASSERT_TRUE(svc_->UpdateUserProfile(&ctx, &a_req, &a_resp).ok());

    // Optimistic concurrency conflict (stale expected_version = 99)
    a_req.set_expected_version(99);
    EXPECT_EQ(svc_->UpdateUserProfile(&ctx, &a_req, &a_resp).error_code(), ::grpc::StatusCode::ABORTED);

    // Bob attempting to claim same handle (case-insensitive) -> ALREADY_EXISTS
    svc_->set_caller_identity_for_testing(bob_id_, std::nullopt);
    securecloud::auth::v1::UpdateUserProfileRequest b_req;
    b_req.set_user_id(bob_id_.to_string());
    b_req.set_display_name("Bob Private");
    b_req.set_public_handle("FIELD_LEAD");
    b_req.set_allow_handle_discovery(false);
    securecloud::auth::v1::UpdateUserProfileResponse b_resp;
    EXPECT_EQ(svc_->UpdateUserProfile(&ctx, &b_req, &b_resp).error_code(), ::grpc::StatusCode::ALREADY_EXISTS);

    // Bob sets unique handle with allow_handle_discovery = false -> hidden from directory search
    b_req.set_public_handle("bob_hidden");
    ASSERT_TRUE(svc_->UpdateUserProfile(&ctx, &b_req, &b_resp).ok());

    securecloud::auth::v1::ListUserDirectoryRequest dir_req;
    dir_req.set_query("");
    dir_req.set_limit(20);
    securecloud::auth::v1::ListUserDirectoryResponse dir_resp;
    ASSERT_TRUE(svc_->ListUserDirectory(&ctx, &dir_req, &dir_resp).ok());
    ASSERT_EQ(dir_resp.users_size(), 1);
    EXPECT_EQ(dir_resp.users(0).user_id(), alice_id_.to_string());
    EXPECT_EQ(dir_resp.users(0).display_name(), "Alice Ops");
}

TEST_F(AuthServiceUserProfileTest, OversizedDisplayNameRejectedWithInvalidArgument) {
    svc_->set_caller_identity_for_testing(alice_id_, std::nullopt);
    securecloud::auth::v1::UpdateUserProfileRequest req;
    req.set_user_id(alice_id_.to_string());
    req.set_display_name(std::string(200, 'X'));
    securecloud::auth::v1::UpdateUserProfileResponse resp;
    ::grpc::ServerContext ctx;

    EXPECT_EQ(svc_->UpdateUserProfile(&ctx, &req, &resp).error_code(), ::grpc::StatusCode::INVALID_ARGUMENT);
}

} // namespace
} // namespace securecloud::auth::service
