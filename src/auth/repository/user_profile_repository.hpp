#pragma once

#include "auth/db/postgres_connection_pool.hpp"
#include "auth/domain/entities.hpp"
#include "auth/repository/exceptions.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <pqxx/pqxx>
#include <string_view>
#include <vector>

namespace securecloud::auth::repository {

/// Abstract interface contract for server-backed user profile persistence (AUTH-011).
class IUserProfileRepository {
  public:
    virtual ~IUserProfileRepository() = default;

    [[nodiscard]] virtual std::optional<domain::UserProfileEntity> find_by_user_id(const domain::Uuid& user_id) = 0;
    [[nodiscard]] virtual std::optional<domain::UserProfileEntity> find_by_user_id(const domain::Uuid& user_id,
                                                                                   pqxx::transaction_base& tx) = 0;

    /// Inserts or updates a user's public profile.
    /// When expected_version > 0, enforces optimistic concurrency (throws ConcurrencyConflictException on mismatch).
    [[nodiscard]] virtual domain::UserProfileEntity upsert_profile(const domain::UserProfileEntity& profile,
                                                                   uint64_t expected_version = 0) = 0;
    [[nodiscard]] virtual domain::UserProfileEntity
    upsert_profile(const domain::UserProfileEntity& profile, uint64_t expected_version, pqxx::transaction_base& tx) = 0;

    /// Searches active, discoverable users matching query against display_name, public_handle, or
    /// credential_identifier.
    [[nodiscard]] virtual std::vector<domain::DirectoryUserRecord> search_directory(std::string_view query,
                                                                                    std::size_t limit) = 0;
};

/// PostgreSQL-backed implementation of IUserProfileRepository using libpqxx and connection pooling.
class PostgresUserProfileRepository : public IUserProfileRepository {
  public:
    explicit PostgresUserProfileRepository(db::PostgresConnectionPool& pool);

    [[nodiscard]] std::optional<domain::UserProfileEntity> find_by_user_id(const domain::Uuid& user_id) override;
    [[nodiscard]] std::optional<domain::UserProfileEntity> find_by_user_id(const domain::Uuid& user_id,
                                                                           pqxx::transaction_base& tx) override;

    [[nodiscard]] domain::UserProfileEntity upsert_profile(const domain::UserProfileEntity& profile,
                                                           uint64_t expected_version = 0) override;
    [[nodiscard]] domain::UserProfileEntity upsert_profile(const domain::UserProfileEntity& profile,
                                                           uint64_t expected_version,
                                                           pqxx::transaction_base& tx) override;

    [[nodiscard]] std::vector<domain::DirectoryUserRecord> search_directory(std::string_view query,
                                                                            std::size_t limit) override;

  private:
    db::PostgresConnectionPool& pool_;
};

} // namespace securecloud::auth::repository
