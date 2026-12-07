#include "auth/repository/user_profile_repository.hpp"

#include "auth/domain/mappers.hpp"
#include "auth/domain/timestamp.hpp"

#include <algorithm>
#include <chrono>
#include <string>

namespace securecloud::auth::repository {

namespace {

constexpr std::string_view kFindProfileByUserIdSql =
    "SELECT user_id, display_name, public_handle, bio_status, avatar_file_id, avatar_sha256,"
    "       allow_handle_discovery, created_at, updated_at, version "
    "FROM user_profiles WHERE user_id = $1;";

constexpr std::string_view kUpsertProfileUnconditionalSql =
    "INSERT INTO user_profiles ("
    "    user_id, display_name, public_handle, bio_status, avatar_file_id, avatar_sha256,"
    "    allow_handle_discovery, created_at, updated_at, version"
    ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, 1) "
    "ON CONFLICT (user_id) DO UPDATE SET "
    "    display_name = EXCLUDED.display_name,"
    "    public_handle = EXCLUDED.public_handle,"
    "    bio_status = EXCLUDED.bio_status,"
    "    avatar_file_id = EXCLUDED.avatar_file_id,"
    "    avatar_sha256 = EXCLUDED.avatar_sha256,"
    "    allow_handle_discovery = EXCLUDED.allow_handle_discovery,"
    "    updated_at = EXCLUDED.updated_at,"
    "    version = user_profiles.version + 1 "
    "RETURNING user_id, display_name, public_handle, bio_status, avatar_file_id, avatar_sha256,"
    "          allow_handle_discovery, created_at, updated_at, version;";

constexpr std::string_view kUpdateProfileVersionedSql =
    "UPDATE user_profiles "
    "SET display_name = $2, public_handle = $3, bio_status = $4, avatar_file_id = $5, avatar_sha256 = $6,"
    "    allow_handle_discovery = $7, updated_at = $8, version = version + 1 "
    "WHERE user_id = $1 AND version = $9 "
    "RETURNING user_id, display_name, public_handle, bio_status, avatar_file_id, avatar_sha256,"
    "          allow_handle_discovery, created_at, updated_at, version;";

constexpr std::string_view kSearchDirectorySql =
    "SELECT u.user_id, u.credential_identifier, u.password_verifier, u.password_algorithm,"
    "       u.password_updated_at, u.account_status, u.created_at, u.updated_at, u.version,"
    "       p.display_name, p.public_handle, p.bio_status, p.avatar_file_id, p.avatar_sha256,"
    "       p.allow_handle_discovery, p.created_at AS p_created_at, p.updated_at AS p_updated_at,"
    "       p.version AS p_version "
    "FROM users u "
    "LEFT JOIN user_profiles p ON p.user_id = u.user_id "
    "WHERE u.account_status = 'Active' "
    "  AND COALESCE(p.allow_handle_discovery, TRUE) = TRUE "
    "  AND ($1 = '' "
    "       OR LOWER(u.credential_identifier) LIKE '%' || LOWER($1) || '%' "
    "       OR LOWER(COALESCE(p.display_name, '')) LIKE '%' || LOWER($1) || '%' "
    "       OR LOWER(COALESCE(p.public_handle, '')) LIKE '%' || LOWER($1) || '%') "
    "ORDER BY u.created_at ASC "
    "LIMIT $2;";

[[nodiscard]] domain::UserProfileEntity profile_from_row(const pqxx::row& row) {
    domain::UserProfileEntity entity;
    auto uid = domain::Uuid::from_string(row[0].as<std::string>());
    if (!uid.has_value()) {
        throw DatabaseExecutionException("Invalid UUID in user_profiles.user_id");
    }
    entity.user_id = *uid;
    entity.display_name = row[1].as<std::string>("");
    entity.public_handle = row[2].as<std::string>("");
    entity.bio_status = row[3].as<std::string>("");
    entity.avatar_file_id = row[4].as<std::string>("");
    entity.avatar_sha256 = row[5].as<std::string>("");
    entity.allow_handle_discovery = row[6].as<bool>(true);
    const auto now = std::chrono::system_clock::now();
    entity.created_at = domain::from_iso8601(row[7].as<std::string>()).value_or(now);
    entity.updated_at = domain::from_iso8601(row[8].as<std::string>()).value_or(now);
    entity.version = row[9].as<uint64_t>(1);
    return entity;
}

} // namespace

PostgresUserProfileRepository::PostgresUserProfileRepository(db::PostgresConnectionPool& pool) : pool_(pool) {}

std::optional<domain::UserProfileEntity> PostgresUserProfileRepository::find_by_user_id(const domain::Uuid& user_id) {
    auto conn = pool_.acquire();
    pqxx::work tx(*conn);
    auto res = find_by_user_id(user_id, tx);
    tx.commit();
    return res;
}

std::optional<domain::UserProfileEntity> PostgresUserProfileRepository::find_by_user_id(const domain::Uuid& user_id,
                                                                                        pqxx::transaction_base& tx) {
    try {
        auto res = db::exec_sql(tx, kFindProfileByUserIdSql, pqxx::params{user_id.to_string()});
        if (res.empty()) {
            return std::nullopt;
        }
        return profile_from_row(pqxx::row(res[0]));
    } catch (const pqxx::sql_error& ex) {
        throw DatabaseExecutionException("Failed to query user profile: " + std::string(ex.what()));
    }
}

domain::UserProfileEntity PostgresUserProfileRepository::upsert_profile(const domain::UserProfileEntity& profile,
                                                                        uint64_t expected_version) {
    auto conn = pool_.acquire();
    pqxx::work tx(*conn);
    auto res = upsert_profile(profile, expected_version, tx);
    tx.commit();
    return res;
}

domain::UserProfileEntity PostgresUserProfileRepository::upsert_profile(const domain::UserProfileEntity& profile,
                                                                        uint64_t expected_version,
                                                                        pqxx::transaction_base& tx) {
    try {
        const auto now = std::chrono::system_clock::now();
        const std::string now_iso = domain::to_iso8601(now);

        if (expected_version > 0) {
            auto upd =
                db::exec_sql(tx, kUpdateProfileVersionedSql,
                             pqxx::params{profile.user_id.to_string(), profile.display_name, profile.public_handle,
                                          profile.bio_status, profile.avatar_file_id, profile.avatar_sha256,
                                          profile.allow_handle_discovery, now_iso, expected_version});
            if (!upd.empty()) {
                return profile_from_row(pqxx::row(upd[0]));
            }
            // Check whether row exists at all (version conflict) vs missing (not found)
            auto existing = find_by_user_id(profile.user_id, tx);
            if (existing.has_value()) {
                throw OptimisticLockException("User profile version conflict for user_id: " +
                                              profile.user_id.to_string());
            }
            // No profile row yet and caller supplied expected_version == 1 -> allow initial insert below
            if (expected_version != 1) {
                throw OptimisticLockException("User profile version conflict (no existing profile) for user_id: " +
                                              profile.user_id.to_string());
            }
        }

        auto res = db::exec_sql(tx, kUpsertProfileUnconditionalSql,
                                pqxx::params{profile.user_id.to_string(), profile.display_name, profile.public_handle,
                                             profile.bio_status, profile.avatar_file_id, profile.avatar_sha256,
                                             profile.allow_handle_discovery, now_iso});
        if (res.empty()) {
            throw DatabaseExecutionException("Upsert user profile returned no rows");
        }
        return profile_from_row(pqxx::row(res[0]));
    } catch (const pqxx::unique_violation&) {
        throw DuplicateEntityException("Public handle already in use: " + profile.public_handle);
    } catch (const pqxx::foreign_key_violation&) {
        throw EntityNotFoundException("User does not exist for profile update: " + profile.user_id.to_string());
    } catch (const RepositoryException&) {
        throw;
    } catch (const pqxx::sql_error& ex) {
        throw DatabaseExecutionException("Failed to upsert user profile: " + std::string(ex.what()));
    }
}

std::vector<domain::DirectoryUserRecord> PostgresUserProfileRepository::search_directory(std::string_view query,
                                                                                         std::size_t limit) {
    const std::size_t clamped_limit = std::clamp<std::size_t>(limit == 0 ? 20U : limit, 1U, 100U);
    auto conn = pool_.acquire();
    pqxx::work tx(*conn);
    try {
        auto res = db::exec_sql(tx, kSearchDirectorySql,
                                pqxx::params{std::string(query), static_cast<int64_t>(clamped_limit)});
        std::vector<domain::DirectoryUserRecord> out;
        out.reserve(static_cast<std::size_t>(res.size()));
        const auto fallback_now = std::chrono::system_clock::now();
        for (const auto& row : res) {
            domain::DirectoryUserRecord rec;
            rec.user = domain::user_from_row(pqxx::row(row));
            if (!row[17].is_null()) {
                domain::UserProfileEntity prof;
                prof.user_id = rec.user.user_id;
                prof.display_name = row[9].as<std::string>("");
                prof.public_handle = row[10].as<std::string>("");
                prof.bio_status = row[11].as<std::string>("");
                prof.avatar_file_id = row[12].as<std::string>("");
                prof.avatar_sha256 = row[13].as<std::string>("");
                prof.allow_handle_discovery = row[14].as<bool>(true);
                prof.created_at = domain::from_iso8601(row[15].as<std::string>()).value_or(fallback_now);
                prof.updated_at = domain::from_iso8601(row[16].as<std::string>()).value_or(fallback_now);
                prof.version = row[17].as<uint64_t>(1);
                rec.profile = std::move(prof);
            }
            out.push_back(std::move(rec));
        }
        tx.commit();
        return out;
    } catch (const pqxx::sql_error& ex) {
        throw DatabaseExecutionException("Failed to search user directory: " + std::string(ex.what()));
    }
}

} // namespace securecloud::auth::repository
