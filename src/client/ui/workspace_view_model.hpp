#pragma once

#include "application/client_application.hpp"
#include "domain/user_profile.hpp"
#include "domain/user_settings.hpp"
#include "securecloud/configuration/secret_string.hpp"
#include "ui/navigation_controller.hpp"

#include <QObject>
#include <QPointer>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

namespace securecloud::client::domain {
struct FileTransferRecord;
struct RealtimeEvent;
} // namespace securecloud::client::domain

namespace securecloud::client::ui {

class UiTheme;

/**
 * @brief Authoritative C++ presentation coordinator for the 4-zone authenticated Workspace.
 *
 * Coordinates between the declarative QML workspace (Zone 1 Navigation, Zone 2 Master List & Search,
 * Zone 3 Conversation/File Stream & Composer, Zone 4 Peer Security & Shared Files Inspector)
 * and the underlying Application Managers (MessagingManager, ContactManager, FileManager, DeviceManager).
 */
class WorkspaceViewModel : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString activeSection READ activeSection WRITE setActiveSection NOTIFY activeSectionChanged)
    Q_PROPERTY(QString searchQuery READ searchQuery WRITE setSearchQuery NOTIFY searchQueryChanged)
    Q_PROPERTY(QVariantList conversations READ conversations NOTIFY conversationsChanged)
    Q_PROPERTY(QVariantList contacts READ contacts NOTIFY contactsChanged)
    Q_PROPERTY(QVariantList fileTransfers READ fileTransfers NOTIFY fileTransfersChanged)
    Q_PROPERTY(int totalUnreadCount READ totalUnreadCount NOTIFY conversationsChanged)
    Q_PROPERTY(int activeFileTransferCount READ activeFileTransferCount NOTIFY fileTransfersChanged)

    // Selected Conversation & Peer Properties (Zone 3 & Zone 4)
    Q_PROPERTY(QString selectedConversationId READ selectedConversationId NOTIFY selectedConversationChanged)
    Q_PROPERTY(QString selectedPeerUserId READ selectedPeerUserId NOTIFY selectedConversationChanged)
    Q_PROPERTY(QString selectedPeerName READ selectedPeerName NOTIFY selectedConversationChanged)
    Q_PROPERTY(QString selectedPeerHandle READ selectedPeerHandle NOTIFY selectedConversationChanged)
    Q_PROPERTY(QString selectedPeerAvatarUrl READ selectedPeerAvatarUrl NOTIFY selectedConversationChanged)
    Q_PROPERTY(QString selectedPeerPresence READ selectedPeerPresence NOTIFY selectedConversationChanged)
    Q_PROPERTY(bool selectedPeerVerified READ selectedPeerVerified NOTIFY selectedConversationChanged)
    Q_PROPERTY(bool selectedPeerBlocked READ selectedPeerBlocked NOTIFY selectedConversationChanged)
    Q_PROPERTY(QString selectedPeerSafetyNumber READ selectedPeerSafetyNumber NOTIFY selectedConversationChanged)
    Q_PROPERTY(QString selectedPeerRoleNote READ selectedPeerRoleNote NOTIFY selectedConversationChanged)
    Q_PROPERTY(QVariantList activeMessages READ activeMessages NOTIFY activeMessagesChanged)
    Q_PROPERTY(QVariantList sharedFilesForSelectedPeer READ sharedFilesForSelectedPeer NOTIFY fileTransfersChanged)

    // Group & Multi-Party Conversation Bindings (CLIENT-004-T02 / CLIENT-004-T04)
    Q_PROPERTY(bool selectedConversationIsGroup READ selectedConversationIsGroup NOTIFY selectedConversationChanged)
    Q_PROPERTY(int selectedConversationParticipantCount READ selectedConversationParticipantCount NOTIFY
                   selectedConversationChanged)
    Q_PROPERTY(int selectedConversationDeviceFanoutCount READ selectedConversationDeviceFanoutCount NOTIFY
                   selectedConversationChanged)
    Q_PROPERTY(QVariantList selectedConversationParticipants READ selectedConversationParticipants NOTIFY
                   selectedConversationChanged)
    Q_PROPERTY(bool selectedGroupAllVerified READ selectedGroupAllVerified NOTIFY selectedConversationChanged)
    Q_PROPERTY(int selectedGroupUnverifiedCount READ selectedGroupUnverifiedCount NOTIFY selectedConversationChanged)
    Q_PROPERTY(int selectedGroupKeyEpoch READ selectedGroupKeyEpoch NOTIFY selectedConversationChanged)
    Q_PROPERTY(bool localUserIsGroupAdmin READ localUserIsGroupAdmin NOTIFY selectedConversationChanged)

    // ADR-008 Identity Key Change State & Warning Banner (CLIENT-004-T02)
    Q_PROPERTY(bool selectedPeerKeyChanged READ selectedPeerKeyChanged NOTIFY selectedConversationChanged)
    Q_PROPERTY(
        QString selectedPeerKeyChangedHandle READ selectedPeerKeyChangedHandle NOTIFY selectedConversationChanged)

    // ADR-007 Emergency Acknowledgement & Status (CLIENT-004-T02)
    Q_PROPERTY(int unacknowledgedEmergencyCount READ unacknowledgedEmergencyCount NOTIFY selectedConversationChanged)
    Q_PROPERTY(bool isLoadingMessages READ isLoadingMessages NOTIFY loadingMessagesChanged)
    Q_PROPERTY(bool deliveryFailureSimulated READ deliveryFailureSimulated WRITE setDeliveryFailureSimulated NOTIFY
                   deliveryFailureSimulatedChanged)
    Q_PROPERTY(bool readReceiptsEnabled READ readReceiptsEnabled WRITE setReadReceiptsEnabled NOTIFY
                   readReceiptsEnabledChanged)

    // Offline Operation & Catch-Up Sync State (CLIENT-012-T05)
    Q_PROPERTY(QString connectivityState READ connectivityState NOTIFY connectivityStateChanged)
    Q_PROPERTY(bool isOffline READ isOffline NOTIFY connectivityStateChanged)
    Q_PROPERTY(bool isSyncing READ isSyncing NOTIFY connectivityStateChanged)
    Q_PROPERTY(int pendingOutboxCount READ pendingOutboxCount NOTIFY pendingOutboxCountChanged)
    Q_PROPERTY(QString syncStatusSummary READ syncStatusSummary NOTIFY connectivityStateChanged)

    // Selected File Transfer Properties (when activeSection == "Files")
    Q_PROPERTY(QString selectedTransferId READ selectedTransferId NOTIFY selectedTransferChanged)
    Q_PROPERTY(QVariantMap selectedTransferDetails READ selectedTransferDetails NOTIFY selectedTransferChanged)

    // Right-Hand Inspector Drawer State (Zone 4)
    Q_PROPERTY(bool isInspectorOpen READ isInspectorOpen WRITE setInspectorOpen NOTIFY inspectorOpenChanged)

    // Outbound Composer Priority State (ADR-007: 1 = Normal, 2 = Urgent, 3 = Emergency)
    Q_PROPERTY(int composerPriority READ composerPriority WRITE setComposerPriority NOTIFY composerPriorityChanged)
    Q_PROPERTY(QString composerPriorityLabel READ composerPriorityLabel NOTIFY composerPriorityChanged)

    // Device Trust, Crypto Identity & MFA Policy State (Settings View)
    Q_PROPERTY(QVariantList devices READ devices NOTIFY devicesChanged)
    Q_PROPERTY(int pendingDeviceCount READ pendingDeviceCount NOTIFY devicesChanged)
    Q_PROPERTY(QVariantMap localDeviceIdentity READ localDeviceIdentity NOTIFY localDeviceIdentityChanged)
    Q_PROPERTY(int prekeyCount READ prekeyCount NOTIFY localDeviceIdentityChanged)
    Q_PROPERTY(QString prekeyHealthStatus READ prekeyHealthStatus NOTIFY localDeviceIdentityChanged)
    Q_PROPERTY(bool mfaRequiredOnLogin READ mfaRequiredOnLogin WRITE setMfaRequiredOnLogin NOTIFY mfaPolicyChanged)
    Q_PROPERTY(bool hardwareKeyEnforced READ hardwareKeyEnforced WRITE setHardwareKeyEnforced NOTIFY mfaPolicyChanged)
    Q_PROPERTY(QString totpEnrollmentSecret READ totpEnrollmentSecret NOTIFY mfaPolicyChanged)

    // User Profile & Discovery Privacy Bindings (CLIENT-014-T06)
    Q_PROPERTY(QString profileDisplayName READ profileDisplayName NOTIFY profileSettingsChanged)
    Q_PROPERTY(QString profileHandle READ profileHandle NOTIFY profileSettingsChanged)
    Q_PROPERTY(QString profileBio READ profileBio NOTIFY profileSettingsChanged)
    Q_PROPERTY(QString profileAvatarFileId READ profileAvatarFileId NOTIFY profileSettingsChanged)
    Q_PROPERTY(QString profileAvatarSha256 READ profileAvatarSha256 NOTIFY profileSettingsChanged)
    Q_PROPERTY(QString profileAvatarImageUrl READ profileAvatarImageUrl NOTIFY profileSettingsChanged)
    Q_PROPERTY(bool profileShareAvatarWithContacts READ profileShareAvatarWithContacts WRITE
                   setProfileShareAvatarWithContacts NOTIFY profileSettingsChanged)
    Q_PROPERTY(bool profileAllowDiscovery READ profileAllowDiscovery NOTIFY profileSettingsChanged)
    Q_PROPERTY(QString profileSyncStatusText READ profileSyncStatusText NOTIFY profileSettingsChanged)

    // Appearance & Accessibility Bindings (CLIENT-014-T06)
    Q_PROPERTY(int themeMode READ themeMode NOTIFY appearanceSettingsChanged)
    Q_PROPERTY(double fontScale READ fontScale NOTIFY appearanceSettingsChanged)
    Q_PROPERTY(bool highContrastEnabled READ highContrastEnabled NOTIFY appearanceSettingsChanged)

    // Network, Proxy & TLS Pinning Bindings (CLIENT-014-T06)
    Q_PROPERTY(bool useLiveGatewayTransport READ useLiveGatewayTransport NOTIFY networkSettingsChanged)
    Q_PROPERTY(QString gatewayHost READ gatewayHost NOTIFY networkSettingsChanged)
    Q_PROPERTY(int gatewayPort READ gatewayPort NOTIFY networkSettingsChanged)
    Q_PROPERTY(int proxyType READ proxyType NOTIFY networkSettingsChanged)
    Q_PROPERTY(QString proxyHost READ proxyHost NOTIFY networkSettingsChanged)
    Q_PROPERTY(int proxyPort READ proxyPort NOTIFY networkSettingsChanged)
    Q_PROPERTY(QString proxyUsername READ proxyUsername NOTIFY networkSettingsChanged)
    Q_PROPERTY(bool hasProxyPassword READ hasProxyPassword NOTIFY networkSettingsChanged)
    Q_PROPERTY(QString tlsPinnedFingerprint READ tlsPinnedFingerprint NOTIFY networkSettingsChanged)
    Q_PROPERTY(bool tlsEnforceStrictPinning READ tlsEnforceStrictPinning NOTIFY networkSettingsChanged)
    Q_PROPERTY(QVariantMap tlsLastInspectedInfo READ tlsLastInspectedInfo NOTIFY networkSettingsChanged)
    Q_PROPERTY(bool tlsPinMatches READ tlsPinMatches NOTIFY networkSettingsChanged)

    // Disappearing Timers & Endpoint-Only BIP-39 Recovery Bindings (CLIENT-014-T06)
    Q_PROPERTY(
        qint64 defaultDisappearingTtlSeconds READ defaultDisappearingTtlSeconds NOTIFY privacySecuritySettingsChanged)
    Q_PROPERTY(qint64 activeConversationDisappearingTtlSeconds READ activeConversationDisappearingTtlSeconds NOTIFY
                   privacySecuritySettingsChanged)
    Q_PROPERTY(bool recoveryPhraseVerified READ recoveryPhraseVerified NOTIFY privacySecuritySettingsChanged)
    Q_PROPERTY(QString recoveryPhraseStatusText READ recoveryPhraseStatusText NOTIFY privacySecuritySettingsChanged)
    Q_PROPERTY(QVariantList pendingRecoveryChallengeIndices READ pendingRecoveryChallengeIndices NOTIFY
                   privacySecuritySettingsChanged)

  public:
    WorkspaceViewModel(application::ClientApplication& app, NavigationController& nav_controller,
                       QObject* parent = nullptr);
    ~WorkspaceViewModel() override;

    WorkspaceViewModel(const WorkspaceViewModel&) = delete;
    WorkspaceViewModel& operator=(const WorkspaceViewModel&) = delete;

    [[nodiscard]] QString activeSection() const;
    void setActiveSection(const QString& section);

    [[nodiscard]] QString searchQuery() const { return search_query_; }
    void setSearchQuery(const QString& query);

    [[nodiscard]] QVariantList conversations() const;
    [[nodiscard]] QVariantList contacts() const;
    [[nodiscard]] QVariantList fileTransfers() const;
    [[nodiscard]] int totalUnreadCount() const noexcept;
    [[nodiscard]] int activeFileTransferCount() const noexcept;

    [[nodiscard]] QString selectedConversationId() const { return selected_conversation_id_; }
    [[nodiscard]] QString selectedPeerUserId() const;
    [[nodiscard]] QString selectedPeerName() const;
    [[nodiscard]] QString selectedPeerHandle() const;
    [[nodiscard]] QString selectedPeerAvatarUrl() const;
    [[nodiscard]] QString selectedPeerPresence() const;
    [[nodiscard]] bool selectedPeerVerified() const;
    [[nodiscard]] bool selectedPeerBlocked() const;
    [[nodiscard]] QString selectedPeerSafetyNumber() const;
    [[nodiscard]] QString selectedPeerRoleNote() const;
    [[nodiscard]] QVariantList activeMessages() const;
    [[nodiscard]] QVariantList sharedFilesForSelectedPeer() const;

    // Group & Multi-Party Conversation Getters (CLIENT-004-T02)
    [[nodiscard]] bool selectedConversationIsGroup() const;
    [[nodiscard]] int selectedConversationParticipantCount() const;
    [[nodiscard]] int selectedConversationDeviceFanoutCount() const;
    [[nodiscard]] QVariantList selectedConversationParticipants() const;
    [[nodiscard]] bool selectedGroupAllVerified() const;
    [[nodiscard]] int selectedGroupUnverifiedCount() const;
    [[nodiscard]] int selectedGroupKeyEpoch() const;
    [[nodiscard]] bool localUserIsGroupAdmin() const;

    // ADR-008 Key Changed & Emergency State Getters
    [[nodiscard]] bool selectedPeerKeyChanged() const;
    [[nodiscard]] QString selectedPeerKeyChangedHandle() const;
    [[nodiscard]] int unacknowledgedEmergencyCount() const;
    [[nodiscard]] bool isLoadingMessages() const noexcept { return is_loading_messages_; }
    [[nodiscard]] bool deliveryFailureSimulated() const noexcept { return delivery_failure_simulated_; }
    void setDeliveryFailureSimulated(bool simulated);
    [[nodiscard]] bool readReceiptsEnabled() const;
    void setReadReceiptsEnabled(bool enabled);

    // Offline Operation & Catch-Up Sync Getters (CLIENT-012-T05)
    [[nodiscard]] QString connectivityState() const;
    [[nodiscard]] bool isOffline() const;
    [[nodiscard]] bool isSyncing() const;
    [[nodiscard]] int pendingOutboxCount() const;
    [[nodiscard]] QString syncStatusSummary() const;

    [[nodiscard]] QString selectedTransferId() const { return selected_transfer_id_; }
    [[nodiscard]] QVariantMap selectedTransferDetails() const;

    [[nodiscard]] bool isInspectorOpen() const noexcept { return is_inspector_open_; }
    Q_INVOKABLE void setInspectorOpen(bool open);

    [[nodiscard]] int composerPriority() const noexcept { return composer_priority_; }
    void setComposerPriority(int priority);
    [[nodiscard]] QString composerPriorityLabel() const;
    Q_INVOKABLE void cycleComposerPriority();

    [[nodiscard]] QVariantList devices() const;
    [[nodiscard]] int pendingDeviceCount() const noexcept;
    [[nodiscard]] QVariantMap localDeviceIdentity() const;
    [[nodiscard]] int prekeyCount() const noexcept { return local_prekey_count_; }
    [[nodiscard]] QString prekeyHealthStatus() const { return local_prekey_health_; }
    [[nodiscard]] bool mfaRequiredOnLogin() const noexcept { return mfa_required_on_login_; }
    void setMfaRequiredOnLogin(bool required);
    [[nodiscard]] bool hardwareKeyEnforced() const noexcept { return hardware_key_enforced_; }
    void setHardwareKeyEnforced(bool enforced);
    [[nodiscard]] QString totpEnrollmentSecret() const { return totp_enrollment_secret_; }
    [[nodiscard]] Q_INVOKABLE QVariantMap hardwareAttestationInfo() const;

    void setUiTheme(UiTheme* theme) noexcept;

    // Profile, Appearance, Network, Disappearing Timer & Recovery Getters (CLIENT-014-T06)
    [[nodiscard]] QString profileDisplayName() const;
    [[nodiscard]] QString profileHandle() const;
    [[nodiscard]] QString profileBio() const;
    [[nodiscard]] QString profileAvatarFileId() const;
    [[nodiscard]] QString profileAvatarSha256() const;
    [[nodiscard]] QString profileAvatarImageUrl() const { return profile_avatar_image_url_; }
    [[nodiscard]] bool profileShareAvatarWithContacts() const noexcept { return profile_share_avatar_with_contacts_; }
    void setProfileShareAvatarWithContacts(bool enabled);
    [[nodiscard]] bool profileAllowDiscovery() const noexcept { return profile_.allow_handle_discovery; }
    [[nodiscard]] QString profileSyncStatusText() const { return profile_sync_status_text_; }

    [[nodiscard]] int themeMode() const noexcept { return settings_.theme_mode; }
    [[nodiscard]] double fontScale() const noexcept { return settings_.font_scale; }
    [[nodiscard]] bool highContrastEnabled() const noexcept { return settings_.high_contrast_enabled; }

    [[nodiscard]] bool useLiveGatewayTransport() const noexcept { return settings_.use_live_gateway_transport; }
    [[nodiscard]] QString gatewayHost() const;
    [[nodiscard]] int gatewayPort() const noexcept { return static_cast<int>(settings_.tls.custom_gateway_port); }
    [[nodiscard]] int proxyType() const noexcept { return static_cast<int>(settings_.proxy.type); }
    [[nodiscard]] QString proxyHost() const;
    [[nodiscard]] int proxyPort() const noexcept { return static_cast<int>(settings_.proxy.port); }
    [[nodiscard]] QString proxyUsername() const;
    [[nodiscard]] bool hasProxyPassword() const;
    [[nodiscard]] QString tlsPinnedFingerprint() const;
    [[nodiscard]] bool tlsEnforceStrictPinning() const noexcept { return settings_.tls.enforce_strict_pinning; }
    [[nodiscard]] QVariantMap tlsLastInspectedInfo() const { return tls_last_inspected_info_; }
    [[nodiscard]] bool tlsPinMatches() const noexcept { return tls_pin_matches_; }

    [[nodiscard]] qint64 defaultDisappearingTtlSeconds() const noexcept;
    [[nodiscard]] qint64 activeConversationDisappearingTtlSeconds() const;
    [[nodiscard]] bool recoveryPhraseVerified() const;
    [[nodiscard]] QString recoveryPhraseStatusText() const;
    [[nodiscard]] QVariantList pendingRecoveryChallengeIndices() const;

    // Existing Invokables
    Q_INVOKABLE void selectConversation(const QString& conversationId);
    Q_INVOKABLE void selectContact(const QString& peerUserId);
    Q_INVOKABLE void selectTransfer(const QString& transferId);
    Q_INVOKABLE void toggleInspector();
    Q_INVOKABLE bool sendMessage(const QString& plaintext, int priority = 0);
    Q_INVOKABLE QString stageEncryptedFileTransfer(const QString& fileName, qint64 fileSizeBytes = 2457600);
    Q_INVOKABLE QString uploadLocalFile(const QString& localFilePathOrUrl);
    Q_INVOKABLE bool downloadEncryptedFile(const QString& transferId, const QString& destinationPathOrUrl);
    Q_INVOKABLE bool pauseFileTransfer(const QString& transferId);
    Q_INVOKABLE bool resumeFileTransfer(const QString& transferId);
    Q_INVOKABLE bool cancelFileTransfer(const QString& transferId);
    Q_INVOKABLE void togglePeerVerified(const QString& peerUserId);
    Q_INVOKABLE void togglePeerBlocked(const QString& peerUserId);
    Q_INVOKABLE bool approveDevice(const QString& deviceId);
    Q_INVOKABLE bool revokeDevice(const QString& deviceId);
    Q_INVOKABLE QString pairNewDevice(const QString& displayName);
    Q_INVOKABLE void rotateSignedPrekey();
    Q_INVOKABLE void refreshPrekeyInventory();
    Q_INVOKABLE bool replenishPrekeys(int batchSize = 50);
    Q_INVOKABLE void regenerateTotpSecret();
    Q_INVOKABLE void resetForEmergencyWipe();
    Q_INVOKABLE void enterDecoyWorkspace();

    // New Invokables for CLIENT-004-T02
    // Contacts Directory Management
    Q_INVOKABLE bool addContact(const QString& handle, const QString& displayName, const QString& roleNote,
                                const QString& safetyNumber = QString());
    Q_INVOKABLE bool updateContactProfile(const QString& userId, const QString& displayName, const QString& roleNote);
    Q_INVOKABLE bool removeContact(const QString& userId);
    Q_INVOKABLE void simulatePeerKeyChange(const QString& userId);
    Q_INVOKABLE void acceptAndVerifyPeerKey(const QString& userId);

    // Contact Directory, Verification & Blocking (CLIENT-008-T05)
    Q_INVOKABLE bool addContactByHandle(const QString& handle, const QString& displayName = QString(),
                                        const QString& roleNote = QString());
    Q_INVOKABLE bool verifyContactSafetyNumber(const QString& userId, bool verified);
    Q_INVOKABLE bool blockContact(const QString& userId, bool blocked);
    Q_INVOKABLE void syncContacts();
    Q_INVOKABLE bool acknowledgeKeyChange(const QString& userId);

    // Group Conversations Management
    Q_INVOKABLE QString createDirectConversation(const QString& peerUserId);
    Q_INVOKABLE QString createGroupConversation(const QString& groupTitle, const QVariantList& participantUserIds);
    Q_INVOKABLE bool addParticipantToActiveGroup(const QString& userId);
    Q_INVOKABLE bool removeParticipantFromActiveGroup(const QString& userId);
    Q_INVOKABLE bool leaveActiveGroup();

    // Message Retry & Emergency Acknowledgement
    Q_INVOKABLE bool retryFailedMessage(const QString& messageId);
    Q_INVOKABLE bool discardFailedMessage(const QString& messageId);
    Q_INVOKABLE void setSimulateDeliveryFailure(bool enabled);
    Q_INVOKABLE bool acknowledgeEmergencyMessage(const QString& messageId);
    Q_INVOKABLE void clearSearchQuery();
    Q_INVOKABLE void reloadFromLocalStore();
    Q_INVOKABLE void setSimulatedOfflineMode(bool offline);
    Q_INVOKABLE bool triggerCatchUpSync();

    // Settings, Profile, Accessibility, Proxy/TLS & Endpoint BIP-39 Invokables (CLIENT-014-T06)
    Q_INVOKABLE bool saveUserProfile(const QString& displayName, const QString& handle, const QString& bio,
                                     bool allowDiscovery, bool syncToGateway = true);
    Q_INVOKABLE bool uploadAvatarImage(const QString& filePathOrUrl);
    Q_INVOKABLE bool refreshUserProfile();
    Q_INVOKABLE bool applyAndSaveAppearance(int themeMode, double fontScale, bool highContrast);
    Q_INVOKABLE bool saveNetworkAndProxyConfig(bool useLiveTransport, const QString& gatewayHost, int gatewayPort,
                                               int proxyType, const QString& proxyHost, int proxyPort,
                                               const QString& proxyUsername, const QString& proxyPassword,
                                               bool clearProxyPassword, const QString& pinnedSpki,
                                               bool enforceStrictPinning);
    Q_INVOKABLE QVariantMap inspectGatewayTlsFingerprint(const QString& host = QString(), int port = 0,
                                                         bool savePin = false);
    Q_INVOKABLE bool setDefaultDisappearingTimer(qint64 ttlSeconds);
    Q_INVOKABLE bool setConversationDisappearingTimer(const QString& conversationId, qint64 ttlSeconds);
    Q_INVOKABLE QVariantMap generateRecoveryPhraseWords(bool use24Words = false);
    Q_INVOKABLE bool confirmRecoveryPhraseChallenge(const QVariantList& wordIndices, const QVariantList& userWords);
    Q_INVOKABLE bool verifyRecoveryPhraseInput(const QString& wordsText);
    Q_INVOKABLE void clearPendingRecoveryPhrase();

  signals:
    void activeSectionChanged();
    void searchQueryChanged();
    void conversationsChanged();
    void contactsChanged();
    void fileTransfersChanged();
    void selectedConversationChanged();
    void activeMessagesChanged();
    void selectedTransferChanged();
    void inspectorOpenChanged();
    void composerPriorityChanged();
    void devicesChanged();
    void localDeviceIdentityChanged();
    void mfaPolicyChanged();
    void loadingMessagesChanged();
    void deliveryFailureSimulatedChanged();
    void readReceiptsEnabledChanged();
    void connectivityStateChanged();
    void pendingOutboxCountChanged();
    void profileSettingsChanged();
    void appearanceSettingsChanged();
    void networkSettingsChanged();
    void privacySecuritySettingsChanged();
    void workspaceError(const QString& message);

  private:
    struct ConversationEntry {
        QString conversationId;
        QString peerUserId;
        QString peerDisplayName;
        QString peerHandle;
        QString presence;
        bool isVerified{false};
        bool isBlocked{false};
        QString safetyNumber;
        QString roleNote;
        QString lastMessagePreview;
        QString timestampText;
        int unreadCount{0};
        int lastMessagePriority{1}; // 1 = Normal, 2 = Urgent, 3 = Emergency
        bool isGroup{false};
        std::vector<QString> participantUserIds;
        int authorizedDeviceCount{1};
        QString verificationStatus{QStringLiteral("Verified")};
        int senderKeyEpoch{1};
        qint64 disappearingTtlSeconds{0};
    };

    struct MessageEntry {
        QString messageId;
        QString conversationId;
        QString senderName;
        bool isSelf{false};
        QString text;
        QString timestampText;
        QString dateGroup;
        QString deliveryState;
        bool isFileTransfer{false};
        QString transferId;
        QString fileName;
        QString fileSizeText;
        QString cipherSuite;
        QString sha256Short;
        int priority{1}; // 1 = Normal, 2 = Urgent, 3 = Emergency
        QString idempotencyKey;
        bool emergencyAcknowledged{false};
    };

    struct FileTransferEntry {
        QString transferId;
        QString conversationId;
        QString peerUserId;
        QString peerDisplayName;
        QString fileName;
        qint64 fileSizeBytes{0};
        QString fileSizeText;
        QString cipherSuite;
        QString sha256Short;
        QString direction;  // "Outbound" or "Inbound"
        QString statusText; // "Encrypted & Verified", "Streaming Chunks", "Cancelled"
        QString timestampText;
        QString fileId{};
        QString localPath{};
        QString status{QStringLiteral("Completed")};
        int progressPercent{100};
        int completedChunks{1};
        int totalChunks{1};
        QString errorMessage{};
        bool canPause{false};
        bool canResume{false};
        bool canDownload{false};
        bool canCancel{true};
    };

    struct DeviceEntry {
        QString deviceId;
        QString displayName;
        QString platformInfo;
        QString identityKeyHex;
        QString fingerprint;
        QString signedPrekeyId;
        QString prekeySignatureHex;
        QString status; // "Authorized", "Pending", "Revoked"
        QString lastSeenText;
        bool isCurrentDevice{false};
        bool isVerified{false};
    };

    void seedDefaultWorkspaceData();
    void hydrateFromLocalStore();
    void hydrateSettingsAndProfile();
    void syncUiThemeFromSettings();
    bool persistCurrentSettings();
    void pollLiveSync();
    void markSelectedConversationReadIfActive();
    [[nodiscard]] static QString stripUrlScheme(const QString& urlOrHost);
    void handleRealtimeEvent(const domain::RealtimeEvent& event);
    void applyFileTransferUpdate(const domain::FileTransferRecord& record);
    [[nodiscard]] FileTransferEntry buildTransferEntry(const domain::FileTransferRecord& record) const;
    [[nodiscard]] QVariantMap buildTransferMap(const FileTransferEntry& tx, bool includeSelected) const;
    [[nodiscard]] QString resolvePeerDisplayName(const QString& conversationId, const domain::UserId& peerUserId) const;
    void appendDispatchedFileMessage(ConversationEntry& conv, const domain::Message& msg, const QString& transferId,
                                     const QString& fileName, const QString& fileSizeText, const QString& cipherSuite,
                                     const QString& sha256Short);
    [[nodiscard]] domain::UserId localUserId() const;
    [[nodiscard]] domain::DeviceId localDeviceId() const;
    [[nodiscard]] const ConversationEntry* findConversation(const QString& conversationId) const;
    [[nodiscard]] ConversationEntry* findConversationMutable(const QString& conversationId);
    [[nodiscard]] bool matchesQuery(const QString& candidate) const;
    [[nodiscard]] QString resolveTargetPeerUserId(const QString& userId) const;
    static QString normalizeLocalPath(const QString& pathOrUrl);
    static QString formatShortHash(const std::string& hexHash);
    static QString formatFileSize(qint64 bytes);
    static QString priorityToLabel(int priority);

    application::ClientApplication& app_;
    NavigationController& nav_controller_;
    QString search_query_;
    QString selected_conversation_id_;
    QString selected_transfer_id_;
    bool is_inspector_open_{true};
    int composer_priority_{1};
    int next_msg_seq_{100};
    int next_file_seq_{10};
    int next_device_seq_{4};
    int prekey_epoch_{14};
    int local_prekey_count_{100};
    QString local_prekey_health_{QStringLiteral("Healthy")};
    bool mfa_required_on_login_{true};
    bool hardware_key_enforced_{true};
    bool is_loading_messages_{false};
    bool delivery_failure_simulated_{false};
    uint64_t realtime_sub_id_{0};
    uint64_t connectivity_sub_id_{0};
    QTimer live_sync_timer_;
    int64_t last_presence_heartbeat_ms_{0};
    std::unordered_map<std::string, QString> peer_presence_cache_;
    std::unordered_map<std::string, QString> peer_handle_cache_;
    std::unordered_map<std::string, QString> peer_avatar_urls_;
    std::unordered_map<std::string, std::string> peer_avatar_sha256s_;
    void ingestPeerAvatarKeyEnvelope(const domain::AvatarKeyEnvelope& env);
    [[nodiscard]] QString peerAvatarUrlForUser(const QString& userId) const;
    [[nodiscard]] QString peerHandleForUser(const QString& userId, const QString& fallback) const;
    QString totp_enrollment_secret_{QStringLiteral("JBSWY3DPEHPK3PXP · SHA-256 (6-digit / 30s)")};

    std::vector<ConversationEntry> conversations_;
    std::vector<MessageEntry> messages_;
    std::vector<FileTransferEntry> file_transfers_;
    std::vector<DeviceEntry> devices_;

    QPointer<UiTheme> ui_theme_;
    domain::UserSettings settings_{};
    domain::UserProfile profile_{};
    QString profile_avatar_image_url_;
    bool profile_share_avatar_with_contacts_{false};
    QString profile_sync_status_text_{QStringLiteral("Local Profile")};
    QVariantMap tls_last_inspected_info_{};
    bool tls_pin_matches_{true};
    std::optional<common::configuration::SecretString> pending_recovery_mnemonic_;
    std::vector<std::size_t> pending_recovery_challenge_indices_;
};

} // namespace securecloud::client::ui
