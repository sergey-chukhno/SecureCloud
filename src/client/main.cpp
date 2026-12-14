#include "application/client_application.hpp"
#include "application/client_config.hpp"
#include "infrastructure/adapters/platform_telemetry_collector.hpp"
#include "infrastructure/client_logger.hpp"
#include "securecloud/common/version.hpp"
#include "ui/app_view_model.hpp"
#include "ui/diagnostics_view_model.hpp"
#include "ui/navigation_controller.hpp"
#include "ui/ui_theme.hpp"
#include "ui/window_state_manager.hpp"
#include "ui/workspace_view_model.hpp"

#include <QDir>
#include <QEventLoop>
#include <QGuiApplication>
#include <QIcon>
#include <QImage>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QSGRendererInterface>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <string_view>

int main(int argc, char* argv[]) {
    std::cout << "[SecureCloud Client] Initializing SecureCloud Client v" << securecloud::common::get_version_string()
              << "\n";

    // Check for CLI runtime flags before QGuiApplication construction
    bool isSmokeTest = false;
    bool isGalleryMode = false;
    int benchmarkIdleMs = 0;
    QString screenshotOutDir;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--smoke-test") {
            isSmokeTest = true;
        } else if (arg == "--gallery" || arg == "--style-guide") {
            isGalleryMode = true;
        } else if (arg == "--benchmark-idle-ms" && (i + 1) < argc) {
            bool ok = false;
            const int parsed = QString::fromUtf8(argv[++i]).toInt(&ok);
            if (ok && parsed > 0) {
                benchmarkIdleMs = std::clamp(parsed, 100, 30000);
            }
        } else if (arg == "--capture-screenshots" && (i + 1) < argc) {
            screenshotOutDir = QString::fromUtf8(argv[++i]);
        }
    }

    if (!screenshotOutDir.isEmpty()) {
        qputenv("QT_QPA_PLATFORM", "offscreen");
        QQuickWindow::setGraphicsApi(QSGRendererInterface::Software);
    }

    // Preserve exact fractional High-DPI scaling (125%, 150%, 200%) across macOS Retina, Windows, and Linux Wayland
    QGuiApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough);

    // Qt GUI Application initialization
    QGuiApplication app(argc, argv);
    QQuickStyle::setStyle(QStringLiteral("Basic"));
    app.setApplicationName(QStringLiteral("SecureCloud Client"));
    app.setOrganizationName(QStringLiteral("SecureCloud"));
    app.setWindowIcon(QIcon(QStringLiteral(":/icons/securecloud.png")));
    app.setApplicationVersion(
        QString::fromUtf8(securecloud::common::get_version_string().data(),
                          static_cast<qsizetype>(securecloud::common::get_version_string().size())));

    // Explicit Dependency Wiring across architectural layers
    auto config = securecloud::client::application::ClientConfig::from_environment();
    securecloud::client::application::ClientApplication clientApp(std::move(config));

    const auto init_res = clientApp.initialize();
    if (init_res.is_error()) {
        std::cerr << "[SecureCloud Client] Initialization failed: " << init_res.error().user_message() << "\n";
        return 1;
    }

    const auto start_res = clientApp.start();
    if (start_res.is_error()) {
        std::cerr << "[SecureCloud Client] Start failed: " << start_res.error().user_message() << "\n";
        return 1;
    }

    // UI Controllers and Presentation Wiring
    securecloud::client::ui::NavigationController navController;
    securecloud::client::ui::AppViewModel appViewModel(clientApp, navController);
    securecloud::client::ui::DiagnosticsViewModel diagnosticsViewModel(clientApp, navController);
    securecloud::client::ui::WorkspaceViewModel workspaceViewModel(clientApp, navController);
    securecloud::client::ui::UiTheme uiTheme;
    securecloud::client::ui::WindowStateManager windowStateManager;
    appViewModel.setWorkspaceViewModel(&workspaceViewModel);
    workspaceViewModel.setUiTheme(&uiTheme);

    QObject::connect(&appViewModel, &securecloud::client::ui::AppViewModel::emergencyWipedChanged, &workspaceViewModel,
                     [&appViewModel, &diagnosticsViewModel, &workspaceViewModel]() {
                         if (appViewModel.isDecoySession()) {
                             workspaceViewModel.enterDecoyWorkspace();
                         } else if (appViewModel.isEmergencyWiped()) {
                             diagnosticsViewModel.resetForEmergencyWipe();
                             workspaceViewModel.resetForEmergencyWipe();
                         }
                     });

    if (isGalleryMode) {
        navController.navigateTo(securecloud::client::ui::NavigationController::NavigationState::StyleGuide);
    }

    // QML Application Engine
    QQmlApplicationEngine engine;
    qmlRegisterSingletonInstance<securecloud::client::ui::UiTheme>("SecureCloud.Theme", 1, 0, "Theme", &uiTheme);
    engine.rootContext()->setContextProperty(QStringLiteral("navigationController"), &navController);
    engine.rootContext()->setContextProperty(QStringLiteral("appViewModel"), &appViewModel);
    engine.rootContext()->setContextProperty(QStringLiteral("diagnosticsViewModel"), &diagnosticsViewModel);
    engine.rootContext()->setContextProperty(QStringLiteral("workspaceViewModel"), &workspaceViewModel);
    engine.rootContext()->setContextProperty(QStringLiteral("Theme"), &uiTheme);
    engine.rootContext()->setContextProperty(QStringLiteral("windowStateManager"), &windowStateManager);

    const QUrl url(QStringLiteral("qrc:/qml/Main.qml"));
    QObject::connect(
        &engine, &QQmlApplicationEngine::objectCreated, &app,
        [url](QObject* obj, const QUrl& objUrl) {
            if (!obj && url == objUrl) {
                QCoreApplication::exit(-1);
            }
        },
        Qt::QueuedConnection);

    engine.load(url);

    if (engine.rootObjects().isEmpty()) {
        std::cerr << "[SecureCloud Client] Error: Failed to load root QML component from "
                  << url.toString().toStdString() << "\n";
        return -1;
    }

    if (benchmarkIdleMs > 0) {
        QEventLoop settleLoop;
        QTimer::singleShot(150, &settleLoop, &QEventLoop::quit);
        settleLoop.exec();

        securecloud::client::infrastructure::adapters::PlatformTelemetryCollector collector;
        (void)collector.sample();

        QEventLoop idleLoop;
        QTimer::singleShot(benchmarkIdleMs, &idleLoop, &QEventLoop::quit);
        idleLoop.exec();

        const auto idleSample = collector.sample();
        std::cout << std::fixed << std::setprecision(2) << "[SecureCloud BenchmarkIdle] idle_ms=" << benchmarkIdleMs
                  << " rss_bytes=" << idleSample.rss_bytes << " rss_mb=" << idleSample.rss_megabytes
                  << " cpu_percent=" << idleSample.cpu_percent << "\n";
        (void)clientApp.shutdown();
        return 0;
    }

    if (isSmokeTest) {
        std::cout << "[SecureCloud Client] Smoke test execution passed cleanly (QML engine loaded)\n";
        (void)clientApp.shutdown();
        return 0;
    }

    if (!screenshotOutDir.isEmpty()) {
        QDir dir(screenshotOutDir);
        if (!dir.exists()) {
            (void)dir.mkpath(QStringLiteral("."));
        }
        auto* window = qobject_cast<QQuickWindow*>(engine.rootObjects().first());
        if (!window) {
            std::cerr << "[SecureCloud Client] Root QML object is not a QQuickWindow\n";
            (void)clientApp.shutdown();
            return -1;
        }

        auto pumpEvents = [](int iterations = 12, int sleepMs = 25) {
            for (int i = 0; i < iterations; ++i) {
                QCoreApplication::processEvents();
                QThread::msleep(static_cast<unsigned long>(sleepMs));
                QCoreApplication::processEvents();
            }
        };

        auto captureWindow = [&](const QString& filename, int w, int h) {
            window->setWidth(w);
            window->setHeight(h);
            pumpEvents();
            const QImage image = window->grabWindow();
            const QString filePath = dir.filePath(filename);
            if (!image.save(filePath)) {
                std::cerr << "[SecureCloud Client] Failed to save screenshot: " << filePath.toStdString() << "\n";
            } else {
                std::cout << "[SecureCloud Client] Captured screenshot: " << filePath.toStdString() << " ("
                          << image.width() << "x" << image.height() << ")\n";
            }
        };

        // 1. Login Dark & Light at 1200x800
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("login-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("login-light-1200x800.png"), 1200, 800);

        // 2. Login Dark & Light at 960x640
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("login-dark-960x640.png"), 960, 640);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("login-light-960x640.png"), 960, 640);

        // 3. Login Validation / Error state (Dark 1200x800)
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        appViewModel.requestLogin(QStringLiteral(""), QStringLiteral(""));
        captureWindow(QStringLiteral("login-error-dark-1200x800.png"), 1200, 800);

        // 4. MFA Challenge state (Dark 1200x800)
        appViewModel.beginMfaChallenge(QStringLiteral("alice"), QStringLiteral("password123"));
        captureWindow(QStringLiteral("login-mfa-dark-1200x800.png"), 1200, 800);

        // 5. Authenticated Workspace state — Messages 4-Zone Shell (Dark & Light 1200x800)
        appViewModel.submitMfaCode(QStringLiteral("482910"));
        workspaceViewModel.setActiveSection(QStringLiteral("Messages"));
        workspaceViewModel.setInspectorOpen(true);
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-light-1200x800.png"), 1200, 800);

        // 6. Authenticated Workspace state — Contacts Directory View (Dark & Light 1200x800)
        workspaceViewModel.setActiveSection(QStringLiteral("Contacts"));
        workspaceViewModel.setInspectorOpen(true);
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-contacts-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-contacts-light-1200x800.png"), 1200, 800);

        // 6b. Key Change Security Alert (ADR-008 Banner) state
        workspaceViewModel.setActiveSection(QStringLiteral("Messages"));
        workspaceViewModel.simulatePeerKeyChange(QStringLiteral("frances.swann@securecloud.org"));
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-keychanged-dark-1200x800.png"), 1200, 800);
        workspaceViewModel.acceptAndVerifyPeerKey(QStringLiteral("frances.swann@securecloud.org"));

        // 6c. Encrypted Group Conversation & Group Encryption Roster (Dark & Light 1200x800)
        workspaceViewModel.setActiveSection(QStringLiteral("Messages"));
        workspaceViewModel.selectConversation(QStringLiteral("conv-secops"));
        workspaceViewModel.setInspectorOpen(true);
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-group-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-group-light-1200x800.png"), 1200, 800);

        // 6d. Emergency Alert Banner & Unacknowledged Message (Dark & Light 1200x800)
        workspaceViewModel.selectConversation(QStringLiteral("conv-angelina"));
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-emergency-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-emergency-light-1200x800.png"), 1200, 800);

        // 6e. Delivery Failure Simulation & Idempotent Retry Action Bar (Dark & Light 1200x800)
        workspaceViewModel.selectConversation(QStringLiteral("conv-frances"));
        workspaceViewModel.setSimulateDeliveryFailure(true);
        (void)workspaceViewModel.sendMessage(
            QStringLiteral("Critical payload broadcast — packet dropped due to simulated relay timeout."), 1);
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-failed-retry-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-failed-retry-light-1200x800.png"), 1200, 800);
        workspaceViewModel.setSimulateDeliveryFailure(false);

        // 6e-2. Offline Operation Banner & Durable Outbox Queueing (CLIENT-012, Dark & Light 1200x800)
        workspaceViewModel.setActiveSection(QStringLiteral("Messages"));
        workspaceViewModel.selectConversation(QStringLiteral("conv-frances"));
        workspaceViewModel.setSimulatedOfflineMode(true);
        (void)workspaceViewModel.sendMessage(
            QStringLiteral("Encrypted field update drafted offline — queued in SQLCipher outbox."), 1);
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-offline-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-offline-light-1200x800.png"), 1200, 800);
        workspaceViewModel.setSimulatedOfflineMode(false);

        // 6f. 1-to-1 Corina McCoy Chat & Full Inspector at Compact 1000x680 (verifying no truncation or overflow)
        workspaceViewModel.setActiveSection(QStringLiteral("Messages"));
        workspaceViewModel.selectConversation(QStringLiteral("conv-corina"));
        workspaceViewModel.setInspectorOpen(true);
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-corina-dark-1000x680.png"), 1000, 680);

        // 6f-2. 1-to-1 Frances Swann Chat at Compact 1000x680 (verifying Zone 2 group names & Zone 4 buttons)
        workspaceViewModel.selectConversation(QStringLiteral("conv-frances"));
        captureWindow(QStringLiteral("workspace-frances-dark-1000x680.png"), 1000, 680);

        // 6g. Group Creation Modal with custom transparent scrollbar
        auto* newConvModal = window->findChild<QObject*>("newConversationDialog");
        if (newConvModal) {
            newConvModal->setProperty("isGroupMode", true);
            newConvModal->setProperty("isOpen", true);
            captureWindow(QStringLiteral("workspace-group-modal-dark-1000x680.png"), 1000, 680);
            newConvModal->setProperty("isOpen", false);
        }

        // 7. Authenticated Workspace state — Encrypted Files Vault View (Dark & Light 1200x800)
        workspaceViewModel.setActiveSection(QStringLiteral("Files"));
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-files-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-files-light-1200x800.png"), 1200, 800);

        // 7. Authenticated Settings — Profile & Workstation Identity Center (CLIENT-014, Dark & Light 1200x800)
        (void)navController.navigateTo(securecloud::client::ui::NavigationController::NavigationState::Settings);
        (void)workspaceViewModel.saveUserProfile(QStringLiteral("Alice Vance (SecOps)"), QStringLiteral("alice.secops"),
                                                 QStringLiteral("Principal Cryptographer · Hardware Enclave Verified"),
                                                 true, true);
        if (auto* settingsScroll = window->findChild<QObject*>("settingsScrollView")) {
            QMetaObject::invokeMethod(settingsScroll, "scrollToTop");
        }
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("workspace-settings-dark-1200x800.png"), 1200, 800);
        captureWindow(QStringLiteral("settings-profile-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("workspace-settings-light-1200x800.png"), 1200, 800);
        captureWindow(QStringLiteral("settings-profile-light-1200x800.png"), 1200, 800);

        // 7b. Appearance & Accessibility — High-Contrast AAA + 120% Font Scale (CLIENT-014)
        (void)workspaceViewModel.applyAndSaveAppearance(1, 1.20, true);
        pumpEvents(4, 15);
        if (auto* settingsScroll = window->findChild<QObject*>("settingsScrollView")) {
            QMetaObject::invokeMethod(settingsScroll, "scrollToCard",
                                      Q_ARG(QVariant, QStringLiteral("appearanceCard")));
        }
        captureWindow(QStringLiteral("settings-high-contrast-dark-1200x800.png"), 1200, 800);

        (void)workspaceViewModel.applyAndSaveAppearance(2, 1.20, true);
        pumpEvents(4, 15);
        if (auto* settingsScroll = window->findChild<QObject*>("settingsScrollView")) {
            QMetaObject::invokeMethod(settingsScroll, "scrollToCard",
                                      Q_ARG(QVariant, QStringLiteral("appearanceCard")));
        }
        captureWindow(QStringLiteral("settings-high-contrast-light-1200x800.png"), 1200, 800);
        (void)workspaceViewModel.applyAndSaveAppearance(1, 1.0, false);

        // 7c. Network, Proxy & TLS SPKI Pinning Card (CLIENT-014, Dark & Light 1200x800)
        (void)workspaceViewModel.saveNetworkAndProxyConfig(
            false, QStringLiteral("gw.securecloud.internal"), 8443, 1, QStringLiteral("proxy.corp.internal"), 8080,
            QStringLiteral("secops-proxy"), QStringLiteral("DemoProxyPass!26"), false, QString(), true);
        (void)workspaceViewModel.inspectGatewayTlsFingerprint(QStringLiteral("gw.securecloud.internal"), 8443, true);
        if (auto* settingsScroll = window->findChild<QObject*>("settingsScrollView")) {
            QMetaObject::invokeMethod(settingsScroll, "scrollToCard",
                                      Q_ARG(QVariant, QStringLiteral("networkTlsCard")));
        }
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("settings-network-tls-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("settings-network-tls-light-1200x800.png"), 1200, 800);

        // 7d. Endpoint-Only BIP-39 Recovery Phrase Modal (12-Word Default + 3-Word Quiz, CLIENT-014)
        if (auto* recoveryModal = window->findChild<QObject*>("recoveryPhraseModal")) {
            const QVariantMap bipPayload = workspaceViewModel.generateRecoveryPhraseWords(false);
            QMetaObject::invokeMethod(recoveryModal, "openWithPayload",
                                      Q_ARG(QVariant, QVariant::fromValue(bipPayload)));
            recoveryModal->setProperty("showWords", true);
            uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
            captureWindow(QStringLiteral("settings-bip39-modal-dark-1200x800.png"), 1200, 800);

            uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
            captureWindow(QStringLiteral("settings-bip39-modal-light-1200x800.png"), 1200, 800);
            QMetaObject::invokeMethod(recoveryModal, "closeModal");
        }

        // 8. Authenticated Settings — Section 4 Login Duress Policy (CLIENT-013, Dark & Light 1200x800)
        (void)appViewModel.configureDuressPin(QStringLiteral("Autumn-Backup-42!"), 2);
        if (auto* settingsScroll = window->findChild<QObject*>("settingsScrollView")) {
            QMetaObject::invokeMethod(settingsScroll, "scrollToCard",
                                      Q_ARG(QVariant, QStringLiteral("securityPrivacyCard")));
        }
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("settings-duress-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("settings-duress-light-1200x800.png"), 1200, 800);

        // 8b. Authenticated Settings -> Advanced -> Diagnostics & Troubleshooting (CLIENT-015-T04)
        (void)navController.navigateTo(securecloud::client::ui::NavigationController::NavigationState::Diagnostics);
        diagnosticsViewModel.refreshDiagnostics();
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("diagnostics-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("diagnostics-light-1200x800.png"), 1200, 800);

        // 9. Upgraded Panic Confirmation Modal with Pre-Wipe E2EE Broadcast (CLIENT-013, Dark & Light 1200x800)
        (void)navController.navigateTo(securecloud::client::ui::NavigationController::NavigationState::MainWorkspace);
        workspaceViewModel.setActiveSection(QStringLiteral("Messages"));
        if (auto* panicModal = window->findChild<QObject*>("emergencyPanicModal")) {
            panicModal->setProperty("broadcastConversationId", QStringLiteral("conv-secops"));
            panicModal->setProperty("broadcastAlertText", QStringLiteral("PANIC WIPE INITIATED: Device compromised"));
            panicModal->setProperty("waitForBroadcastAck", true);
            panicModal->setProperty("sendPreWipeBroadcast", true);
            panicModal->setProperty("isOpen", true);
            uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
            captureWindow(QStringLiteral("panic-modal-dark-1200x800.png"), 1200, 800);

            uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
            captureWindow(QStringLiteral("panic-modal-light-1200x800.png"), 1200, 800);
            panicModal->setProperty("isOpen", false);
        }

        // 10. Post-Wipe Forensic Telemetry Confirmation Screen (CLIENT-013, Dark & Light 1200x800)
        appViewModel.triggerInstantPanicWipe(0);
        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Dark);
        captureWindow(QStringLiteral("emergency-wiped-dark-1200x800.png"), 1200, 800);

        uiTheme.setThemeMode(securecloud::client::ui::ThemeMode::Light);
        captureWindow(QStringLiteral("emergency-wiped-light-1200x800.png"), 1200, 800);

        (void)clientApp.shutdown();
        return 0;
    }

    const int exitCode = app.exec();
    (void)clientApp.shutdown();
    return exitCode;
}
