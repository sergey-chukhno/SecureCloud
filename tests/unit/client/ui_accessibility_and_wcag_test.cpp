#include "application/client_application.hpp"
#include "application/client_config.hpp"
#include "ui/app_view_model.hpp"
#include "ui/diagnostics_view_model.hpp"
#include "ui/navigation_controller.hpp"
#include "ui/ui_theme.hpp"
#include "ui/window_state_manager.hpp"
#include "ui/workspace_view_model.hpp"

#include <QColor>
#include <QCoreApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <gtest/gtest.h>
#include <iostream>
#include <string>
#include <vector>

namespace securecloud::client::ui::test {
namespace {

/// Computes W3C WCAG 2.1 relative luminance for an sRGB color.
double relative_luminance(const QString& hex_color) {
    const QColor c(hex_color);
    EXPECT_TRUE(c.isValid()) << "Invalid hex color token: " << hex_color.toStdString();
    auto linearize = [](double channel) {
        return (channel <= 0.03928) ? (channel / 12.92) : std::pow((channel + 0.055) / 1.055, 2.4);
    };
    const double r = linearize(static_cast<double>(c.redF()));
    const double g = linearize(static_cast<double>(c.greenF()));
    const double b = linearize(static_cast<double>(c.blueF()));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/// Computes W3C WCAG 2.1 contrast ratio in [1.0, 21.0].
double wcag_contrast_ratio(const QString& fg, const QString& bg) {
    const double l1 = relative_luminance(fg);
    const double l2 = relative_luminance(bg);
    const double lighter = std::max(l1, l2);
    const double darker = std::min(l1, l2);
    return (lighter + 0.05) / (darker + 0.05);
}

struct A11yQmlWarningCapture {
    inline static std::vector<std::string> warnings;
    inline static QtMessageHandler previous{nullptr};

    static void handler(QtMsgType type, const QMessageLogContext& context, const QString& msg) {
        if (type == QtWarningMsg || type == QtCriticalMsg || type == QtFatalMsg) {
            const std::string category = (context.category != nullptr) ? std::string(context.category) : std::string{};
            const std::string text = msg.toStdString();
            if (category.find("qt.qpa.fonts") == std::string::npos && text.find("qt.qpa.fonts") == std::string::npos &&
                text.find("Populating font family aliases") == std::string::npos) {
                warnings.push_back(text);
            }
        }
        if (previous != nullptr) {
            previous(type, context, msg);
        }
    }
};

struct ScopedA11yQmlWarningCapture {
    ScopedA11yQmlWarningCapture() {
        A11yQmlWarningCapture::warnings.clear();
        A11yQmlWarningCapture::previous = qInstallMessageHandler(&A11yQmlWarningCapture::handler);
    }
    ~ScopedA11yQmlWarningCapture() { qInstallMessageHandler(A11yQmlWarningCapture::previous); }
};

TEST(UiAccessibilityAndWcagTest, StandardDarkAndLightPalettesMeetWcag21AA) {
    UiTheme theme;
    theme.setHighContrastEnabled(false);

    for (const ThemeMode mode : {ThemeMode::Dark, ThemeMode::Light}) {
        theme.setThemeMode(mode);
        const char* mode_name = (mode == ThemeMode::Dark) ? "Dark" : "Light";

        const double primary_on_bg = wcag_contrast_ratio(theme.textPrimary(), theme.backgroundPrimary());
        const double secondary_on_bg = wcag_contrast_ratio(theme.textSecondary(), theme.backgroundPrimary());
        const double muted_on_bg = wcag_contrast_ratio(theme.textMuted(), theme.backgroundPrimary());
        const double primary_on_elev = wcag_contrast_ratio(theme.textPrimary(), theme.backgroundElevated());
        const double self_bubble = wcag_contrast_ratio(theme.bubbleSelfText(), theme.bubbleSelf());
        const double peer_bubble = wcag_contrast_ratio(theme.bubblePeerText(), theme.bubblePeer());
        const double focus_ring = wcag_contrast_ratio(theme.borderFocused(), theme.backgroundPrimary());

        std::cout << "[WCAG-AA][" << mode_name << "] textPrimary/bg=" << primary_on_bg
                  << " textSecondary/bg=" << secondary_on_bg << " textMuted/bg=" << muted_on_bg
                  << " bubbleSelf=" << self_bubble << " bubblePeer=" << peer_bubble << " focusRing=" << focus_ring
                  << "\n";

        EXPECT_GE(primary_on_bg, 4.5) << mode_name << " textPrimary on backgroundPrimary";
        EXPECT_GE(secondary_on_bg, 4.5) << mode_name << " textSecondary on backgroundPrimary";
        EXPECT_GE(muted_on_bg, 4.5) << mode_name << " textMuted on backgroundPrimary";
        EXPECT_GE(primary_on_elev, 4.5) << mode_name << " textPrimary on backgroundElevated";
        EXPECT_GE(self_bubble, 4.5) << mode_name << " bubbleSelfText on bubbleSelf";
        EXPECT_GE(peer_bubble, 4.5) << mode_name << " bubblePeerText on bubblePeer";
        EXPECT_GE(focus_ring, 3.0) << mode_name << " borderFocused non-text UI contrast";
    }
}

TEST(UiAccessibilityAndWcagTest, HighContrastDarkAndLightPalettesMeetWcag21AAA) {
    UiTheme theme;
    theme.setHighContrastEnabled(true);

    for (const ThemeMode mode : {ThemeMode::Dark, ThemeMode::Light}) {
        theme.setThemeMode(mode);
        const char* mode_name = (mode == ThemeMode::Dark) ? "HighContrastDark" : "HighContrastLight";

        const double primary_on_bg = wcag_contrast_ratio(theme.textPrimary(), theme.backgroundPrimary());
        const double secondary_on_bg = wcag_contrast_ratio(theme.textSecondary(), theme.backgroundPrimary());
        const double muted_on_bg = wcag_contrast_ratio(theme.textMuted(), theme.backgroundPrimary());
        const double primary_on_elev = wcag_contrast_ratio(theme.textPrimary(), theme.backgroundElevated());
        const double self_bubble = wcag_contrast_ratio(theme.bubbleSelfText(), theme.bubbleSelf());
        const double peer_bubble = wcag_contrast_ratio(theme.bubblePeerText(), theme.bubblePeer());
        const double focus_ring = wcag_contrast_ratio(theme.borderFocused(), theme.backgroundPrimary());
        const double success_on_bg = wcag_contrast_ratio(theme.statusSuccess(), theme.backgroundPrimary());
        const double warning_on_bg = wcag_contrast_ratio(theme.statusWarning(), theme.backgroundPrimary());
        const double danger_on_bg = wcag_contrast_ratio(theme.statusDanger(), theme.backgroundPrimary());

        std::cout << "[WCAG-AAA][" << mode_name << "] textPrimary/bg=" << primary_on_bg
                  << " textSecondary/bg=" << secondary_on_bg << " textMuted/bg=" << muted_on_bg
                  << " bubbleSelf=" << self_bubble << " bubblePeer=" << peer_bubble << " focusRing=" << focus_ring
                  << "\n";

        EXPECT_GE(primary_on_bg, 7.0) << mode_name << " textPrimary on backgroundPrimary";
        EXPECT_GE(secondary_on_bg, 7.0) << mode_name << " textSecondary on backgroundPrimary";
        EXPECT_GE(muted_on_bg, 7.0) << mode_name << " textMuted on backgroundPrimary";
        EXPECT_GE(primary_on_elev, 7.0) << mode_name << " textPrimary on backgroundElevated";
        EXPECT_GE(self_bubble, 7.0) << mode_name << " bubbleSelfText on bubbleSelf";
        EXPECT_GE(peer_bubble, 7.0) << mode_name << " bubblePeerText on bubblePeer";
        EXPECT_GE(focus_ring, 7.0) << mode_name << " borderFocused on backgroundPrimary";
        EXPECT_GE(success_on_bg, 7.0) << mode_name << " statusSuccess on backgroundPrimary";
        EXPECT_GE(warning_on_bg, 7.0) << mode_name << " statusWarning on backgroundPrimary";
        EXPECT_GE(danger_on_bg, 7.0) << mode_name << " statusDanger on backgroundPrimary";
    }
}

TEST(UiAccessibilityAndWcagTest, FontScaleZoomActionsClampAndPreserveMonotonicTypography) {
    UiTheme theme;
    EXPECT_DOUBLE_EQ(theme.fontScale(), 1.0);
    EXPECT_FALSE(theme.highContrastEnabled());

    theme.toggleHighContrast();
    EXPECT_TRUE(theme.highContrastEnabled());
    theme.toggleHighContrast();
    EXPECT_FALSE(theme.highContrastEnabled());

    for (int i = 0; i < 10; ++i) {
        theme.zoomInFont();
    }
    EXPECT_DOUBLE_EQ(theme.fontScale(), 1.40);
    EXPECT_LE(theme.fontMicro(), theme.fontCaption());
    EXPECT_LE(theme.fontCaption(), theme.fontBody());
    EXPECT_LE(theme.fontBody(), theme.fontSubtitle());
    EXPECT_LE(theme.fontSubtitle(), theme.fontTitle());
    EXPECT_LE(theme.fontTitle(), theme.fontHeadline());
    EXPECT_LE(theme.fontHeadline(), theme.fontDisplay());

    for (int i = 0; i < 12; ++i) {
        theme.zoomOutFont();
    }
    EXPECT_DOUBLE_EQ(theme.fontScale(), 0.85);
    EXPECT_GE(theme.fontMicro(), 8);

    theme.resetFontScale();
    EXPECT_DOUBLE_EQ(theme.fontScale(), 1.0);
}

TEST(UiAccessibilityAndWcagTest, MainQmlLoadsCleanlyWithShortcutsModalAndAccessibilityHooksAcrossScalingAndThemes) {
    const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const auto temp_dir = std::filesystem::temp_directory_path() / ("sc_a11y_qml_" + suffix);
    std::filesystem::create_directories(temp_dir);
    struct Cleanup {
        std::filesystem::path dir;
        ~Cleanup() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } cleanup{temp_dir};

    application::ClientConfig cfg;
    cfg.database_path = (temp_dir / "a11y_vault.db").string();
    application::ClientApplication client_app(std::move(cfg));
    ASSERT_TRUE(client_app.initialize().is_ok());
    ASSERT_TRUE(client_app.start().is_ok());

    NavigationController nav;
    AppViewModel app_vm(client_app, nav);
    DiagnosticsViewModel diag_vm(client_app, nav);
    WorkspaceViewModel workspace_vm(client_app, nav);
    UiTheme theme;
    WindowStateManager win_state;
    app_vm.setWorkspaceViewModel(&workspace_vm);
    workspace_vm.setUiTheme(&theme);

    QQuickStyle::setStyle(QStringLiteral("Basic"));
    ScopedA11yQmlWarningCapture warning_capture;

    QQmlApplicationEngine engine;
    qmlRegisterSingletonInstance<UiTheme>("SecureCloud.Theme", 1, 0, "Theme", &theme);
    engine.rootContext()->setContextProperty(QStringLiteral("navigationController"), &nav);
    engine.rootContext()->setContextProperty(QStringLiteral("appViewModel"), &app_vm);
    engine.rootContext()->setContextProperty(QStringLiteral("diagnosticsViewModel"), &diag_vm);
    engine.rootContext()->setContextProperty(QStringLiteral("workspaceViewModel"), &workspace_vm);
    engine.rootContext()->setContextProperty(QStringLiteral("Theme"), &theme);
    engine.rootContext()->setContextProperty(QStringLiteral("windowStateManager"), &win_state);

    engine.load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
    ASSERT_FALSE(engine.rootObjects().isEmpty());

    QObject* root = engine.rootObjects().first();
    ASSERT_NE(root, nullptr);

    QObject* shortcuts_dialog = root->findChild<QObject*>(QStringLiteral("shortcutsCheatSheetDialog"));
    QObject* shortcuts_btn = root->findChild<QObject*>(QStringLiteral("shortcutsHelpButton"));
    QObject* hc_badge = root->findChild<QObject*>(QStringLiteral("highContrastFooterBadge"));
    QObject* zoom_label = root->findChild<QObject*>(QStringLiteral("fontScaleFooterLabel"));

    ASSERT_NE(shortcuts_dialog, nullptr);
    ASSERT_NE(shortcuts_btn, nullptr);
    ASSERT_NE(hc_badge, nullptr);
    ASSERT_NE(zoom_label, nullptr);

    // Exercise live theme, High-Contrast AAA, 1.40x font scale, and opening/closing shortcuts dialog.
    theme.setThemeMode(ThemeMode::Light);
    theme.setHighContrastEnabled(true);
    theme.setFontScale(1.40);
    shortcuts_dialog->setProperty("isOpen", true);
    QCoreApplication::processEvents();
    EXPECT_TRUE(shortcuts_dialog->property("isOpen").toBool());

    shortcuts_dialog->setProperty("isOpen", false);
    theme.setThemeMode(ThemeMode::Dark);
    theme.resetFontScale();
    theme.setHighContrastEnabled(false);
    QCoreApplication::processEvents();

    EXPECT_TRUE(A11yQmlWarningCapture::warnings.empty())
        << "Unexpected QML warning: "
        << (A11yQmlWarningCapture::warnings.empty() ? "" : A11yQmlWarningCapture::warnings.front());

    client_app.shutdown();
}

} // namespace
} // namespace securecloud::client::ui::test
