#include "ui/ui_theme.hpp"

#include <QFont>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QStyleHints>
#include <algorithm>
#include <cmath>

namespace securecloud::client::ui {

UiTheme::UiTheme(QObject* parent) : QObject(parent) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    if (auto* app = qobject_cast<QGuiApplication*>(QGuiApplication::instance())) {
        if (auto* hints = app->styleHints()) {
            connect(hints, &QStyleHints::colorSchemeChanged, this, [this](Qt::ColorScheme) {
                if (theme_mode_ == ThemeMode::System) {
                    emit themeChanged();
                }
            });
        }
    }
#endif
}

ThemeMode UiTheme::themeMode() const noexcept {
    return theme_mode_;
}

void UiTheme::setThemeMode(ThemeMode mode) {
    if (theme_mode_ == mode) {
        return;
    }
    theme_mode_ = mode;
    emit themeModeChanged();
    emit themeChanged();
}

void UiTheme::setThemeMode(int mode) {
    if (mode == 0) {
        setThemeMode(ThemeMode::System);
    } else if (mode == 2) {
        setThemeMode(ThemeMode::Light);
    } else {
        setThemeMode(ThemeMode::Dark);
    }
}

bool UiTheme::isDark() const noexcept {
    switch (theme_mode_) {
    case ThemeMode::Dark:
        return true;
    case ThemeMode::Light:
        return false;
    case ThemeMode::System:
        return resolveSystemIsDark();
    }
    return true;
}

void UiTheme::toggleTheme() {
    if (isDark()) {
        setThemeMode(ThemeMode::Light);
    } else {
        setThemeMode(ThemeMode::Dark);
    }
}

void UiTheme::toggleHighContrast() {
    setHighContrastEnabled(!high_contrast_enabled_);
}

void UiTheme::zoomInFont() {
    setFontScale(std::round((font_scale_ + 0.10) * 100.0) / 100.0);
}

void UiTheme::zoomOutFont() {
    setFontScale(std::round((font_scale_ - 0.10) * 100.0) / 100.0);
}

void UiTheme::resetFontScale() {
    setFontScale(1.0);
}

void UiTheme::setFontScale(double scale) {
    const double sanitized = std::isnan(scale) ? 1.0 : scale;
    const double clamped = std::clamp(sanitized, 0.85, 1.40);
    if (std::abs(clamped - font_scale_) < 1e-6) {
        return;
    }
    font_scale_ = clamped;
    emit themeChanged();
}

void UiTheme::setHighContrastEnabled(bool enabled) {
    if (high_contrast_enabled_ == enabled) {
        return;
    }
    high_contrast_enabled_ = enabled;
    emit themeChanged();
}

int UiTheme::scaledFont(int basePointSize) const noexcept {
    const long scaled = std::lround(static_cast<double>(basePointSize) * font_scale_);
    return std::max(8, static_cast<int>(scaled));
}

bool UiTheme::resolveSystemIsDark() const {
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    if (auto* app = qobject_cast<QGuiApplication*>(QGuiApplication::instance())) {
        if (auto* hints = app->styleHints()) {
            return hints->colorScheme() == Qt::ColorScheme::Dark;
        }
    }
#endif
    // Default to Dark theme baseline for zero-trust security workstation if system query unavailable
    return true;
}

const UiTheme::Palette& UiTheme::darkPalette() {
    static const Palette palette{
        QStringLiteral("#0B0F17"),            // backgroundPrimary
        QStringLiteral("#151B26"),            // backgroundSecondary
        QStringLiteral("#1E2638"),            // backgroundElevated
        QStringLiteral("#263245"),            // borderSubtle
        QStringLiteral("#60A5FA"),            // borderFocused
        QStringLiteral("#F8FAFC"),            // textPrimary
        QStringLiteral("#CBD5E1"),            // textSecondary
        QStringLiteral("#94A3B8"),            // textMuted
        QStringLiteral("#0F172A"),            // textInverse
        QStringLiteral("#3B82F6"),            // accentPrimary
        QStringLiteral("#2563EB"),            // accentHover
        QStringLiteral("#1D4ED8"),            // accentActive
        QStringLiteral("#10B981"),            // statusSuccess
        QStringLiteral("#F59E0B"),            // statusWarning
        QStringLiteral("#F87171"),            // statusDanger
        QStringLiteral("#60A5FA"),            // statusInfo
        QStringLiteral("#2563EB"),            // bubbleSelf
        QStringLiteral("#1E2638"),            // bubblePeer
        QStringLiteral("#FFFFFF"),            // bubbleSelfText
        QStringLiteral("#F8FAFC"),            // bubblePeerText
        QStringLiteral("rgba(0, 0, 0, 0.40)") // shadowColor
    };
    return palette;
}

const UiTheme::Palette& UiTheme::lightPalette() {
    static const Palette palette{
        QStringLiteral("#F1F5F9"),               // backgroundPrimary
        QStringLiteral("#F8FAFC"),               // backgroundSecondary
        QStringLiteral("#FFFFFF"),               // backgroundElevated
        QStringLiteral("#CBD5E1"),               // borderSubtle
        QStringLiteral("#2563EB"),               // borderFocused
        QStringLiteral("#0F172A"),               // textPrimary
        QStringLiteral("#334155"),               // textSecondary
        QStringLiteral("#475569"),               // textMuted
        QStringLiteral("#F8FAFC"),               // textInverse
        QStringLiteral("#2563EB"),               // accentPrimary
        QStringLiteral("#1D4ED8"),               // accentHover
        QStringLiteral("#1E40AF"),               // accentActive
        QStringLiteral("#047857"),               // statusSuccess
        QStringLiteral("#B45309"),               // statusWarning
        QStringLiteral("#DC2626"),               // statusDanger
        QStringLiteral("#2563EB"),               // statusInfo
        QStringLiteral("#2563EB"),               // bubbleSelf
        QStringLiteral("#F1F5F9"),               // bubblePeer
        QStringLiteral("#FFFFFF"),               // bubbleSelfText
        QStringLiteral("#0F172A"),               // bubblePeerText
        QStringLiteral("rgba(15, 23, 42, 0.08)") // shadowColor
    };
    return palette;
}

const UiTheme::Palette& UiTheme::highContrastDarkPalette() {
    static const Palette palette{
        QStringLiteral("#000000"),            // backgroundPrimary
        QStringLiteral("#0A0A0A"),            // backgroundSecondary
        QStringLiteral("#121212"),            // backgroundElevated
        QStringLiteral("#CBD5E1"),            // borderSubtle
        QStringLiteral("#7DD3FC"),            // borderFocused
        QStringLiteral("#FFFFFF"),            // textPrimary
        QStringLiteral("#F1F5F9"),            // textSecondary
        QStringLiteral("#E2E8F0"),            // textMuted
        QStringLiteral("#000000"),            // textInverse
        QStringLiteral("#7DD3FC"),            // accentPrimary
        QStringLiteral("#BAE6FD"),            // accentHover
        QStringLiteral("#38BDF8"),            // accentActive
        QStringLiteral("#4ADE80"),            // statusSuccess
        QStringLiteral("#FDE047"),            // statusWarning
        QStringLiteral("#FCA5A5"),            // statusDanger
        QStringLiteral("#7DD3FC"),            // statusInfo
        QStringLiteral("#002F87"),            // bubbleSelf
        QStringLiteral("#121212"),            // bubblePeer
        QStringLiteral("#FFFFFF"),            // bubbleSelfText
        QStringLiteral("#FFFFFF"),            // bubblePeerText
        QStringLiteral("rgba(0, 0, 0, 0.75)") // shadowColor
    };
    return palette;
}

const UiTheme::Palette& UiTheme::highContrastLightPalette() {
    static const Palette palette{
        QStringLiteral("#FFFFFF"),            // backgroundPrimary
        QStringLiteral("#F8FAFC"),            // backgroundSecondary
        QStringLiteral("#FFFFFF"),            // backgroundElevated
        QStringLiteral("#1E293B"),            // borderSubtle
        QStringLiteral("#002F87"),            // borderFocused
        QStringLiteral("#000000"),            // textPrimary
        QStringLiteral("#0F172A"),            // textSecondary
        QStringLiteral("#1E293B"),            // textMuted
        QStringLiteral("#FFFFFF"),            // textInverse
        QStringLiteral("#003399"),            // accentPrimary
        QStringLiteral("#002673"),            // accentHover
        QStringLiteral("#001A4D"),            // accentActive
        QStringLiteral("#064E3B"),            // statusSuccess
        QStringLiteral("#78350F"),            // statusWarning
        QStringLiteral("#991B1B"),            // statusDanger
        QStringLiteral("#003399"),            // statusInfo
        QStringLiteral("#002F87"),            // bubbleSelf
        QStringLiteral("#F8FAFC"),            // bubblePeer
        QStringLiteral("#FFFFFF"),            // bubbleSelfText
        QStringLiteral("#000000"),            // bubblePeerText
        QStringLiteral("rgba(0, 0, 0, 0.20)") // shadowColor
    };
    return palette;
}

const UiTheme::Palette& UiTheme::currentPalette() const {
    if (high_contrast_enabled_) {
        return isDark() ? highContrastDarkPalette() : highContrastLightPalette();
    }
    return isDark() ? darkPalette() : lightPalette();
}

QString UiTheme::backgroundPrimary() const {
    return currentPalette().backgroundPrimary;
}

QString UiTheme::backgroundSecondary() const {
    return currentPalette().backgroundSecondary;
}

QString UiTheme::backgroundElevated() const {
    return currentPalette().backgroundElevated;
}

QString UiTheme::borderSubtle() const {
    return currentPalette().borderSubtle;
}

QString UiTheme::borderFocused() const {
    return currentPalette().borderFocused;
}

QString UiTheme::textPrimary() const {
    return currentPalette().textPrimary;
}

QString UiTheme::textSecondary() const {
    return currentPalette().textSecondary;
}

QString UiTheme::textMuted() const {
    return currentPalette().textMuted;
}

QString UiTheme::textInverse() const {
    return currentPalette().textInverse;
}

QString UiTheme::accentPrimary() const {
    return currentPalette().accentPrimary;
}

QString UiTheme::accentHover() const {
    return currentPalette().accentHover;
}

QString UiTheme::accentActive() const {
    return currentPalette().accentActive;
}

QString UiTheme::statusSuccess() const {
    return currentPalette().statusSuccess;
}

QString UiTheme::statusWarning() const {
    return currentPalette().statusWarning;
}

QString UiTheme::statusDanger() const {
    return currentPalette().statusDanger;
}

QString UiTheme::statusInfo() const {
    return currentPalette().statusInfo;
}

QString UiTheme::bubbleSelf() const {
    return currentPalette().bubbleSelf;
}

QString UiTheme::bubblePeer() const {
    return currentPalette().bubblePeer;
}

QString UiTheme::bubbleSelfText() const {
    return currentPalette().bubbleSelfText;
}

QString UiTheme::bubblePeerText() const {
    return currentPalette().bubblePeerText;
}

QString UiTheme::shadowColor() const {
    return currentPalette().shadowColor;
}

QString UiTheme::fontFamilyPrimary() const {
    const QString family = QFontDatabase::systemFont(QFontDatabase::GeneralFont).family();
    return family.isEmpty() ? QStringLiteral("Helvetica") : family;
}

QString UiTheme::fontFamilyMonospace() const {
    const QString family = QFontDatabase::systemFont(QFontDatabase::FixedFont).family();
    if (!family.isEmpty() && family != fontFamilyPrimary()) {
        return family;
    }
    return QStringLiteral("Courier New");
}

} // namespace securecloud::client::ui
