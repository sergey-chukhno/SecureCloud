# SecureCloud Windows Standalone Bundle & Installer Packager (CLIENT-016)
param(
    [string]$BuildDir = "build/ci-windows-mingw-client",
    [string]$Version = "1.0.0",
    [string]$OutDir = "dist/windows"
)

$ErrorActionPreference = "Stop"

$Binary = Join-Path $BuildDir "src/client/securecloud-client.exe"
if (-not (Test-Path $Binary)) {
    throw "[package-windows] ERROR: Client binary not found at $Binary"
}

$StageDir = Join-Path $OutDir "SecureCloud-$Version-windows-x64"
$ZipPath = Join-Path $OutDir "SecureCloud-$Version-windows-x64.zip"

if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item $Binary (Join-Path $StageDir "securecloud-client.exe")

# Locate MSYS2 UCRT64 / MINGW64 root
$MsysPrefix = if (Test-Path "C:\msys64\ucrt64") { "C:\msys64\ucrt64" } else { "C:\msys64\mingw64" }
$MinGwBin = Join-Path $MsysPrefix "bin"
$Qt6QmlRoot = Join-Path $MsysPrefix "share\qt6\qml"

# Bundle Qt 6 + QML modules via windeployqt-qt6 (MSYS2 name) or windeployqt
$WinDeployQt = Get-Command windeployqt-qt6 -ErrorAction SilentlyContinue
if (-not $WinDeployQt) { $WinDeployQt = Get-Command windeployqt6 -ErrorAction SilentlyContinue }
if (-not $WinDeployQt) { $WinDeployQt = Get-Command windeployqt -ErrorAction SilentlyContinue }
if (-not $WinDeployQt) {
    throw "[package-windows] ERROR: Neither windeployqt-qt6 nor windeployqt was found in PATH"
}

Write-Host "[package-windows] Running $($WinDeployQt.Source)..."
$DeployArgs = @("--qmldir", "src/client/ui/qml", "--no-translations", "--no-opengl-sw")
if (Test-Path $Qt6QmlRoot) {
    $DeployArgs += @("--qmlimport", $Qt6QmlRoot)
}
$DeployArgs += (Join-Path $StageDir "securecloud-client.exe")
& $WinDeployQt.Source @DeployArgs
if ($LASTEXITCODE -ne 0) {
    throw "[package-windows] ERROR: windeployqt failed with exit code $LASTEXITCODE"
}

# Ensure critical QML modules (QtQuick.Controls / Basic / Layouts / Templates) are present
if (Test-Path $Qt6QmlRoot) {
    foreach ($mod in @("QtQml", "QtQuick")) {
        $srcMod = Join-Path $Qt6QmlRoot $mod
        $dstMod = Join-Path $StageDir $mod
        if ((Test-Path $srcMod) -and -not (Test-Path (Join-Path $StageDir "QtQuick\Controls\qtquickcontrols2plugin.dll"))) {
            Write-Host "[package-windows] Copying QML module tree $mod from $srcMod..."
            Copy-Item -Path $srcMod -Destination $dstMod -Recurse -Force
        }
    }
}

# Copy MSYS2 UCRT64 / MINGW64 runtime DLLs (OpenSSL 3/4, SQLCipher, Qt deps)
if (Test-Path $MinGwBin) {
    $DllPatterns = @(
        "libgcc_s_seh-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll",
        "libssl-*.dll", "libcrypto-*.dll", "libsqlcipher-*.dll",
        "libicuin*.dll", "libicuuc*.dll", "libicudt*.dll",
        "libpcre2-*.dll", "libzstd.dll", "zlib1.dll", "libb2-1.dll",
        "libdouble-conversion.dll", "libharfbuzz-0.dll", "libfreetype-6.dll",
        "libgraphite2.dll", "libpng16-16.dll", "libbz2-1.dll",
        "libbrotlidec.dll", "libbrotlicommon.dll", "libglib-2.0-0.dll",
        "libintl-8.dll", "libiconv-2.dll", "libmd4c.dll",
        "libsharpyuv-*.dll", "libwebp-*.dll", "Qt6*.dll"
    )
    foreach ($pat in $DllPatterns) {
        Get-ChildItem -Path $MinGwBin -Filter $pat -ErrorAction SilentlyContinue | ForEach-Object {
            if (-not (Test-Path (Join-Path $StageDir $_.Name))) {
                Copy-Item $_.FullName $StageDir -Force
            }
        }
    }
}

# Mandatory standalone smoke test with stripped PATH (proves zero MSYS2/Qt host dependency!)
Write-Host "[package-windows] Verifying standalone bundle with stripped PATH (--smoke-test)..."
$TempOffscreenSrc = Join-Path $MsysPrefix "share\qt6\plugins\platforms\qoffscreen.dll"
$TempOffscreenDst = Join-Path $StageDir "platforms\qoffscreen.dll"
$CopiedTempOffscreen = $false
if ((Test-Path $TempOffscreenSrc) -and -not (Test-Path $TempOffscreenDst)) {
    New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "platforms") | Out-Null
    Copy-Item $TempOffscreenSrc $TempOffscreenDst -Force
    $CopiedTempOffscreen = $true
}

$SavedPath = $env:PATH
$SavedQpa = $env:QT_QPA_PLATFORM
try {
    $env:PATH = "C:\Windows\System32;C:\Windows"
    $env:QT_QPA_PLATFORM = "offscreen"
    $Proc = Start-Process -FilePath (Join-Path $StageDir "securecloud-client.exe") -ArgumentList "--smoke-test" -WorkingDirectory $StageDir -NoNewWindow -PassThru
    if (-not $Proc.WaitForExit(30000)) {
        try { $Proc.Kill() } catch {}
        throw "[package-windows] FATAL: Standalone Windows bundle --smoke-test timed out after 30s"
    }
    if ($Proc.ExitCode -ne 0) {
        throw "[package-windows] FATAL: Standalone Windows bundle failed --smoke-test (exit=$($Proc.ExitCode))"
    }
} finally {
    $env:PATH = $SavedPath
    $env:QT_QPA_PLATFORM = $SavedQpa
    if ($CopiedTempOffscreen -and (Test-Path $TempOffscreenDst)) {
        Remove-Item $TempOffscreenDst -Force -ErrorAction SilentlyContinue
    }
}
Write-Host "[package-windows] Standalone --smoke-test PASSED!"

# Optional Authenticode signing when certificate secret is configured
if ($env:WINDOWS_SIGN_PFX_PATH -and $env:WINDOWS_SIGN_PFX_PASSWORD) {
    Write-Host "[package-windows] Signing executable with Authenticode..."
    & signtool sign /f $env:WINDOWS_SIGN_PFX_PATH /p $env:WINDOWS_SIGN_PFX_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 (Join-Path $StageDir "securecloud-client.exe")
}

Write-Host "[package-windows] Creating portable archive $ZipPath..."
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -Force

# Optional NSIS installer if makensis is installed
$MakeNsis = Get-Command makensis -ErrorAction SilentlyContinue
if ($MakeNsis) {
    $NsiScript = Join-Path $OutDir "securecloud.nsi"
    $SetupExe = Join-Path $OutDir "SecureCloud-Setup-$Version-windows-x64.exe"
    @"
!include "MUI2.nsh"
Name "SecureCloud $Version"
OutFile "$SetupExe"
InstallDir "`$LOCALAPPDATA\SecureCloud"
RequestExecutionLevel user
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
Section "Install"
  SetOutPath "`$INSTDIR"
  File /r "$StageDir\*.*"
  CreateShortcut "`$SMPROGRAMS\SecureCloud.lnk" "`$INSTDIR\securecloud-client.exe"
  CreateShortcut "`$DESKTOP\SecureCloud.lnk" "`$INSTDIR\securecloud-client.exe"
  WriteUninstaller "`$INSTDIR\Uninstall.exe"
SectionEnd
Section "Uninstall"
  Delete "`$SMPROGRAMS\SecureCloud.lnk"
  Delete "`$DESKTOP\SecureCloud.lnk"
  RMDir /r "`$INSTDIR"
SectionEnd
"@ | Set-Content -Path $NsiScript -Encoding ASCII
    & makensis $NsiScript
    Write-Host "[package-windows] Created NSIS installer: $SetupExe"
}

Get-FileHash -Algorithm SHA256 $ZipPath | ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path -Leaf $ZipPath)" } | Set-Content "$ZipPath.sha256"
Write-Host "[package-windows] Done: $ZipPath"
