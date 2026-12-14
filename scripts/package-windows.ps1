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

# Bundle Qt 6 + QML modules via windeployqt
$WinDeployQt = Get-Command windeployqt -ErrorAction SilentlyContinue
if ($WinDeployQt) {
    Write-Host "[package-windows] Running windeployqt..."
    & windeployqt --qmldir src/client/ui/qml --no-translations --no-opengl-sw (Join-Path $StageDir "securecloud-client.exe")
} else {
    Write-Warning "[package-windows] windeployqt not found in PATH"
}

# Copy MSYS2 UCRT64 / MINGW64 runtime DLLs (OpenSSL, SQLCipher, Qt deps)
$MinGwBin = if (Test-Path "C:\msys64\ucrt64\bin") { "C:\msys64\ucrt64\bin" } else { "C:\msys64\mingw64\bin" }
if (Test-Path $MinGwBin) {
    $DllPatterns = @(
        "libgcc_s_seh-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll",
        "libssl-3-x64.dll", "libcrypto-3-x64.dll", "libsqlcipher-*.dll",
        "libicuin*.dll", "libicuuc*.dll", "libicudt*.dll",
        "libpcre2-16-0.dll", "libzstd.dll", "zlib1.dll", "libb2-1.dll",
        "libdouble-conversion.dll", "libharfbuzz-0.dll", "libfreetype-6.dll",
        "libpng16-16.dll", "libbz2-1.dll", "libbrotlidec.dll", "libbrotlicommon.dll",
        "libglib-2.0-0.dll", "libintl-8.dll", "libiconv-2.dll", "libmd4c.dll"
    )
    foreach ($pat in $DllPatterns) {
        Get-ChildItem -Path $MinGwBin -Filter $pat -ErrorAction SilentlyContinue | ForEach-Object {
            Copy-Item $_.FullName $StageDir -Force
        }
    }
}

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
