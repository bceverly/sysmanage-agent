# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

#
# Build Windows MSI Installer for SysManage Agent
# Uses WiX Toolset v4 to create MSI package
#
# Usage:
#   .\build-msi.ps1                 # Builds x64 installer
#   .\build-msi.ps1 -Architecture x64    # Builds x64 installer
#   .\build-msi.ps1 -Architecture arm64  # Builds ARM64 installer
#

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("x64", "arm64")]
    [string]$Architecture = "x64"
)

$ErrorActionPreference = "Stop"

Write-Host "=== Building Windows .msi Package ($Architecture) ===" -ForegroundColor Cyan
Write-Host ""

# Check for WiX Toolset
Write-Host "Checking build dependencies..."
if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: WiX Toolset not found." -ForegroundColor Red
    Write-Host "Download from: https://wixtoolset.org/docs/intro/"
    Write-Host "Install WiX Toolset v4 or later"
    exit 1
}
Write-Host "[OK] Build tools available" -ForegroundColor Green
Write-Host ""

# Determine version from environment variable, git tag, or auto-generate
Write-Host "Determining version..."
$VERSION = ""

# First, check if VERSION environment variable is set (e.g., from CI/CD)
if ($env:VERSION) {
    $VERSION = $env:VERSION
    # Strip 'v' prefix if present
    $VERSION = $VERSION -replace '^v', ''
    Write-Host "Using version from environment: $VERSION" -ForegroundColor Green
} else {
    # Try to get from git tags
    try {
        $gitVersion = (git describe --tags --abbrev=0 2>&1 | Out-String).Trim()
        # Check if git command succeeded (no error message)
        if ($gitVersion -notmatch "^fatal:" -and $gitVersion -match "^v?(\d+\.\d+\.\d+)") {
            $VERSION = $Matches[1]
            Write-Host "Building version: $VERSION (from git tag)" -ForegroundColor Green
        }
    } catch {
        # Git command failed, will auto-generate below
    }
}

if ([string]::IsNullOrEmpty($VERSION)) {
    # Auto-generate version based on date/time to ensure upgrades work
    # Format: 0.1.BUILDNUM where BUILDNUM = days since 2025-01-01 * 100 + hour
    # This ensures each build gets a unique, incrementing version number
    $epoch = Get-Date "2025-01-01"
    $now = Get-Date
    $daysSinceEpoch = [int]($now - $epoch).TotalDays
    $hour = $now.Hour
    $buildNum = $daysSinceEpoch * 100 + $hour
    $VERSION = "0.1.$buildNum"
    Write-Host "No git tags found, auto-generated version: $VERSION" -ForegroundColor Yellow
}
Write-Host ""

# Get paths
$CurrentDir = Get-Location
$OutputDir = Join-Path $CurrentDir "installer\dist"
$WixSource = Join-Path $CurrentDir "installer\windows\sysmanage-agent.wxs"
$OutputMsi = Join-Path $OutputDir "sysmanage-agent-$VERSION-windows-$Architecture.msi"

# Create output directory
Write-Host "Creating output directory..."
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}
Write-Host "[OK] Output directory ready: $OutputDir" -ForegroundColor Green
Write-Host ""

# Download NSSM if not already present
Write-Host "Checking for NSSM (Non-Sucking Service Manager)..." -ForegroundColor Cyan
$NssmDir = Join-Path $CurrentDir "installer\windows"
$NssmExe = Join-Path $NssmDir "nssm.exe"

if (-not (Test-Path $NssmExe)) {
    Write-Host "Downloading NSSM for bundling with installer..." -ForegroundColor Yellow

    # Determine architecture for NSSM download
    # NSSM uses "win64" for 64-bit and "win32" for 32-bit
    # Note: ARM64 systems can run win64 binaries via emulation
    $nssmArch = if ($Architecture -eq "x64" -or $Architecture -eq "arm64") { "win64" } else { "win32" }
    $nssmVersion = "2.24"

    # Multiple URLs to try (nssm.cc can be unreliable)
    # Note: archive.org URLs need 'id_/' suffix to return raw file instead of framed HTML
    $nssmUrls = @(
        "https://nssm.cc/release/nssm-$nssmVersion.zip",
        "https://web.archive.org/web/2024id_/https://nssm.cc/release/nssm-$nssmVersion.zip",
        "https://github.com/kirillkovalenko/nssm/releases/download/v$nssmVersion/nssm-$nssmVersion.zip"
    )

    $nssmZip = Join-Path $env:TEMP "nssm-download.zip"
    $nssmExtract = Join-Path $env:TEMP "nssm-extract"
    $downloadSuccess = $false

    # Retry configuration: up to 10 attempts with exponential backoff
    $maxRetries = 10
    $baseDelaySeconds = 5

    for ($attempt = 1; $attempt -le $maxRetries; $attempt++) {
        Write-Host "  Download attempt $attempt of $maxRetries..." -ForegroundColor Cyan

        foreach ($nssmUrl in $nssmUrls) {
            try {
                Write-Host "    Trying: $nssmUrl" -ForegroundColor Gray

                # Clean up any previous failed download
                if (Test-Path $nssmZip) {
                    Remove-Item -Path $nssmZip -Force -ErrorAction SilentlyContinue
                }

                Invoke-WebRequest -Uri $nssmUrl -OutFile $nssmZip -UseBasicParsing -TimeoutSec 60

                # Validate the downloaded file is actually a ZIP (starts with PK signature)
                $fileBytes = [System.IO.File]::ReadAllBytes($nssmZip)
                if ($fileBytes.Length -lt 4 -or $fileBytes[0] -ne 0x50 -or $fileBytes[1] -ne 0x4B) {
                    Write-Host "    Downloaded file is not a valid ZIP archive (got HTML or other content)" -ForegroundColor Yellow
                    continue
                }

                # Try to extract to verify the ZIP is valid
                if (Test-Path $nssmExtract) {
                    Remove-Item -Path $nssmExtract -Recurse -Force
                }
                $ProgressPreference = 'SilentlyContinue'
                Expand-Archive -Path $nssmZip -DestinationPath $nssmExtract -Force
                $ProgressPreference = 'Continue'

                # Verify nssm.exe exists in the extracted content
                $nssmSource = Join-Path $nssmExtract "nssm-$nssmVersion\$nssmArch\nssm.exe"
                if (-not (Test-Path $nssmSource)) {
                    Write-Host "    ZIP extracted but nssm.exe not found at expected path" -ForegroundColor Yellow
                    continue
                }

                Write-Host "    Downloaded and verified NSSM archive" -ForegroundColor Gray
                $downloadSuccess = $true
                break
            } catch {
                Write-Host "    Failed: $_" -ForegroundColor Yellow
                continue
            }
        }

        if ($downloadSuccess) {
            break
        }

        if ($attempt -lt $maxRetries) {
            # Exponential backoff: 5s, 10s, 20s, 40s, 80s, 160s, capped at 300s
            $delaySeconds = $baseDelaySeconds * [Math]::Pow(2, $attempt - 1)
            # Cap at 5 minutes max delay
            $delaySeconds = [Math]::Min($delaySeconds, 300)
            Write-Host "  All URLs failed. Waiting $delaySeconds seconds before retry..." -ForegroundColor Yellow
            Start-Sleep -Seconds $delaySeconds
        }
    }

    if (-not $downloadSuccess) {
        Write-Host "ERROR: Failed to download NSSM after $maxRetries attempts from all mirror URLs" -ForegroundColor Red
        Write-Host "Please manually download NSSM from https://nssm.cc/download" -ForegroundColor Red
        Write-Host "Extract nssm.exe ($nssmArch) to: $NssmExe" -ForegroundColor Red
        exit 1
    }

    # Copy the nssm.exe to the installer directory
    try {
        $nssmSource = Join-Path $nssmExtract "nssm-$nssmVersion\$nssmArch\nssm.exe"
        Copy-Item $nssmSource $NssmExe -Force
        Write-Host "[OK] NSSM downloaded and ready for bundling" -ForegroundColor Green

        # Clean up
        Remove-Item -Path $nssmZip -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $nssmExtract -Recurse -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Host "ERROR: Failed to copy NSSM: $_" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[OK] NSSM already present" -ForegroundColor Green
}
Write-Host ""

# Ensure the SBOM exists
#
# WHY THIS LIVES HERE AND NOT ONLY IN CI
# --------------------------------------
# sysmanage-agent.wxs ships sbom\sysmanage-agent-sbom.json as a component, so
# the file is REQUIRED to build.  CI generated it in a separate workflow step
# and this script assumed the result, which meant `make installer-msi-arm64`
# on a clean checkout failed with a bare WIX0103 pointing at a path nothing in
# the local build ever creates.  Generating it here closes the gap for local
# builds without changing what CI produces (CI's step still runs first, and
# an existing file is left alone).
Write-Host "Checking for SBOM..." -ForegroundColor Cyan
$SbomDir = Join-Path $CurrentDir "sbom"
$AgentSbom = Join-Path $SbomDir "sysmanage-agent-sbom.json"

if (-not (Test-Path $SbomDir)) {
    New-Item -ItemType Directory -Path $SbomDir -Force | Out-Null
}

if (Test-Path $AgentSbom) {
    Write-Host "[OK] SBOM already present" -ForegroundColor Green
} else {
    Write-Host "  Generating SBOM from requirements-prod.txt..." -ForegroundColor Yellow
    $reqProd = Join-Path $CurrentDir "requirements-prod.txt"
    $generated = $false

    if (Test-Path $reqProd) {
        # $ErrorActionPreference is "Stop" for this script, and under PowerShell
        # 5.1 that makes ANY native command writing to stderr a TERMINATING
        # error -- not just a non-zero exit.  The import probe below is meant to
        # fail (that is how it detects a missing module), and a failing
        # `python -c "import ..."` prints a traceback to stderr, so leaving the
        # preference alone aborts the whole build on the expected path.
        # Relaxed only around these native calls, restored in `finally`, and
        # `*> $null` keeps the expected traceback off the console.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            # Install the generator if it is missing, as `make sbom` does.
            & python -c "import cyclonedx_py" *> $null
            if ($LASTEXITCODE -ne 0) {
                Write-Host "  Installing cyclonedx-bom..." -ForegroundColor Yellow
                & python -m pip install cyclonedx-bom --quiet *> $null
            }

            # Same invocation CI uses -- and note the input is requirements-PROD,
            # not requirements.txt as `make sbom` uses: the MSI ships production
            # dependencies only, so listing the dev ones would misdescribe it.
            & python -m cyclonedx_py requirements $reqProd --of JSON -o $AgentSbom *> $null
            $generated = ($LASTEXITCODE -eq 0) -and (Test-Path $AgentSbom)
        } finally {
            $ErrorActionPreference = $prevEap
        }
    }

    if (-not $generated) {
        # A placeholder is an EMPTY dependency inventory. That is tolerable for
        # a developer's local build and is NOT tolerable in a release artifact,
        # so refuse to write one in CI -- there, a missing SBOM means the
        # generation step upstream broke and must be fixed, not papered over.
        if ($env:CI -or $env:GITHUB_ACTIONS) {
            Write-Host "ERROR: SBOM missing and could not be generated" -ForegroundColor Red
            Write-Host "Run: python -m pip install cyclonedx-bom" -ForegroundColor Red
            Write-Host "Then: python -m cyclonedx_py requirements requirements-prod.txt --of JSON -o sbom/sysmanage-agent-sbom.json" -ForegroundColor Red
            exit 1
        }

        Write-Host "  cyclonedx-bom unavailable; writing a PLACEHOLDER SBOM" -ForegroundColor Yellow
        Write-Host "  This MSI is for local testing only - its SBOM lists no dependencies." -ForegroundColor Yellow
        Write-Host "  Install it for a real one: python -m pip install cyclonedx-bom" -ForegroundColor Yellow
        $placeholder = @{
            bomFormat = "CycloneDX"
            specVersion = "1.4"
            version = 1
            metadata = @{
                component = @{
                    type = "application"
                    name = "sysmanage-agent"
                    version = $VERSION
                }
                properties = @(
                    @{
                        name = "sysmanage:sbom-status"
                        value = "placeholder - generated without cyclonedx-bom; dependency list is NOT populated"
                    }
                )
            }
            components = @()
        } | ConvertTo-Json -Depth 10
        Set-Content -Path $AgentSbom -Value $placeholder
    } else {
        Write-Host "[OK] SBOM generated" -ForegroundColor Green
    }
}
Write-Host ""

# Download DSC v3 (the Windows configuration-management executor)
#
# WHY THIS IS VENDORED RATHER THAN INSTALLED ON DEMAND
# ----------------------------------------------------
# ansible-core declares "Operating System :: POSIX" and nothing else, so the
# pull-style config-management path (Phase 20.1) cannot use it on Windows.
# DSC v3 is a standalone engine: no WinRM listener, no LCM, no inbound port --
# which matters because the alternative (Invoke-DscResource on PS 5.1) goes
# through the local WS-Management stack and FAILS on a hardened box where WinRM
# is Stopped/Disabled.  Confirmed on Windows 11 Pro ARM64, 2026-08-26: with
# WinRM disabled, Invoke-DscResource could not connect while dsc.exe enumerated
# 25 resources and completed a full get/set/delete round trip on the same host
# in the same run.
#
# Shipping it in the MSI keeps the agent air-gap clean: a managed host must
# never need to reach github.com to become manageable.
Write-Host "Checking for DSC v3 (Windows config-management executor)..." -ForegroundColor Cyan
$DscVersion = "3.2.3"
$DscDir = Join-Path $CurrentDir "installer\windows\dsc"
$DscExe = Join-Path $DscDir "dsc.exe"

if (-not (Test-Path $DscExe)) {
    Write-Host "Downloading DSC v$DscVersion for bundling with installer..." -ForegroundColor Yellow

    # The release assets are per-TARGET-TRIPLE, so this must follow the MSI
    # architecture rather than the architecture of the machine doing the build:
    # the ARM64 MSI is cross-built on an x64 runner, and shipping an x86_64
    # dsc.exe inside it would run under emulation at best.
    $dscTarget = if ($Architecture -eq "arm64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
    $dscAsset = "DSC-$DscVersion-$dscTarget.zip"
    $dscUrl = "https://github.com/PowerShell/DSC/releases/download/v$DscVersion/$dscAsset"

    $dscZip = Join-Path $env:TEMP "dsc-download.zip"
    $dscExtract = Join-Path $env:TEMP "dsc-extract"
    $dscDownloaded = $false

    $maxRetries = 5
    $baseDelaySeconds = 5

    for ($attempt = 1; $attempt -le $maxRetries; $attempt++) {
        Write-Host "  Download attempt $attempt of $maxRetries : $dscUrl" -ForegroundColor Cyan
        try {
            if (Test-Path $dscZip) {
                Remove-Item -Path $dscZip -Force -ErrorAction SilentlyContinue
            }

            Invoke-WebRequest -Uri $dscUrl -OutFile $dscZip -UseBasicParsing -TimeoutSec 120

            # A GitHub error page is still a 200 with HTML in it; check for the
            # ZIP magic rather than trusting the status code.
            $fileBytes = [System.IO.File]::ReadAllBytes($dscZip)
            if ($fileBytes.Length -lt 4 -or $fileBytes[0] -ne 0x50 -or $fileBytes[1] -ne 0x4B) {
                Write-Host "    Downloaded file is not a valid ZIP archive" -ForegroundColor Yellow
                continue
            }

            if (Test-Path $dscExtract) {
                Remove-Item -Path $dscExtract -Recurse -Force
            }
            $ProgressPreference = 'SilentlyContinue'
            Expand-Archive -Path $dscZip -DestinationPath $dscExtract -Force
            $ProgressPreference = 'Continue'

            # dsc.exe needs its sibling resource manifests to enumerate
            # anything, so the whole extracted tree ships, not just the binary.
            $dscSource = Get-ChildItem -Path $dscExtract -Filter "dsc.exe" -Recurse -File | Select-Object -First 1
            if (-not $dscSource) {
                Write-Host "    ZIP extracted but dsc.exe not found inside" -ForegroundColor Yellow
                continue
            }

            $dscDownloaded = $true
            break
        } catch {
            Write-Host "    Failed: $_" -ForegroundColor Yellow
        }

        if ($attempt -lt $maxRetries) {
            $delaySeconds = [Math]::Min($baseDelaySeconds * [Math]::Pow(2, $attempt - 1), 120)
            Write-Host "  Waiting $delaySeconds seconds before retry..." -ForegroundColor Yellow
            Start-Sleep -Seconds $delaySeconds
        }
    }

    if (-not $dscDownloaded) {
        # Hard-fail rather than building an MSI that silently lacks the
        # executor.  The server reports Windows hosts as config-management
        # READY on the strength of this file being present; an installer that
        # quietly omits it would make that report a lie on every Windows host.
        Write-Host "ERROR: Failed to download DSC v$DscVersion after $maxRetries attempts" -ForegroundColor Red
        Write-Host "Expected asset: $dscAsset" -ForegroundColor Red
        Write-Host "Manually extract it to: $DscDir" -ForegroundColor Red
        exit 1
    }

    try {
        if (Test-Path $DscDir) {
            Remove-Item -Path $DscDir -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path $DscDir | Out-Null
        Copy-Item -Path (Join-Path $dscSource.DirectoryName "*") -Destination $DscDir -Recurse -Force
        Write-Host "[OK] DSC v$DscVersion ($dscTarget) ready for bundling" -ForegroundColor Green

        Remove-Item -Path $dscZip -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $dscExtract -Recurse -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Host "ERROR: Failed to stage DSC: $_" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[OK] DSC already present" -ForegroundColor Green
}

if (-not (Test-Path $DscExe)) {
    Write-Host "ERROR: $DscExe is missing after staging" -ForegroundColor Red
    exit 1
}
Write-Host ""

# The pinned Python (ROADMAP 28.18).  python.org's Windows installers link
# OpenSSL 3.0, which cannot negotiate post-quantum key exchange; the pinned
# python-build-standalone build carries OpenSSL 3.5.  It ships inside the MSI
# (C:\Program Files\SysManage Agent\python), so the agent needs no Python
# on the machine and no download at install time: air-gap clean, and the MSI
# alone is a complete install.  installer/python/pinned_python.py holds the
# pin and checks its sha256; the archive follows -Architecture, as DSC does.
Write-Host "Staging the pinned Python..." -ForegroundColor Cyan
$PyTriple = if ($Architecture -eq "arm64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
$PinnedHelper = Join-Path $CurrentDir "installer\python\pinned_python.py"
$PyStage = Join-Path $CurrentDir "installer\windows"
$PyExe = Join-Path $PyStage "python\python.exe"
$pyStaged = $false
for ($attempt = 1; ($attempt -le 3) -and (-not $pyStaged); $attempt++) {
    & python $PinnedHelper fetch --dest $PyStage --triple $PyTriple
    $pyStaged = ($LASTEXITCODE -eq 0) -and (Test-Path $PyExe)
    if (-not $pyStaged -and $attempt -lt 3) {
        Write-Host "  Attempt $attempt failed; retrying in $($attempt * 10) seconds..." -ForegroundColor Yellow
        Start-Sleep -Seconds ($attempt * 10)
    }
}
if (-not $pyStaged) {
    # Hard-fail: an MSI without it would fall back to whatever Python the
    # machine has, and so to classical key exchange, without saying so.
    Write-Host "ERROR: could not stage the pinned Python ($PyTriple)" -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Pinned Python ($PyTriple) ready for bundling" -ForegroundColor Green
Write-Host ""

# Create ZIP of src directory for packaging
Write-Host "Preparing source files for packaging..." -ForegroundColor Cyan
$SrcDir = Join-Path $CurrentDir "src"
$SrcZip = Join-Path $CurrentDir "installer\windows\src.zip"

# Remove old ZIP if it exists
if (Test-Path $SrcZip) {
    Remove-Item -Path $SrcZip -Force
}

# Create ZIP file (suppress progress bar)
$ProgressPreference = 'SilentlyContinue'
Compress-Archive -Path "$SrcDir\*" -DestinationPath $SrcZip -Force
$ProgressPreference = 'Continue'
Write-Host "[OK] Source files packaged: $(([System.IO.FileInfo]$SrcZip).Length / 1MB | ForEach-Object { '{0:N2}' -f $_ }) MB" -ForegroundColor Green
Write-Host ""

# Build MSI package
Write-Host "Building MSI package..." -ForegroundColor Cyan
Push-Location (Join-Path $CurrentDir "installer\windows")
try {
    $wixArgs = @(
        "build"
        "-o"
        $OutputMsi
        "sysmanage-agent.wxs"
        "-arch"
        $Architecture
        "-d"
        "VERSION=$VERSION"
    )

    & wix @wixArgs

    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "ERROR: Build failed" -ForegroundColor Red
        exit 1
    }

    Write-Host ""
    Write-Host "[OK] Package built successfully!" -ForegroundColor Green
    Write-Host ""

    # Verify the DSC payload actually landed INSIDE the MSI.
    #
    # A WiX <Files Include="dsc\**"> that matches nothing is a silent no-op --
    # the build succeeds and produces an installer with no executor in it.  The
    # server reports Windows hosts as config-management READY on the strength
    # of dsc.exe being installed, so an MSI that quietly omits it turns that
    # report into a lie on every Windows host.  Staging is already checked
    # before the build; this checks the other end.
    #
    # A failure in the CHECK ITSELF is only a warning: a broken verification
    # should not block a good build, but a verified-empty payload must.
    Write-Host "Verifying DSC payload is present in the MSI..." -ForegroundColor Cyan
    #
    # This scans the MSI's bytes for the string "dsc.exe" rather than querying
    # the File table through the WindowsInstaller COM object.  The COM route was
    # tried first and failed with DISP_E_TYPEMISMATCH on this very box; its
    # argument marshalling is fiddly and cannot be exercised anywhere but
    # Windows, so it is the wrong tool for a check whose whole job is to be
    # dependable.  A byte scan has no such moving parts.
    #
    # It is sound because file CONTENTS are compressed into the embedded CAB but
    # the TABLE data -- including the File table's names -- lives in the MSI's
    # string pool uncompressed.  And the string cannot arrive by accident: the
    # .wxs never mentions "dsc.exe" (only Include="dsc\**"), so if the harvest
    # matched nothing, the name appears nowhere in the package.
    $dscInMsi = $null
    try {
        $msiBytes = [System.IO.File]::ReadAllBytes($OutputMsi)
        # The pool may be ANSI or UTF-16 depending on the package codepage.
        $asAnsi = [System.Text.Encoding]::ASCII.GetString($msiBytes)
        $dscInMsi = $asAnsi -match '(?i)dsc\.exe'
        if (-not $dscInMsi) {
            $asUnicode = [System.Text.Encoding]::Unicode.GetString($msiBytes)
            $dscInMsi = $asUnicode -match '(?i)dsc\.exe'
        }
        $msiBytes = $null
    } catch {
        Write-Host "[WARNING] Could not inspect the MSI to verify DSC: $_" -ForegroundColor Yellow
        Write-Host "          Verify by hand with: msiexec /a `"$OutputMsi`" /qn TARGETDIR=C:\temp\msi-check" -ForegroundColor Yellow
        $dscInMsi = $null
    }

    if ($null -ne $dscInMsi) {
        if (-not $dscInMsi) {
            Write-Host "ERROR: the MSI contains no dsc.exe -- the DSC payload was staged but not packaged." -ForegroundColor Red
            Write-Host '       Check the <Files Include="dsc\**"> group in sysmanage-agent.wxs.' -ForegroundColor Red
            exit 1
        }
        Write-Host "[OK] dsc.exe is present in the MSI" -ForegroundColor Green
    }
    Write-Host ""
    Write-Host "Package: $OutputMsi" -ForegroundColor Cyan
    Write-Host ""
    Get-Item $OutputMsi | Format-Table Name, Length, LastWriteTime -AutoSize
    Write-Host ""

    # Check if package is signed
    $signature = Get-AuthenticodeSignature $OutputMsi
    if ($signature.Status -eq "NotSigned") {
        Write-Host "[WARNING] MSI package is NOT SIGNED" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "To sign the MSI (removes 'Unknown Publisher' warning):" -ForegroundColor Cyan
        Write-Host "  1. Obtain a code signing certificate" -ForegroundColor Gray
        Write-Host "  2. Install it in your certificate store" -ForegroundColor Gray
        Write-Host "  3. Run: signtool sign /a /t http://timestamp.digicert.com `"$OutputMsi`"" -ForegroundColor Gray
        Write-Host ""
        Write-Host "For testing, you can create a self-signed certificate:" -ForegroundColor Cyan
        Write-Host "  New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SysManage' -CertStoreLocation Cert:\CurrentUser\My" -ForegroundColor Gray
        Write-Host ""
    } else {
        Write-Host "[OK] Package is signed by: $($signature.SignerCertificate.Subject)" -ForegroundColor Green
        Write-Host ""
    }

    Write-Host "Install with:" -ForegroundColor Yellow
    Write-Host "  msiexec /i `"$OutputMsi`""
    Write-Host ""
} finally {
    Pop-Location
}
