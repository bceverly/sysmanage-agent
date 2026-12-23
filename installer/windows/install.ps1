# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

#
# SysManage Agent - Post-Installation Script
# Sets up Python virtual environment and installs dependencies
#

# === PROBE-STAGE DEBUG (remove after PR #375773 winget burn resolves) ===
# Writes a heartbeat line to a fixed path on each major decision
# point.  Path is outside the MSI install dir so MSI rollback can't
# wipe it -- the next probe-arp.yml run uploads it as an artifact so
# we can see exactly where the script died on the validator.
$ProbeStageLog = "C:\ProgramData\SysManage-Probe\install-stages.log"
function Write-Stage([string]$tag, [string]$msg = "") {
    $line = "[$([DateTime]::Now.ToString('HH:mm:ss.fff'))] [STAGE $tag] $msg"
    try { $line | Out-File -FilePath $ProbeStageLog -Append -Encoding UTF8 } catch { }
    Write-Host "[PROBE-STAGE $tag] $msg"
}
# Create the probe dir with Everyone:R ACL so the GitHub Actions runner
# user can read what SYSTEM (the MSI CA's user) writes.  Without this,
# the artifact upload silently skips a SYSTEM-only-readable file.
try {
    $probeDir = Split-Path $ProbeStageLog -Parent
    if (-not (Test-Path $probeDir)) {
        New-Item -ItemType Directory -Path $probeDir -Force | Out-Null
    }
    $acl = Get-Acl $probeDir
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        "Everyone","ReadAndExecute","ContainerInherit,ObjectInherit","None","Allow"
    )
    $acl.AddAccessRule($rule)
    Set-Acl -Path $probeDir -AclObject $acl
} catch { }
# Truncate stage log on each fresh run so we only see the latest attempt.
try { Set-Content -Path $ProbeStageLog -Value '' -Encoding UTF8 } catch { }
Write-Stage "00" "script entrypoint reached"

# Top-level trap: catch ANY unhandled exception escaping any scope
# below and exit 0.  Belt-and-suspenders on top of the structured
# try/catch below -- covers the case where an exception escapes
# ``finally`` (eg Stop-Transcript terminating-error edge case), which
# otherwise causes PowerShell to exit with code 1 regardless of any
# ``exit 0`` we put at the end of the script.  When the MSI sees
# exit 1 it triggers Error 1722 + rollback (see PR #375773 burn,
# 2026-05-17 -- that failure's root cause was exactly this).
trap {
    Write-Stage "TRAP" "unhandled exception: $($_.Exception.Message)"
    Write-Host "WARNING: unhandled exception trapped at top level: $_"
    Write-Host "Install step had errors but MSI install will still complete."
    exit 0
}

# Set error action preference - Continue so we always reach the pause
$ErrorActionPreference = "Continue"
Write-Stage "01" "ErrorActionPreference=Continue set"

# Get the installation directory
$InstallDir = "C:\Program Files\SysManage Agent"

# Log file
$LogPath = "C:\ProgramData\SysManage\logs"
$LogFile = Join-Path $LogPath "install.log"
$TranscriptFile = Join-Path $LogPath "install-transcript.log"

# Create log directory if it doesn't exist
if (-not (Test-Path $LogPath)) {
    New-Item -ItemType Directory -Path $LogPath -Force | Out-Null
}

# Start transcript to capture ALL output
Start-Transcript -Path $TranscriptFile -Append

# Function to write log messages
function Write-Log {
    param([string]$Message)
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$timestamp - $Message" | Out-File -FilePath $LogFile -Append
    Write-Host $Message
}

# Track if installation succeeded
$InstallSuccess = $false

Write-Log "=== SysManage Agent Installation ==="
Write-Log "Installation Directory: $InstallDir"
Write-Log "Configuration Directory: C:\ProgramData\SysManage"
Write-Stage "02" "Write-Log/transcript ready, about to enter outer try"

try {
    Write-Stage "03" "entered outer try block"
    # Change to installation directory
    Set-Location $InstallDir
    Write-Stage "04" "Set-Location $InstallDir done"

    # Extract source files from ZIP
    Write-Log "Extracting source files..."
    $SrcZip = Join-Path $InstallDir "src.zip"
    $SrcDir = Join-Path $InstallDir "src"

    if (Test-Path $SrcZip) {
        Write-Stage "05" "src.zip found, expanding"
        if (Test-Path $SrcDir) {
            Remove-Item -Path $SrcDir -Recurse -Force
        }
        # Suppress progress bar during extraction
        $ProgressPreference = 'SilentlyContinue'
        Expand-Archive -Path $SrcZip -DestinationPath $SrcDir -Force
        $ProgressPreference = 'Continue'
        Write-Log "Source files extracted successfully"
        Write-Stage "06" "src.zip expanded OK"

        # Keep ZIP file - it's needed as the KeyPath for Windows Installer component
        # Deleting it would cause Windows Installer to remove all installed files
    } else {
        Write-Log "WARNING: src.zip not found at $SrcZip"
        Write-Stage "06b" "src.zip not present, skipped"
    }

    # Find Python executable
    Write-Log "Searching for Python 3.9+..."
    Write-Stage "07" "Python search loop entry"
    $PythonExe = $null
    # The pinned Python the MSI carries (OpenSSL 3.5: post-quantum key
    # exchange, ROADMAP 28.18) always wins; the search is for older MSIs.
    $BundledPython = Join-Path $InstallDir "python\python.exe"
    if (Test-Path $BundledPython) {
        $PythonExe = $BundledPython
        Write-Log "Using the bundled Python: $BundledPython"
    }
    $PythonCommands = @("python", "python3", "py")

    foreach ($cmd in $PythonCommands) {
        if ($PythonExe) { break }
        try {
            $testPath = (Get-Command $cmd -ErrorAction SilentlyContinue).Source
            if ($testPath) {
                # Verify it's Python 3.9+
                $version = & $cmd --version 2>&1
                if ($version -match "Python 3\.([0-9]+)") {
                    $minor = [int]$Matches[1]
                    if ($minor -ge 9) {
                        $PythonExe = $cmd
                        Write-Log "Found Python: $testPath (version: $version)"
                        break
                    }
                }
            }
        } catch {
            continue
        }
    }

    Write-Stage "08" "Python search loop exit; PythonExe=$($PythonExe)"
    if ($PythonExe) {
        Write-Stage "09" "Python-found branch entered"
        # Create virtual environment
        Write-Log "Creating Python virtual environment..."
        $VenvPath = Join-Path $InstallDir ".venv"
        # Build the new environment BESIDE the current one and swap it in
        # only when it is complete (2026-11-24): deleting the old venv first
        # left no agent at all when pip could not reach PyPI (an air-gapped
        # host, or a network blip during an upgrade).
        $NewVenvPath = Join-Path $InstallDir ".venv.new"
        # Hash-pinned (ROADMAP 28.28): requirements-lock.txt's exact versions
        # and files, with --require-hashes.  The MSI carries it beside this
        # script, so there is no unpinned fallback.
        $LockFile = Join-Path $InstallDir "requirements-lock.txt"
        if (-not (Test-Path $LockFile)) {
            Write-Log "ERROR: requirements-lock.txt not found at $LockFile"
            throw "requirements-lock.txt not found"
        }
        if (Test-Path $NewVenvPath) {
            Remove-Item -Path $NewVenvPath -Recurse -Force -ErrorAction SilentlyContinue
        }

        Write-Stage "10" "venv create -- invoking python -m venv"
        & $PythonExe -m venv $NewVenvPath 2>&1 | Out-File -FilePath $LogFile -Append
        Write-Stage "11" "venv create LASTEXITCODE=$LASTEXITCODE"
        $built = ($LASTEXITCODE -eq 0)
        $NewPython = Join-Path $NewVenvPath "Scripts\python.exe"

        if ($built) {
            # A wheels folder beside the agent (offline media) is used first;
            # pip also honors PIP_FIND_LINKS / PIP_NO_INDEX set by an operator.
            # Otherwise PyPI, three attempts with backoff: a single DNS / TLS
            # blip should not cost the install (pip is idempotent).
            # SHA-512 (ROADMAP 28.28): pip accepts a file matching EITHER
            # digest the lock lists, so the files are downloaded first, each
            # held to BOTH its SHA-256 and its SHA-512 by requirements_lock.py
            # (the MSI carries it), and installed from that folder alone.
            $WheelsDir = Join-Path $InstallDir "wheels"
            $PinnedDir = Join-Path $InstallDir "pip-pinned"
            $LockTool = Join-Path $InstallDir "requirements_lock.py"
            if (Test-Path $PinnedDir) { Remove-Item -Path $PinnedDir -Recurse -Force -ErrorAction SilentlyContinue }
            $pipArgs = @("-m", "pip", "download", "--require-hashes", "-d", $PinnedDir, "-r", $LockFile, "--disable-pip-version-check")
            if (Test-Path $WheelsDir) {
                $pipArgs += @("--no-index", "--find-links", $WheelsDir)
            }
            Write-Log "Running: pip $($pipArgs[2..($pipArgs.Count - 1)] -join ' ')"
            Write-Stage "12" "pip download starting"
            $pipAttempts = 3
            for ($pipTry = 1; $pipTry -le $pipAttempts; $pipTry++) {
                & $NewPython @pipArgs 2>&1 | Tee-Object -FilePath $LogFile -Append
                if ($LASTEXITCODE -eq 0) { break }
                if ($pipTry -lt $pipAttempts) {
                    $wait = $pipTry * 10
                    Write-Log "pip download attempt $pipTry/$pipAttempts failed (exit $LASTEXITCODE); retrying in ${wait}s..."
                    Start-Sleep -Seconds $wait
                }
            }
            $built = ($LASTEXITCODE -eq 0)
            if ($built) {
                if (-not (Test-Path $LockTool)) {
                    Write-Log "ERROR: requirements_lock.py not found at $LockTool"
                    $built = $false
                } else {
                    Write-Log "Checking every downloaded file against both digests in requirements-lock.txt..."
                    & $NewPython -I $LockTool verify $PinnedDir $LockFile 2>&1 | Tee-Object -FilePath $LogFile -Append
                    $built = ($LASTEXITCODE -eq 0)
                    if (-not $built) { Write-Log "ERROR: a downloaded file is not the one requirements-lock.txt pins; nothing was installed" }
                }
            }
            if ($built) {
                Write-Stage "12b" "pip install (offline, verified files) starting"
                & $NewPython -m pip install --require-hashes --no-index --find-links $PinnedDir -r $LockFile --disable-pip-version-check 2>&1 | Tee-Object -FilePath $LogFile -Append
                $built = ($LASTEXITCODE -eq 0)
            }
            Remove-Item -Path $PinnedDir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Stage "13" "pip install LASTEXITCODE=$LASTEXITCODE"
        }

        if (-not $built) {
            Remove-Item -Path $NewVenvPath -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path (Join-Path $VenvPath "Scripts\python.exe")) {
                Write-Log "WARNING: the Python dependencies could not be installed; the current"
                Write-Log "WARNING: environment is kept and the agent keeps running.  Offline,"
                Write-Log "WARNING: put the wheels in $InstallDir\wheels and run the MSI again."
            } else {
                Write-Log "ERROR: Failed to install dependencies. Check log files for details:"
                Write-Log "  $LogFile"
                Write-Log "  $TranscriptFile"
                throw "Failed to install dependencies"
            }
        } else {
            # Swap: stop what runs from the old environment, then replace it.
            $ServiceName = "SysManageAgent"
            $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if ($service -and $service.Status -eq 'Running') {
                Write-Log "Stopping service '$ServiceName' to swap its Python environment..."
                try {
                    Stop-Service -Name $ServiceName -Force -ErrorAction Stop
                } catch {
                    sc.exe stop $ServiceName 2>&1 | Out-File -FilePath $LogFile -Append
                }
                Start-Sleep -Seconds 3
            }
            $OldPython = Join-Path $VenvPath "Scripts\python.exe"
            if (Test-Path $OldPython) {
                Get-Process | Where-Object { $_.Path -eq $OldPython } | Stop-Process -Force -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 3
            }
            $removed = -not (Test-Path $VenvPath)
            for ($i = 1; ($i -le 3) -and (-not $removed); $i++) {
                try {
                    Remove-Item -Path $VenvPath -Recurse -Force -ErrorAction Stop
                    $removed = $true
                } catch {
                    Write-Log "Attempt $i failed to remove the old venv: $_"
                    Start-Sleep -Seconds 3
                }
            }
            if (-not $removed) {
                Remove-Item -Path $NewVenvPath -Recurse -Force -ErrorAction SilentlyContinue
                throw "Could not replace the existing virtual environment (files in use)"
            }
            Rename-Item -Path $NewVenvPath -NewName ".venv"
            Write-Log "Dependencies installed successfully"
        }
        Write-Stage "14" "Python branch complete"
    } else {
        Write-Stage "09b" "Python-not-found soft-fail branch"
        # Soft-fail: same rationale as check-python.ps1's matching
        # block.  Without Python on PATH we cannot build the venv
        # or install Python dependencies, but the MSI install
        # itself must still complete cleanly so:
        #   * winget-pkgs sandboxed validation passes (sandbox has
        #     no internet access to python.org for check-python.ps1
        #     to install Python)
        #   * offline / air-gapped installs proceed and the
        #     operator installs Python afterwards
        # After installing Python 3.9+, the operator re-runs the
        # MSI; the MajorUpgrade element detects the existing
        # install, the custom actions fire again, and Python is
        # now on PATH so venv + pip install succeed.
        Write-Log "WARNING: Python 3.9+ not found on PATH."
        Write-Log "WARNING: Skipping virtual-env and dependency install."
        Write-Log "WARNING: Install Python 3.9+ from https://www.python.org/downloads/"
        Write-Log "WARNING: then re-run the SysManage Agent MSI to finish setup."
    }

    Write-Stage "15" "post-python block, starting config file step"
    # Create configuration file if it doesn't exist
    $ConfigDir = "C:\ProgramData\SysManage"
    $ConfigFile = Join-Path $ConfigDir "sysmanage-agent.yaml"
    $ExampleConfig = Join-Path $ConfigDir "sysmanage-agent.yaml.example"

    if (-not (Test-Path $ConfigFile)) {
        if (Test-Path $ExampleConfig) {
            Write-Log "Creating default configuration from example..."
            Copy-Item $ExampleConfig $ConfigFile
            Write-Log ""
            Write-Log "IMPORTANT: Please edit the configuration file:"
            Write-Log "  $ConfigFile"
            Write-Log ""
            Write-Log "You must configure the following settings:"
            Write-Log "  - server.hostname: Your SysManage server hostname"
            Write-Log "  - server.port: Your SysManage server port"
            Write-Log "  - server.use_https: Set to true for production"
            Write-Log ""
        } else {
            Write-Log "WARNING: No example configuration file found"
            Write-Log "Please create a configuration file at: $ConfigFile"
        }
    } else {
        Write-Log "Configuration file already exists: $ConfigFile"
    }

    Write-Stage "16" "config file step done"
    # Create database directory
    $DbDir = "C:\ProgramData\SysManage\db"
    if (-not (Test-Path $DbDir)) {
        Write-Log "Creating database directory..."
        New-Item -ItemType Directory -Path $DbDir -Force | Out-Null
    }
    Write-Stage "17" "db dir step done"

    # The agent's own files: C:\ProgramData\SysManage holds its configuration
    # (enrollment token, command_policy), its database, logs and its client
    # key.  ProgramData lets every local user read a new folder and create
    # files in it, so another user could read the key or put a configuration
    # here before one exists.  SYSTEM (the service) and Administrators only;
    # what is already inside inherits that.  Well-known SIDs, so this works
    # in every Windows language.
    # The same for its backup state (%ProgramData%\sysmanage-agent: backup
    # keys, and tools it downloads and runs as SYSTEM) and its install folder
    # (its code and Python; a folder the MSI was pointed at outside Program
    # Files can inherit "Authenticated Users: Modify").  Owner first: whoever
    # owns a file may change its permissions back.  The agent checks all
    # three again at every start (core/windows_own_files.py).
    $StateDir = Join-Path $env:ProgramData "sysmanage-agent"
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    foreach ($OwnDir in @($ConfigDir, $StateDir, $InstallDir)) {
        try {
            & icacls.exe $OwnDir /setowner "*S-1-5-32-544" /T /C /Q | Out-Null
            # The whole DACL in one step: icacls /grant:r would leave another
            # account's explicit entries (a squatter's "Everyone") in place.
            $OwnAcl = Get-Acl -LiteralPath $OwnDir -ErrorAction Stop
            $OwnAcl.SetSecurityDescriptorSddlForm("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "Access")
            Set-Acl -LiteralPath $OwnDir -AclObject $OwnAcl -ErrorAction Stop
            if (Get-ChildItem -LiteralPath $OwnDir -Force -ErrorAction SilentlyContinue) {
                & icacls.exe (Join-Path $OwnDir "*") /reset /T /C /Q | Out-Null
            }
            Write-Log "Restricted $OwnDir to SYSTEM and Administrators"
        } catch {
            Write-Log "WARNING: could not restrict the permissions of ${OwnDir}: $_"
        }
    }

    # Mark installation as successful
    $InstallSuccess = $true
    Write-Stage "18" "InstallSuccess=true"

    Write-Log ""
    Write-Log "=== Installation Complete ==="
    Write-Log ""
    Write-Log "The SysManage Agent service will be created next."
    Write-Log ""
    Write-Log "Next steps:"
    Write-Log "1. Edit configuration: $ConfigFile"
    Write-Log "2. Start the service:"
    Write-Log "   Start-Service SysManageAgent"
    Write-Log ""
    Write-Log "To check service status:"
    Write-Log "   Get-Service SysManageAgent"
    Write-Log ""
    Write-Log "To view logs:"
    Write-Log "   Get-Content C:\ProgramData\SysManage\logs\agent.log -Tail 50"
    Write-Log ""

} catch {
    Write-Stage "19" "outer catch entered: $($_.Exception.Message)"
    Write-Log ""
    Write-Log "=== INSTALLATION FAILED ==="
    Write-Log "Error: $_"
    Write-Log ""
    Write-Log "Check log files for details:"
    Write-Log "  $LogFile"
    Write-Log "  $TranscriptFile"
    Write-Log ""
} finally {
    Write-Stage "20" "finally entered, about to Stop-Transcript"
    # Stop transcript -- wrapped so a "no active transcript" terminating
    # error never escapes finally (would otherwise make the script exit
    # with code 1 regardless of the explicit ``exit 0`` after this block).
    try { Stop-Transcript } catch { Write-Host "Stop-Transcript error swallowed: $_" }
    Write-Stage "21" "Stop-Transcript wrapper done"

    # ALWAYS pause so user can see output
    Write-Host ""
    Write-Host "=====================================" -ForegroundColor Yellow
    if ($InstallSuccess) {
        Write-Host "Installation completed successfully!" -ForegroundColor Green
    } else {
        Write-Host "Installation FAILED - see errors above" -ForegroundColor Red
    }
    Write-Host "=====================================" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Log files:" -ForegroundColor Cyan
    Write-Host "  $LogFile" -ForegroundColor Gray
    Write-Host "  $TranscriptFile" -ForegroundColor Gray
    Write-Host ""
}

# NEVER exit non-zero -- the WiX CustomAction uses ``Return="check"``,
# which rolls back the entire MSI on any non-zero return.  That cascades
# into ``Installation Verification: Completed`` / ``##[error] Failed`` on
# winget-pkgs validation (PR #375773 burn, 2026-05-17) because the MSI
# rolls back, no ARP entry is written, and the verifier sees nothing.
# Any failure inside this script (venv create, pip install, config
# write, etc.) leaves the MSI partially set up but landed; operator
# can re-run the MSI after fixing whatever broke (typically: install
# Python 3.9+ and re-run for MajorUpgrade to re-fire the CAs).
Write-Stage "22" "post-finally code reached; InstallSuccess=$InstallSuccess"
if (-not $InstallSuccess) {
    # The exit code stays 0 (see the block above) -- but a failure must not be
    # INVISIBLE.  This custom action runs with -WindowStyle Hidden, so nothing
    # written here reaches a human: the operator sees only Windows reporting a
    # successful install, and finds out later when the agent never checks in.
    # The server MSI hit exactly this: a completely broken install reported
    # success while its service restart-looped.  Record it where it can be found
    # after the fact.
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists("SysManageAgent")) {
            [System.Diagnostics.EventLog]::CreateEventSource("SysManageAgent", "Application")
        }
        Write-EventLog -LogName Application -Source "SysManageAgent" -EntryType Error -EventId 1000 `
            -Message ("SysManage Agent installation did not complete successfully. " +
                      "The MSI was allowed to land so the install can be repaired in place. " +
                      "See $LogFile for the failure and recovery steps.")
    } catch { }

    Write-Host ""
    Write-Host "=====================================" -ForegroundColor Yellow
    Write-Host "Install step had errors -- MSI install will still complete." -ForegroundColor Yellow
    Write-Host "The agent will NOT run until this is fixed." -ForegroundColor Yellow
    Write-Host "See $LogFile for the failure and recovery steps." -ForegroundColor Yellow
    Write-Host "An error has also been written to the Application event log." -ForegroundColor Yellow
    Write-Host "=====================================" -ForegroundColor Yellow
    Write-Host ""
}
Write-Stage "23" "about to exit 0"
exit 0
