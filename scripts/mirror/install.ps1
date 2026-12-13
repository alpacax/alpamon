#requires -Version 5.1
# This installer downloads Alpamon from packages.alpacax.com.
<#
.SYNOPSIS
    Install the Alpamon agent on Windows.

.DESCRIPTION
    Downloads Alpamon from the package host and verifies its SHA-256
    against the release manifest before extracting and running alpamon.exe.
    For the latest release, the release pointer supplies the manifest hash.
    This script is available at https://packages.alpacax.com/alpamon/releases/v<V>/install.ps1.
    Copy the command from your Alpacon workspace to verify the script against its pinned SHA-256.
    The register command copies the binary to %ProgramFiles%\alpamon\
    and creates a Windows Service. Intended for cloud-init, Packer,
    EC2 UserData, and Azure Custom Script Extension.

    Parameters can be provided on the command line or via environment
    variables (ALPAMON_URL, ALPAMON_TOKEN, ALPAMON_NAME,
    ALPAMON_VERSION).

.PARAMETER Url
    Alpacon console URL. Required.

.PARAMETER Token
    Registration token with the servers:register scope. Required.

.PARAMETER Name
    Server name. Defaults to the machine hostname.

.PARAMETER Version
    Specific release tag to install (e.g., "v2.11.0" or "2.11.0").
    Defaults to the latest release. A leading "v" is added if missing.

.EXAMPLE
    # Interactive install.
    .\install.ps1 -Url https://alpacon.example.com -Token <TOKEN>

#>
[CmdletBinding()]
param(
    [string]$Url     = $env:ALPAMON_URL,
    [string]$Token   = $env:ALPAMON_TOKEN,
    [string]$Name    = $env:ALPAMON_NAME,
    [string]$Version = $env:ALPAMON_VERSION
)

$ErrorActionPreference = "Stop"
# Avoid the cost of rendering download progress on Windows PowerShell 5.1.
$previousProgressPreference = $ProgressPreference
$ProgressPreference = "SilentlyContinue"

# Pre-declared here so the outer catch/finally can reference them even
# if a throw happens before the assignment points below.
$serviceWasRunning = $false
$tempDir = $null
$baseUrl = 'https://packages.alpacax.com/alpamon'
$rehearsal = $baseUrl.EndsWith('/alpamon-rehearsal')
$previousSecurityProtocol = $null
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $previousSecurityProtocol = [Net.ServicePointManager]::SecurityProtocol
}

try {
    if ($Version) {
        if ($Version -cnotmatch '\Av?([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9A-Za-z.-]+)?\z') {
            throw "Invalid Alpamon release version."
        }
        if (-not $rehearsal) {
            $requested = [version]$Matches[1]
            $firstMirrored = [version]'2.11.0'
            if ($requested -lt $firstMirrored -or ($requested -eq $firstMirrored -and $Version.Contains('-'))) {
                $legacyTag = "v$($Version.TrimStart('v'))"
                throw "packages.alpacax.com serves v2.11.0 and later. Pass -Version $legacyTag to the installer at https://raw.githubusercontent.com/alpacax/alpamon/$legacyTag/scripts/install.ps1"
            }
        }
    }
    if (-not $Url -or -not $Token) {
        throw "Url and Token are required (pass as parameters or set ALPAMON_URL / ALPAMON_TOKEN)."
    }

    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw "install.ps1 must be run from an elevated (Administrator) PowerShell."
    }

    # Windows PowerShell uses ServicePointManager. PowerShell 7 uses OS TLS defaults.
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $tls = [Net.SecurityProtocolType]::Tls12
        if ([Enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) {
            $tls = $tls -bor [Net.SecurityProtocolType]'Tls13'
        }
        [Net.ServicePointManager]::SecurityProtocol = $tls
        Write-Verbose "Forced ServicePointManager.SecurityProtocol = $tls (Windows PowerShell 5.x path)."
    }
    $manifestHash = $null
    if (-not $Version) {
        Write-Host "Resolving latest Alpamon release..."
        $latest = Invoke-RestMethod -Uri "$baseUrl/latest.json" -UseBasicParsing -MaximumRedirection 0
        $latestTagPattern = '\Av[0-9]+\.[0-9]+\.[0-9]+\z'
        if ($rehearsal) { $latestTagPattern = '\Av[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\z' }
        if ($latest.tag_name -isnot [string] -or $latest.tag_name -cnotmatch $latestTagPattern -or
            $latest.checksums_sha256 -isnot [string] -or $latest.checksums_sha256 -notmatch '\A[a-f0-9]{64}\z') {
            throw "Invalid latest Alpamon release pointer."
        }
        $Version = $latest.tag_name
        $manifestHash = $latest.checksums_sha256
    }
    $versionBare = $Version.TrimStart('v')
    $releaseUrl = "$baseUrl/releases/v$versionBare"
    $archiveName = "alpamon-$versionBare-windows-amd64.tar.gz"
    $checksumsName = "alpamon-$versionBare-checksums.sha256"

    # Apply the ACL at creation so downloads and extracted files are protected
    # throughout verification and execution, including when running as SYSTEM.
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    $workPath = Join-Path $programFiles ("alpamon-install-" + [Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $workPath) {
        throw "Install work directory already exists: $workPath"
    }
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $workDir = [IO.Directory]::CreateDirectory($workPath, $security)
    }
    else {
        $workDir = [IO.FileSystemAclExtensions]::CreateDirectory($security, $workPath)
    }
    $acl = Get-Acl -LiteralPath $workDir.FullName
    $sid = [Security.Principal.SecurityIdentifier]
    $rules = $acl.GetAccessRules($true, $true, $sid)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $trustees = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object)
    if (($workDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $acl.GetOwner($sid).Value -ne 'S-1-5-32-544' -or -not $acl.AreAccessRulesProtected -or
        ($trustees -join ',') -ne 'S-1-5-18,S-1-5-32-544') {
        throw "Unexpected owner or DACL on install work directory: $workPath"
    }
    foreach ($rule in $rules) {
        if ($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $rule.FileSystemRights -ne 'FullControl' -or
            $rule.InheritanceFlags -ne $inherit -or $rule.PropagationFlags -ne 'None') {
            throw "Unexpected access rule on install work directory: $workPath"
        }
    }
    $tempDir = $workDir.FullName

    $archivePath   = Join-Path $tempDir "alpamon.tar.gz"
    $checksumsPath = Join-Path $tempDir $checksumsName

    Write-Host "Downloading $releaseUrl/$checksumsName ..."
    Invoke-WebRequest -Uri "$releaseUrl/$checksumsName" -OutFile $checksumsPath -UseBasicParsing -MaximumRedirection 0
    if ($manifestHash -and (Get-FileHash -Algorithm SHA256 -LiteralPath $checksumsPath).Hash -ne $manifestHash) {
        throw "SHA-256 mismatch for $checksumsName."
    }

    $expectedHash = $null
    foreach ($line in Get-Content -LiteralPath $checksumsPath) {
        if ($line -cnotmatch '\A([0-9a-fA-F]{64}) [ *]([A-Za-z0-9._-]+)\z') {
            throw "Invalid checksum line in $checksumsName."
        }
        if ($Matches[2] -ceq $archiveName) {
            if ($expectedHash) {
                throw "Duplicate checksum for $archiveName in $checksumsName."
            }
            $expectedHash = $Matches[1]
        }
    }
    if (-not $expectedHash) {
        throw "Checksum for $archiveName not found in $checksumsName."
    }

    Write-Host "Downloading $releaseUrl/$archiveName ..."
    Invoke-WebRequest -Uri "$releaseUrl/$archiveName" -OutFile $archivePath -UseBasicParsing -MaximumRedirection 0
    $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch for ${archiveName}: expected $expectedHash, got $actualHash."
    }
    Write-Host "Checksum verified."

    Write-Host "Extracting..."
    # Use the Windows-supplied extractor so PATH cannot redirect an elevated install.
    $systemDir = [Environment]::SystemDirectory
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $systemDir = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) 'Sysnative'
    }
    $tarExe = Join-Path $systemDir 'tar.exe'
    if (-not (Test-Path -LiteralPath $tarExe -PathType Leaf)) {
        throw "Windows tar.exe not found. Windows 10 1803 / Server 2019 or newer is required."
    }
    & $tarExe -xzf $archivePath -C $tempDir
    if ($LASTEXITCODE -ne 0) {
        throw "tar extraction failed (exit code $LASTEXITCODE). Windows 10 1803 / Server 2019 or newer required."
    }

    $exePath = Join-Path $tempDir "alpamon.exe"
    if (-not (Test-Path $exePath)) {
        throw "alpamon.exe not found in the extracted archive."
    }

    # Stop the existing service to release its executable for replacement.
    # Keep track of whether to restart it if registration fails.
    $existingService = Get-Service -Name alpamon -ErrorAction SilentlyContinue
    if ($existingService) {
        if ($existingService.Status -eq 'Running') { $serviceWasRunning = $true }
        if ($existingService.Status -eq 'Stopped') {
            Write-Host "Existing alpamon service detected (status: Stopped); leaving as-is."
        }
        else {
            Write-Host "Existing alpamon service detected (status: $($existingService.Status)). Stopping..."
            if ($existingService.Status -ne 'StopPending') {
                Stop-Service -Name alpamon -Force -ErrorAction Stop
            }
            # Stop-Service can return before SCM releases the executable.
            $existingService.WaitForStatus('Stopped', '00:00:30')
        }
    }

    $registerArgs = @("register", "--url", $Url, "--token", $Token)
    if ($Name) { $registerArgs += @("--name", $Name) }

    Write-Host "Running alpamon register (installs to Program Files and starts the service)..."
    & $exePath @registerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "alpamon register failed with exit code $LASTEXITCODE."
    }

    Write-Host ""
    Write-Host "Alpamon installed and registered."
}
catch {
    if ($serviceWasRunning) {
        Write-Warning "Install failed; attempting to restart previously-running alpamon service."
        Start-Service -Name alpamon -ErrorAction SilentlyContinue
    }
    throw
}
finally {
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [Net.ServicePointManager]::SecurityProtocol = $previousSecurityProtocol
        Write-Verbose "Restored ServicePointManager.SecurityProtocol = $previousSecurityProtocol."
    }
    $ProgressPreference = $previousProgressPreference
}
