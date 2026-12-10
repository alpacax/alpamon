#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$githubHosts = 'github.com', 'api.github.com', 'raw.githubusercontent.com',
    'release-assets.githubusercontent.com', 'objects.githubusercontent.com'
Add-Content -LiteralPath $hostsFile -Value (@('') + @($githubHosts | ForEach-Object { "0.0.0.0 $_"; ":: $_" }))
& ipconfig.exe /flushdns
if ($LASTEXITCODE -ne 0) { throw 'Could not flush the DNS cache.' }
foreach ($githubHost in $githubHosts) {
    try {
        $addresses = [Net.Dns]::GetHostAddresses($githubHost)
    }
    catch [Net.Sockets.SocketException] {
        $addresses = @()
    }
    foreach ($address in $addresses) {
        if ($address.IPAddressToString -notin @('0.0.0.0', '::')) {
            throw "GitHub hostname $githubHost resolves to $address despite the hosts file block."
        }
    }
    $reachable = $true
    try {
        Invoke-WebRequest -Uri "https://$githubHost" -Method Head -TimeoutSec 5 -UseBasicParsing -MaximumRedirection 0 | Out-Null
    }
    catch {
        $reachable = $null -ne $_.Exception.Response
    }
    if ($reachable) { throw "GitHub is still reachable at https://$githubHost." }
}

function Assert-ProtectedDirectory($Path) {
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if ((Split-Path -Parent $Path) -ne $programFiles -or (Split-Path -Leaf $Path) -notmatch '^alpamon-install-[a-f0-9]{32}$') {
        throw "Unexpected install work directory: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    $sid = [Security.Principal.SecurityIdentifier]
    $rules = $acl.GetAccessRules($true, $true, $sid)
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sid).Value -ne 'S-1-5-32-544' -or $rules.Count -ne 2) {
        throw "Install work directory does not have the protected administrator ACL: $Path"
    }
    $allowed = @('S-1-5-18', 'S-1-5-32-544')
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($rule in $rules) {
        if ($rule.IdentityReference.Value -notin $allowed -or $rule.IsInherited -or
            $rule.AccessControlType -ne 'Allow' -or $rule.FileSystemRights -ne 'FullControl' -or
            $rule.InheritanceFlags -ne $inherit -or $rule.PropagationFlags -ne 'None') {
            throw "Unexpected ACL entry on install work directory: $rule"
        }
        $allowed = @($allowed | Where-Object { $_ -ne $rule.IdentityReference.Value })
    }
}

function Invoke-InstallerProbe($Installer, $Tag, [ValidateSet('Archive', 'Manifest', 'LegacyVersion')][string]$FailureMode) {
    # Inspect the protected work directory before anything is downloaded.
    $state = @{ WorkDir = $null; Tampered = $false; ArchiveRequested = $false }
    function Invoke-WebRequest([uri]$Uri, [string]$OutFile, [switch]$UseBasicParsing, [int]$MaximumRedirection) {
        $isArchive = $Uri.AbsolutePath.EndsWith('.tar.gz')
        if ($isArchive) { $state.ArchiveRequested = $true }
        $state.WorkDir = Split-Path -Parent $OutFile
        Assert-ProtectedDirectory $state.WorkDir
        Microsoft.PowerShell.Utility\Invoke-WebRequest @PSBoundParameters
        if (($FailureMode -eq 'Archive' -and $isArchive) -or
            ($FailureMode -eq 'Manifest' -and $Uri.AbsolutePath.EndsWith('-checksums.sha256'))) {
            [IO.File]::AppendAllText($OutFile, 'altered download bytes')
            $state.Tampered = $true
        }
    }
    $arguments = @{ Url = 'http://127.0.0.1:1'; Token = 'probe-invalid-token' }
    if ($Tag) { $arguments.Version = $Tag }
    $output = [Collections.Generic.List[string]]::new()
    $failure = $null
    try {
        & $Installer @arguments 6>&1 | ForEach-Object { $output.Add([string]$_); Write-Host $_ }
    }
    catch {
        $failure = $_.Exception.Message
    }
    if ($FailureMode -eq 'LegacyVersion') {
        $legacyUrl = "https://raw.githubusercontent.com/alpacax/alpamon/v$($Tag.TrimStart('v'))/scripts/install.ps1"
        if ($state.WorkDir -or $failure -notlike "packages.alpacax.com serves v2.11.0 and later.*$legacyUrl") {
            throw "Expected an older version to be rejected before downloads. Got: $failure"
        }
        Write-Host 'Older version rejected before downloads.'
        return
    }
    if (-not $state.WorkDir -or (Test-Path -LiteralPath $state.WorkDir)) {
        throw 'The installer did not use and remove a protected work directory.'
    }
    if ($FailureMode -eq 'Manifest') {
        if (-not $state.Tampered -or $state.ArchiveRequested -or
            $failure -notlike 'SHA-256 mismatch for *-checksums.sha256.') {
            throw "Expected the tampered manifest to fail before downloading the archive. Got: $failure"
        }
        Write-Host 'Tampered latest manifest rejected before downloading the archive.'
    }
    elseif ($FailureMode -eq 'Archive') {
        if (-not $state.Tampered -or $output -contains 'Extracting...' -or
            $failure -notlike 'SHA-256 mismatch for *-windows-amd64.tar.gz:*') {
            throw "Expected the tampered archive to fail before extraction. Got: $failure"
        }
        Write-Host 'Tampered archive rejected before extraction.'
    }
    elseif ($failure -notlike 'alpamon register failed with exit code *' -or
        $output -notcontains 'Registering server: http://127.0.0.1:1' -or
        (Get-Service -Name alpamon -ErrorAction SilentlyContinue)) {
        throw "Expected the verified binary to reach registration and fail against the dummy workspace. Got: $failure"
    }
    else {
        Write-Host 'Verified installer reached registration with GitHub blocked.'
    }
}

$production = 'https://packages.alpacax.com/alpamon'
if ($env:RELEASE_PREFIX -notin @('alpamon', 'alpamon-rehearsal') -or
    $env:RELEASE_TAG -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\z') {
    throw 'Invalid published release location.'
}
$baseUrl = "https://packages.alpacax.com/$env:RELEASE_PREFIX"
$releaseUrl = "$baseUrl/releases/$env:RELEASE_TAG"
$version = $env:RELEASE_TAG.Substring(1)
$manifest = Join-Path $env:RUNNER_TEMP "alpamon-$version-checksums.sha256"
$installer = Join-Path $env:RUNNER_TEMP 'alpamon-probe-install.ps1'
Invoke-WebRequest -Uri "$releaseUrl/alpamon-$version-checksums.sha256" -OutFile $manifest -UseBasicParsing -MaximumRedirection 0
Invoke-WebRequest -Uri "$releaseUrl/install.ps1" -OutFile $installer -UseBasicParsing -MaximumRedirection 0

$installerLines = @(Get-Content -LiteralPath $manifest | Where-Object { $_ -cmatch '\A[0-9a-fA-F]{64} [ *]install\.ps1\z' })
if ($installerLines.Count -ne 1 -or (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash -ne $installerLines[0].Substring(0, 64)) {
    throw 'Could not verify the mirrored install.ps1.'
}
Invoke-InstallerProbe $installer '2.10.0' -FailureMode LegacyVersion
Invoke-InstallerProbe $installer 'v2.11.0-rc.1' -FailureMode LegacyVersion
if ($baseUrl -ne $production) {
    $content = [IO.File]::ReadAllText($installer)
    if (-not $content.Contains("'$production'")) { throw 'Installer package URL was not found.' }
    [IO.File]::WriteAllText($installer, $content.Replace("'$production'", "'$baseUrl'"), [Text.UTF8Encoding]::new($true))
}

Invoke-InstallerProbe $installer $env:RELEASE_TAG -FailureMode Archive
Invoke-InstallerProbe $installer $env:RELEASE_TAG
Invoke-InstallerProbe $installer -FailureMode Manifest
Invoke-InstallerProbe $installer
# GitHub Actions propagates the last native exit code, which here is the expected failed registration.
exit 0
