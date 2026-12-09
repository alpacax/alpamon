#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$githubHosts = 'github.com', 'api.github.com', 'raw.githubusercontent.com',
    'release-assets.githubusercontent.com', 'objects.githubusercontent.com'
Add-Content -LiteralPath $hostsFile -Value (@('') + @($githubHosts | ForEach-Object { "0.0.0.0 $_" }))
Clear-DnsClientCache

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

function Invoke-InstallerProbe($Installer, $Tag, [switch]$Tamper) {
    # Intercept the real downloads to inspect the work directory before any
    # bytes are written. The tamper case changes only the downloaded archive.
    $state = @{ WorkDir = $null; Tampered = $false }
    function Invoke-WebRequest([uri]$Uri, [string]$OutFile, [switch]$UseBasicParsing, [int]$MaximumRedirection) {
        $state.WorkDir = Split-Path -Parent $OutFile
        Assert-ProtectedDirectory $state.WorkDir
        Microsoft.PowerShell.Utility\Invoke-WebRequest @PSBoundParameters
        if ($Tamper -and $Uri.AbsolutePath.EndsWith('.tar.gz')) {
            [IO.File]::AppendAllText($OutFile, 'altered archive bytes')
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
    if (-not $state.WorkDir -or (Test-Path -LiteralPath $state.WorkDir)) {
        throw 'The installer did not use and remove a protected work directory.'
    }
    if ($Tamper) {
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

$matches = @(Get-Content -LiteralPath $manifest | Where-Object { $_ -cmatch '\A[0-9a-fA-F]{64} [ *]install\.ps1\z' })
if ($matches.Count -ne 1 -or (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash -ne $matches[0].Substring(0, 64)) {
    throw 'Could not verify the mirrored install.ps1.'
}
if ($baseUrl -ne $production) {
    $content = [IO.File]::ReadAllText($installer)
    if (-not $content.Contains("'$production'")) { throw 'Installer package URL was not found.' }
    [IO.File]::WriteAllText($installer, $content.Replace("'$production'", "'$baseUrl'"), [Text.UTF8Encoding]::new($true))
}

Invoke-InstallerProbe $installer $env:RELEASE_TAG -Tamper
Invoke-InstallerProbe $installer $env:RELEASE_TAG
if ($env:LATEST_AVAILABLE -eq 'true') {
    Invoke-InstallerProbe $installer
}
# GitHub Actions propagates the last native exit code, which here is the expected failed registration.
exit 0
