# Called by TestWindowsServiceLog on a disposable Windows Server runner.
param([switch]$CheckAccess)

$ErrorActionPreference = 'Stop'
$path = Join-Path $env:ProgramData 'alpamon\log\alpamon.log'
if ($CheckAccess) {
    foreach ($file in @($path, "$path.1")) {
        foreach ($access in 'Read', 'Write') {
            try {
                $stream = [IO.File]::Open($file, 'Open', $access, 'ReadWrite, Delete')
                $stream.Dispose()
                throw "Standard user has $access access to $file"
            } catch [UnauthorizedAccessException] {
                # Both files require administrator access.
            }
        }
    }
    $sample = New-TemporaryFile
    try {
        & icacls.exe $sample.FullName /setintegritylevel M /Q
        if ($LASTEXITCODE -ne 0) { throw 'Could not set Medium integrity on the test file' }
        & icacls.exe $sample.FullName /setintegritylevel H /Q
        if ($LASTEXITCODE -eq 0) { throw 'Standard user set High integrity' }
    } finally {
        Remove-Item -LiteralPath $sample.FullName
    }
    exit 0
}

if ($PSVersionTable.PSVersion.Major -ne 5) { throw 'Requires Windows PowerShell 5.1' }
Stop-Service alpamon
if (Test-Path "$path.1") { throw 'Expected a single log before rotation' }
$stream = [IO.File]::Open($path, 'Open', 'Write', 'ReadWrite, Delete')
try {
    $marker = [Text.Encoding]::ASCII.GetBytes("`nrotation check`n")
    $stream.Position = 20MB - $marker.Length
    $stream.Write($marker, 0, $marker.Length)
} finally {
    $stream.Dispose()
}
$job = Start-Job -ArgumentList $path -ScriptBlock {
    param($file)
    Get-Content -LiteralPath $file -Tail 1 -Wait
}
function Wait-ForLine($pattern) {
    $until = (Get-Date).AddSeconds(15)
    do {
        if ((Receive-Job $job -Keep -ErrorAction SilentlyContinue) -match $pattern) { return $true }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $until)
    return $false
}
try {
    if (-not (Wait-ForLine 'rotation check')) { throw 'Tail did not start' }
    Start-Service alpamon
    $sawStart = Wait-ForLine 'Starting alpamon'
    $rotated = Test-Path "$path.1"
    Write-Host "Windows PowerShell 5.1 rotated with reader open: $rotated"
    Write-Host "Windows PowerShell 5.1 saw the next start: $sawStart"
    if (-not $rotated -and -not $sawStart) { throw 'Tail missed a write to the original file' }
} finally {
    Stop-Job $job
    Remove-Job $job
}
# A reader may prevent rotation until it closes. Generate another line in that case.
if (-not (Test-Path "$path.1")) { Restart-Service alpamon }
if (-not (Test-Path "$path.1")) { throw 'No previous log' }
$previous = [IO.File]::OpenRead("$path.1")
try {
    $previous.Position = 20MB - $marker.Length
    $saved = New-Object byte[] $marker.Length
    if ($previous.Read($saved, 0, $saved.Length) -ne $marker.Length -or
        [Text.Encoding]::ASCII.GetString($saved) -ne "`nrotation check`n") {
        throw 'Previous log did not retain the marker'
    }
} finally {
    $previous.Dispose()
}
$until = (Get-Date).AddSeconds(15)
while (-not ((Get-Content -LiteralPath $path -Tail 100) -match 'Starting alpamon')) {
    if ((Get-Date) -gt $until) { throw 'Reopening the log did not show the new start' }
    Start-Sleep -Milliseconds 250
}

$probe = Join-Path $env:ProgramFiles 'alpamon\check-access.ps1'
Copy-Item -LiteralPath $PSCommandPath -Destination $probe
$name = 'log' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$password = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid()) -AsPlainText -Force
$user = New-LocalUser -Name $name -Password $password
try {
    $group = Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $group | Where-Object { $_.SID -eq $user.SID })) {
        Add-LocalGroupMember -Group $group -Member $user
    }
    $credential = [PSCredential]::new("$env:COMPUTERNAME\$name", $password)
    $process = Start-Process -FilePath "$PSHOME\powershell.exe" -Credential $credential -LoadUserProfile `
        -WorkingDirectory $env:windir -ArgumentList "-NoProfile -NonInteractive -File `"$probe`" -CheckAccess" -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "Standard user check failed ($($process.ExitCode))" }
} finally {
    Remove-LocalUser -SID $user.SID
    Remove-Item -LiteralPath $probe
}
