param(
    [Parameter(Mandatory=$true)][string]$VmName,
    [Parameter(Mandatory=$true)][string]$GuestExportPath,
    [string]$GuestUser = 'nish',
    [int]$TimeoutSeconds = 20,
    [int]$PollSeconds = 2,
    [int]$MaxRetries = 4,
    [switch]$Once
)

$ErrorActionPreference = 'Stop'
if ($PollSeconds -lt 1 -or $PollSeconds -gt 60 -or $TimeoutSeconds -lt 1 -or
    $TimeoutSeconds -gt 300 -or $MaxRetries -lt 1 -or $MaxRetries -gt 10) {
    throw 'PollSeconds, TimeoutSeconds or MaxRetries outside supported bounds'
}
Import-Module (Join-Path $PSScriptRoot 'soc-transfer.psm1') -Force
$vbox = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
if (-not $vbox) {
    $candidate = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    if (-not (Test-Path -LiteralPath $candidate)) { throw 'VBoxManage.exe not found. Check the VirtualBox host installation.' }
    $vboxPath = $candidate
} else { $vboxPath = $vbox.Source }

$runtime = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-soc'
[IO.Directory]::CreateDirectory($runtime) | Out-Null
$destination = Join-Path $runtime 'events.jsonl'
$statusPath = Join-Path $runtime 'transfer-status.json'
$passwordFile = Join-Path $runtime ('.guest-pass-' + [guid]::NewGuid().ToString('N'))
$secret = Read-Host "Kali password for $GuestUser (used only by VirtualBox guestcontrol)" -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
try {
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    [IO.File]::WriteAllText($passwordFile, $plain, [Text.UTF8Encoding]::new($false))
    $plain = $null
} finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = Get-Acl -LiteralPath $passwordFile
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }
    $allow = New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'Allow')
    $acl.AddAccessRule($allow)
    Set-Acl -LiteralPath $passwordFile -AclObject $acl

    $status = @{ schema_version = 1; state = 'waiting'; last_attempt_utc = $null;
                 last_success_utc = $null; last_changed_utc = $null;
                 transferred_bytes = 0; event_count = 0; source_last_event_utc = $null;
                 error_count = 0; last_error_code = $null }
    if (Test-Path -LiteralPath $statusPath) {
        try {
            $previous = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
            if ($previous.schema_version -eq 1) {
                foreach ($key in @('last_success_utc','last_changed_utc','transferred_bytes',
                                    'event_count','source_last_event_utc','error_count')) {
                    $status[$key] = $previous.$key
                }
            }
        } catch { }
    }
    Write-Host "Pulling sanitized SOC events from $VmName to the private Windows SOC runtime. Press Ctrl+C to stop."
    $failures = 0
    $lastHeartbeat = [DateTimeOffset]::MinValue
    while ($true) {
        $status.last_attempt_utc = [DateTimeOffset]::UtcNow.ToString('o')
        try {
            $result = Invoke-SocSnapshotTransfer -Executable $vboxPath `
                -Arguments @('guestcontrol', $VmName, 'copyfrom', "--username=$GuestUser",
                             "--passwordfile=$passwordFile", $GuestExportPath) `
                -Destination $destination -TimeoutSeconds $TimeoutSeconds
            $recovered = $failures -gt 0
            $failures = 0
            $status.state = $result.State
            $status.last_success_utc = [DateTimeOffset]::UtcNow.ToString('o')
            if ($result.State -eq 'updated') { $status.last_changed_utc = $status.last_success_utc }
            $status.transferred_bytes = $result.Bytes
            $status.event_count = $result.Events
            $status.source_last_event_utc = $result.LastEventUtc
            $status.last_error_code = $null
            Write-SocTransferStatus -Path $statusPath -Status $status
            if ($recovered) { Write-Host 'SOC transfer recovered.' }
            $now = [DateTimeOffset]::UtcNow
            if ($result.State -eq 'updated' -or $recovered -or ($now - $lastHeartbeat).TotalSeconds -ge 30) {
                Write-Host ("SOC transfer {0}: {1} bytes, {2} events; last source event {3}; success {4}; errors {5}" -f
                    $result.State, $result.Bytes, $result.Events, $result.LastEventUtc,
                    $status.last_success_utc, $status.error_count)
                $lastHeartbeat = $now
            }
            if ($Once) { break }
            Start-Sleep -Seconds $PollSeconds
        } catch {
            $code = $_.Exception.Message
            if ($code -notmatch '^(missing_snapshot|empty_snapshot|snapshot_too_large|incomplete_jsonl|oversized_event|invalid_jsonl|invalid_schema|unexpected_field|invalid_timestamp|transfer_timeout|transfer_process_still_running|guestcontrol_exit_-?\d+)$') {
                $code = 'transfer_io_error'
            }
            $status.state = 'error'
            $status.last_error_code = $code
            $status.error_count = [int]$status.error_count + 1
            Write-SocTransferStatus -Path $statusPath -Status $status
            $failures = [Math]::Min($failures + 1, $MaxRetries)
            $delay = [Math]::Min(30, $PollSeconds * [Math]::Pow(2, $failures - 1))
            if ($code -eq 'transfer_process_still_running') {
                Write-Warning 'SOC transfer process could not be terminated. Stopping to prevent overlapping copies.'
                throw 'SOC transfer process could not be terminated; stopping to prevent overlapping copies'
            }
            Write-Warning "SOC transfer $code; retrying in $delay seconds. Check Guest Additions, VM state, Kali export and guest access. Errors: $($status.error_count)."
            if ($Once) { throw "SOC transfer failed: $code" }
            Start-Sleep -Seconds $delay
        }
    }
} finally {
    Remove-Item -LiteralPath $passwordFile -Force -ErrorAction SilentlyContinue
}
