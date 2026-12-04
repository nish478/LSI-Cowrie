param(
    [Parameter(Mandatory=$true)][string]$VmName,
    [Parameter(Mandatory=$true)][string]$GuestExportPath,
    [string]$GuestUser = 'nish',
    [int]$PollSeconds = 5,
    [int]$TimeoutSeconds = 20,
    [switch]$Once
)

$ErrorActionPreference = 'Stop'
if ($PollSeconds -lt 1 -or $PollSeconds -gt 60 -or $TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 300) {
    throw 'Poll or timeout outside supported bounds'
}
Import-Module (Join-Path $PSScriptRoot '..\m74\soc-transfer.psm1') -Force
$vbox = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
$vboxPath = if ($vbox) { $vbox.Source } else { Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe' }
if (-not (Test-Path -LiteralPath $vboxPath)) { throw 'VBoxManage.exe not found' }
$runtime = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-stock-soc'
[IO.Directory]::CreateDirectory($runtime) | Out-Null
$destination = Join-Path $runtime 'stock-events.jsonl'
$statusPath = Join-Path $runtime 'transfer-status.json'
$passwordFile = Join-Path $runtime ('.guest-pass-' + [guid]::NewGuid().ToString('N'))
$secret = Read-Host "Kali password for $GuestUser (GuestControl only)" -AsSecureString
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
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'Allow'))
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
    $delay = $PollSeconds
    while ($true) {
        $status.last_attempt_utc = [DateTimeOffset]::UtcNow.ToString('o')
        try {
            $result = Invoke-SocSnapshotTransfer -Executable $vboxPath `
                -Arguments @('guestcontrol', $VmName, 'copyfrom', "--username=$GuestUser",
                             "--passwordfile=$passwordFile", $GuestExportPath) `
                -Destination $destination -TimeoutSeconds $TimeoutSeconds
            $status.state = $result.State
            $status.last_success_utc = [DateTimeOffset]::UtcNow.ToString('o')
            if ($result.State -eq 'updated') { $status.last_changed_utc = $status.last_success_utc }
            $status.transferred_bytes = $result.Bytes
            $status.event_count = $result.Events
            $status.source_last_event_utc = $result.LastEventUtc
            $status.last_error_code = $null
            Write-SocTransferStatus -Path $statusPath -Status $status
            if ($result.State -eq 'updated') {
                Write-Host ("Stock transfer updated: {0} bytes, {1} events" -f $result.Bytes, $result.Events)
            }
            $delay = $PollSeconds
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
            Write-Warning "Stock transfer $code; retrying in $delay seconds. Check Kali Stock export and Guest Additions."
            if ($Once -or $code -eq 'transfer_process_still_running') { throw "Stock transfer stopped: $code" }
            Start-Sleep -Seconds $delay
            $delay = [Math]::Min(30, $delay * 2)
        }
    }
} finally {
    Remove-Item -LiteralPath $passwordFile -Force -ErrorAction SilentlyContinue
}
