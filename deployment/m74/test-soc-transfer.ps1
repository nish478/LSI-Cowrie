param([Parameter(Mandatory=$true)][string]$TestRoot)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'soc-transfer.psm1') -Force
[IO.Directory]::CreateDirectory($TestRoot) | Out-Null
$mock = Join-Path $TestRoot 'fake-copy.ps1'
@'
param([string]$Source, [string]$Destination)
switch ($env:SOC_COPY_TEST_MODE) {
  'stall' { Start-Sleep -Seconds 8; exit 0 }
  'partial' { [IO.File]::WriteAllText($Destination, '{"eventid":'); exit 3 }
  'permission' { exit 13 }
  'missing' { exit 0 }
  'empty' { [IO.File]::WriteAllText($Destination, ''); exit 0 }
  'invalid' { [IO.File]::WriteAllText($Destination, "not-json`n"); exit 0 }
  default { [IO.File]::Copy($Source, $Destination, $true); exit 0 }
}
'@ | Set-Content -LiteralPath $mock -Encoding UTF8
$source = Join-Path $TestRoot 'guest-events.jsonl'
$dest = Join-Path $TestRoot 'events.jsonl'
$line1 = '{"eventid":"cowrie.session.connect","timestamp":"2026-12-03T00:00:00Z","session":"test"}' + "`n"
$line2 = '{"eventid":"cowrie.session.closed","timestamp":"2026-12-03T00:00:04Z","session":"test"}' + "`n"
[IO.File]::WriteAllText($source, $line1, [Text.UTF8Encoding]::new($false))
$copyArgs = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$mock,$source)
function Invoke-TestCopy([int]$TimeoutSeconds = 5) {
    Invoke-SocSnapshotTransfer -Executable 'powershell.exe' -Arguments $copyArgs -Destination $dest -TimeoutSeconds $TimeoutSeconds
}
function Expect-Failure([string]$expected, [int]$TimeoutSeconds = 5) {
    try { [void](Invoke-TestCopy -TimeoutSeconds $TimeoutSeconds); throw 'expected_failure_not_raised' }
    catch { if ($_.Exception.Message -ne $expected) { throw "expected $expected, got $($_.Exception.Message)" } }
}
$env:SOC_COPY_TEST_MODE = 'success'
$first = Invoke-TestCopy
if ($first.State -ne 'updated' -or $first.Events -ne 1 -or [IO.File]::ReadAllText($dest) -ne $line1) { throw 'initial copy failed' }
$unchanged = Invoke-TestCopy
if ($unchanged.State -ne 'unchanged' -or [IO.File]::ReadAllText($dest) -ne $line1) { throw 'unchanged detection failed' }
$env:SOC_COPY_TEST_MODE = 'partial'
Expect-Failure 'guestcontrol_exit_3'
if ([IO.File]::ReadAllText($dest) -ne $line1) { throw 'partial copy changed destination' }
$env:SOC_COPY_TEST_MODE = 'permission'
Expect-Failure 'guestcontrol_exit_13'
$env:SOC_COPY_TEST_MODE = 'missing'
Expect-Failure 'missing_snapshot'
$env:SOC_COPY_TEST_MODE = 'empty'
Expect-Failure 'empty_snapshot'
$env:SOC_COPY_TEST_MODE = 'invalid'
Expect-Failure 'invalid_jsonl'
$env:SOC_COPY_TEST_MODE = 'stall'
Expect-Failure 'transfer_timeout' 1
if ([IO.File]::ReadAllText($dest) -ne $line1) { throw 'timeout changed destination' }
$env:SOC_COPY_TEST_MODE = 'success'
[IO.File]::WriteAllText($source, $line1 + $line2.Substring(0, $line2.Length - 1), [Text.UTF8Encoding]::new($false))
Expect-Failure 'incomplete_jsonl'
if ([IO.File]::ReadAllText($dest) -ne $line1) { throw 'incomplete copy changed destination' }
[IO.File]::WriteAllText($source, $line1 + $line2, [Text.UTF8Encoding]::new($false))
$recovered = Invoke-TestCopy
if ($recovered.State -ne 'updated' -or $recovered.Events -ne 2 -or
    [IO.File]::ReadAllText($dest) -ne $line1 + $line2) { throw 'recovery or closure copy failed' }
$status = @{schema_version=1; state='updated'; last_success_utc='2026-12-03T00:00:10Z';
            transferred_bytes=$recovered.Bytes; event_count=$recovered.Events; error_count=3}
$statusPath = Join-Path $TestRoot 'transfer-status.json'
Write-SocTransferStatus -Path $statusPath -Status $status
$status.event_count = 3
Write-SocTransferStatus -Path $statusPath -Status $status
if ((Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json).event_count -ne 3) { throw 'status replace failed' }
if (@(Get-ChildItem -LiteralPath $TestRoot -Filter '.soc-incoming-*').Count -ne 0) { throw 'staging leak' }
Write-Output 'PASS: atomic copy, unchanged, partial, permission, missing, empty, invalid, timeout, framing, recovery, closure snapshot'
