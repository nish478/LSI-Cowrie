Set-StrictMode -Version Latest

function Quote-SocArgument([string]$Value) {
    # Windows ProcessStartInfo command-line quoting, including spaces in paths.
    if ($Value -notmatch '[\s"]') { return $Value }
    return '"' + ($Value -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
}

function Test-SocJsonl([string]$Path, [long]$MaxBytes = 67108864) {
    if (-not [IO.File]::Exists($Path)) { throw 'missing_snapshot' }
    $file = [IO.FileInfo]::new($Path)
    if ($file.Length -eq 0) { throw 'empty_snapshot' }
    if ($file.Length -gt $MaxBytes) { throw 'snapshot_too_large' }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $stream.Seek(-1, [IO.SeekOrigin]::End) | Out-Null
        if ($stream.ReadByte() -ne 10) { throw 'incomplete_jsonl' }
        $stream.Position = 0
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $true, 4096, $true)
        try {
            $count = 0
            $lastEvent = $null
            $allowed = @('eventid','timestamp','session','input','username','src_ip')
            while (($line = $reader.ReadLine()) -ne $null) {
                if ($line.Length -gt 16384) { throw 'oversized_event' }
                if ($line.Length -eq 0) { throw 'invalid_jsonl' }
                try { $event = ConvertFrom-Json -InputObject $line -ErrorAction Stop }
                catch { throw 'invalid_jsonl' }
                if ($null -eq $event -or $event -isnot [pscustomobject]) { throw 'invalid_schema' }
                $names = @($event.PSObject.Properties.Name)
                if ($names -cnotcontains 'eventid' -or $names -cnotcontains 'timestamp' -or
                    $event.eventid -isnot [string] -or $event.timestamp -isnot [string]) { throw 'invalid_schema' }
                foreach ($name in $event.PSObject.Properties.Name) {
                    if ($name -cnotin $allowed) { throw 'unexpected_field' }
                    if ($event.$name -isnot [string]) { throw 'invalid_schema' }
                }
                if ($event.timestamp -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}') { throw 'invalid_timestamp' }
                try { $parsed = [DateTimeOffset]::Parse($event.timestamp, [Globalization.CultureInfo]::InvariantCulture) }
                catch { throw 'invalid_timestamp' }
                $lastEvent = $parsed.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',
                                                                [Globalization.CultureInfo]::InvariantCulture)
                $count++
            }
            if ($count -eq 0) { throw 'empty_snapshot' }
            return @{ Bytes = $file.Length; Events = $count; LastEventUtc = $lastEvent;
                      Sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Write-SocTransferStatus([string]$Path, [hashtable]$Status) {
    $temporary = Join-Path ([IO.Path]::GetDirectoryName($Path)) ('.transfer-status-' + [guid]::NewGuid().ToString('N'))
    $backup = $temporary + '.backup'
    try {
        [IO.File]::WriteAllText($temporary, (ConvertTo-Json -InputObject $Status -Compress -Depth 4),
                                [Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary, $Path, $backup) }
        else { [IO.File]::Move($temporary, $Path) }
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
        if ([IO.File]::Exists($backup)) { [IO.File]::Delete($backup) }
    }
}

function Invoke-SocSnapshotTransfer {
    param(
        [Parameter(Mandatory=$true)][string]$Executable,
        [Parameter(Mandatory=$true)][string[]]$Arguments,
        [Parameter(Mandatory=$true)][string]$Destination,
        [int]$TimeoutSeconds = 20,
        [long]$MaxBytes = 67108864
    )
    if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 300) { throw 'invalid_timeout' }
    $directory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Destination))
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $incoming = Join-Path $directory ('.soc-incoming-' + [guid]::NewGuid().ToString('N'))
    $backup = $incoming + '.backup'
    $process = $null
    try {
        $commandArgs = @($Arguments) + @($incoming)
        $quoted = ($commandArgs | ForEach-Object { Quote-SocArgument $_ }) -join ' '
        $startInfo = [Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = $Executable
        $startInfo.Arguments = $quoted
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $startInfo
        [void]$process.Start()
        # Drain both streams asynchronously so a verbose guest error cannot deadlock.
        # The output is discarded; it can contain private guest details.
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            if (-not $process.WaitForExit(5000)) { throw 'transfer_process_still_running' }
            throw 'transfer_timeout'
        }
        $process.Refresh()
        [void]$stdoutTask.Wait(1000)
        [void]$stderrTask.Wait(1000)
        if ($process.ExitCode -ne 0) { throw "guestcontrol_exit_$($process.ExitCode)" }
        $snapshot = Test-SocJsonl -Path $incoming -MaxBytes $MaxBytes
        if ([IO.File]::Exists($Destination)) {
            $current = [IO.FileInfo]::new($Destination)
            if ($current.Length -eq $snapshot.Bytes -and
                (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -eq $snapshot.Sha256) {
                return @{ State = 'unchanged'; Bytes = $snapshot.Bytes; Events = $snapshot.Events;
                          LastEventUtc = $snapshot.LastEventUtc }
            }
            [IO.File]::Replace($incoming, $Destination, $backup)
        } else { [IO.File]::Move($incoming, $Destination) }
        return @{ State = 'updated'; Bytes = $snapshot.Bytes; Events = $snapshot.Events;
                  LastEventUtc = $snapshot.LastEventUtc }
    } finally {
        if ($null -ne $process) {
            if (-not $process.HasExited) {
                try { $process.Kill() } catch { }
                if (-not $process.WaitForExit(5000)) { throw 'transfer_process_still_running' }
            }
            $process.Dispose()
        }
        if ([IO.File]::Exists($incoming)) { [IO.File]::Delete($incoming) }
        if ([IO.File]::Exists($backup)) { [IO.File]::Delete($backup) }
    }
}

Export-ModuleMember -Function Test-SocJsonl, Write-SocTransferStatus, Invoke-SocSnapshotTransfer
