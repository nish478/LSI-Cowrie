param(
    [Parameter(Mandatory=$true)][string]$VmName,
    [Parameter(Mandatory=$true)][string]$GuestExportPath,
    [string]$GuestUser = 'nish'
)

$ErrorActionPreference = 'Stop'
$vbox = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
if (-not $vbox) {
    $candidate = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    if (-not (Test-Path -LiteralPath $candidate)) { throw 'VBoxManage.exe not found. Install or locate the existing VirtualBox host tools.' }
    $vboxPath = $candidate
} else { $vboxPath = $vbox.Source }

$runtime = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-soc'
$staging = Join-Path $runtime 'staging'
New-Item -ItemType Directory -Path $staging -Force | Out-Null
$destination = Join-Path $runtime 'events.jsonl'
$incoming = Join-Path $staging 'events.jsonl'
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
    Write-Host "Pulling sanitized SOC events from $VmName to $destination. Press Ctrl+C to stop."
    $delay = 2
    while ($true) {
        if (Test-Path -LiteralPath $incoming) { Remove-Item -LiteralPath $incoming -Force }
        $copyOutput = & $vboxPath guestcontrol $VmName copyfrom "--username=$GuestUser" "--passwordfile=$passwordFile" $GuestExportPath $incoming 2>&1
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $incoming)) {
            Move-Item -LiteralPath $incoming -Destination $destination -Force
            if ($delay -ne 2) { Write-Host 'SOC transfer recovered.' }
            $delay = 2
        } else {
            Write-Warning "SOC transfer failed (VBoxManage exit $LASTEXITCODE). Check the VM name, Kali export path, Guest Additions and guest credentials. Retrying in $delay seconds."
            $delay = [Math]::Min($delay * 2, 15)
        }
        Start-Sleep -Seconds $delay
    }
} finally {
    Remove-Item -LiteralPath $passwordFile -Force -ErrorAction SilentlyContinue
}
