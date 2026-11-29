# Installs larperRadmin on Windows without Zig: downloads the ready-made package from the latest
# release.
#
#   irm https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.ps1 | iex
#
# What it does (asks for UAC once, at the start):
#  - copies larperd, the window, SDL3.dll, wintun.dll and the fonts to
#    "C:\Program Files\larperRadmin";
#  - adds the Start menu shortcut;
#  - if this computer has no Radmin identity yet, asks for a name and registers it;
#  - creates the "larperRadmin" scheduled task, which starts the service as administrator when
#    you log in, without asking again (Wintun needs administrator). The window uses the same task
#    to start the service. When the service switches identity it exits asking to start again
#    (code 75), and the task starts it;
#  - marks the virtual network as private and allows inbound ping on it.
#
# Options: -Uninstall (removes it; your identity in %APPDATA%\larperradmin stays), -File
# PACKAGE.zip (installs from a package you already have), -Repo owner/name (another repository).
# The old Portuguese names (-Remover, -Arquivo) still work.
# Elevating with another administrator account installs for that account: run it in yours.
param(
    [Alias('Remover')][switch]$Uninstall,
    [Alias('Arquivo')][string]$File = "",
    [string]$Repo = "RshaCuDeVidro/larperRadmin"
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # UAC: runs this script again as administrator. Coming from `irm | iex` there's no file, so it
    # downloads the script to the temp folder and runs it from there.
    $self = $PSCommandPath
    if (-not $self) {
        $self = Join-Path $env:TEMP 'larperradmin-install.ps1'
        Invoke-WebRequest "https://raw.githubusercontent.com/$Repo/main/install.ps1" -OutFile $self -UseBasicParsing
    }
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$self`"", '-Repo', $Repo)
    if ($Uninstall) { $argv += '-Uninstall' }
    if ($File) { $argv += @('-File', "`"$((Resolve-Path $File).Path)`"") }
    Start-Process powershell -Verb RunAs -ArgumentList $argv -Wait
    return
}

$Dest = Join-Path $env:ProgramFiles 'larperRadmin'
$Shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'larperRadmin.lnk'
$TaskName = 'larperRadmin'
$Identity = Join-Path $env:APPDATA 'larperradmin\identidade.txt'
$Adapter = 'larperRadmin'

function Stop-Daemon {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Get-Process larperd, larper-gui -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}

# Checks the .sha256 before installing. For a downloaded package, a missing checksum is an error;
# for a local file, only a warning (whoever passed the file knows where it came from).
function Test-PackageHash([string]$Package, [string]$HashFile, [bool]$Downloaded) {
    if (-not (Test-Path $HashFile)) {
        if ($Downloaded) { throw "the release didn't publish the package checksum" }
        Write-Host "warning: no $HashFile to check; installing the local file anyway"
        return
    }
    $expected = ((Get-Content -Path $HashFile -TotalCount 1) -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Path $Package -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "checksum mismatch: expected $expected, got $actual" }
    Write-Host '== checksum OK'
}

# The NRPT rule of the magic DNS (.larper). The service removes it when it exits, but a service
# killed by force (or uninstalled while running) would leave it forever.
function Remove-LarperNrpt {
    Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object Comment -eq 'larperRadmin' | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
}

if ($Uninstall) {
    Stop-Daemon
    Remove-LarperNrpt
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName 'larperRadmin (ping)' -ErrorAction SilentlyContinue
    Remove-Item $Shortcut -Force -ErrorAction SilentlyContinue
    Remove-Item $Dest -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "larperRadmin removed (your identity in $(Split-Path $Identity) stays)."
    Read-Host 'Press Enter to close' | Out-Null
    return
}

if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    throw "there's no package for Windows ARM64 yet (the build's SDL3 is x86_64); use an x86_64 PC for now."
}
$target = 'windows-x86_64'
$tmp = Join-Path $env:TEMP "larperradmin-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $downloaded = $false
    if ($File) {
        $package = $File
        $hashFile = "$File.sha256"
    } else {
        $url = "https://github.com/$Repo/releases/latest/download/larperRadmin-$target.zip"
        Write-Host "== downloading $url"
        $package = Join-Path $tmp 'package.zip'
        $hashFile = "$package.sha256"
        Invoke-WebRequest $url -OutFile $package -UseBasicParsing
        Invoke-WebRequest "$url.sha256" -OutFile $hashFile -UseBasicParsing
        $downloaded = $true
    }
    Test-PackageHash $package $hashFile $downloaded
    Expand-Archive -Path $package -DestinationPath $tmp -Force
    $src = Join-Path $tmp "larperRadmin-$target"
    if (-not (Test-Path (Join-Path $src 'bin\larperd.exe'))) { throw 'odd package: bin\larperd.exe is missing' }

    Stop-Daemon
    Write-Host "== copying to $Dest"
    Remove-Item $Dest -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $Dest | Out-Null
    Copy-Item -Path (Join-Path $src '*') -Destination $Dest -Recurse -Force
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

$larperd = Join-Path $Dest 'bin\larperd.exe'
$gui = Join-Path $Dest 'bin\larper-gui.exe'

Write-Host '== Start menu shortcut'
$sh = New-Object -ComObject WScript.Shell
$lnk = $sh.CreateShortcut($Shortcut)
$lnk.TargetPath = $gui
$lnk.WorkingDirectory = Join-Path $Dest 'bin'
$lnk.IconLocation = Join-Path $Dest 'share\larper-radmin\icon.ico'
$lnk.Description = 'Radmin VPN client'
$lnk.Save()

if (-not (Test-Path $Identity)) {
    Write-Host ''
    Write-Host "This computer isn't registered on Radmin yet."
    $name = Read-Host 'Name for this computer (what others will see)'
    if ($name) { & $larperd registrar --nome $name } else { Write-Host 'no name: register later with  larperd registrar --nome NAME' }
}

Write-Host '== scheduled task (the service as administrator, at logon)'
$user = "$env:USERDOMAIN\$env:USERNAME"
# larperd exits with 75 when it switches identity and asks to start again; the window's
# "encerrar" exits with 0, and 76 means another larperd is already running: in those, the loop
# ends. (The task's "restart on failure" only applies when it can't even start; it doesn't look at
# the exit code.)
$loop = "do { & '$($larperd.Replace("'", "''"))' servico; `$c = `$LASTEXITCODE; if (`$c -eq 75) { Start-Sleep -Seconds 1 } } while (`$c -eq 75)"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($loop))
$ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
# conhost --headless runs the loop (and larperd, both console programs) without opening a window.
$action = New-ScheduledTaskAction -Execute (Join-Path $env:WINDIR 'System32\conhost.exe') -Argument "--headless `"$ps`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded" -WorkingDirectory (Join-Path $Dest 'bin')
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$who = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $who -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

# The virtual network starts as an "unidentified network" (public), and the firewall blocks
# inbound ping: mark it private and allow ICMP on it as soon as the adapter shows up.
Write-Host '== virtual network: private, with ping allowed'
for ($i = 0; $i -lt 30 -and -not (Get-NetAdapter -Name $Adapter -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
if (Get-NetAdapter -Name $Adapter -ErrorAction SilentlyContinue) {
    Start-Sleep -Seconds 2
    Set-NetConnectionProfile -InterfaceAlias $Adapter -NetworkCategory Private -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName 'larperRadmin (ping)' -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName 'larperRadmin (ping)' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -InterfaceAlias $Adapter -Action Allow | Out-Null
} else {
    Write-Host "   the adapter hasn't shown up yet (no identity, or the service is slow): run the installer again later."
}

Write-Host ''
Write-Host 'done. Open larperRadmin from the Start menu.'
Read-Host 'Press Enter to close' | Out-Null
