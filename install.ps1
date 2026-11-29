# Instala o larperRadmin no Windows, sem precisar do Zig: baixa o pacote pronto do último release.
#
#   irm https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.ps1 | iex
#
# O que faz (pede o UAC uma vez, no começo):
#  - copia o larperd, a janela, a SDL3.dll, a wintun.dll e as fontes para
#    "C:\Program Files\larperRadmin";
#  - põe o atalho no menu Iniciar;
#  - se este computador ainda não tem identidade no Radmin, pergunta o nome e registra;
#  - cria a tarefa agendada "larperRadmin", que sobe o serviço como administrador quando você
#    entra no Windows, sem perguntar de novo (o Wintun exige administrador). A janela usa a mesma
#    tarefa para iniciar o serviço. Quando o serviço troca de identidade, ele sai pedindo para
#    subir de novo (código 75), e a tarefa o sobe;
#  - marca a rede virtual como privada e libera o ping de entrada nela.
#
# Opções: -Remover (desinstala; a identidade em %APPDATA%\larperradmin fica), -Arquivo PACOTE.zip
# (instala de um pacote que você já tem), -Repo dono/nome (outro repositório).
# Elevar com outra conta de administrador instala para aquela conta: rode na sua.
param(
    [switch]$Remover,
    [string]$Arquivo = "",
    [string]$Repo = "RshaCuDeVidro/larperRadmin"
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # O UAC: roda de novo este script como administrador. Vindo de `irm | iex`, não há arquivo:
    # baixa o script para a pasta temporária e roda de lá.
    $self = $PSCommandPath
    if (-not $self) {
        $self = Join-Path $env:TEMP 'larperradmin-install.ps1'
        Invoke-WebRequest "https://raw.githubusercontent.com/$Repo/main/install.ps1" -OutFile $self -UseBasicParsing
    }
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$self`"", '-Repo', $Repo)
    if ($Remover) { $argv += '-Remover' }
    if ($Arquivo) { $argv += @('-Arquivo', "`"$((Resolve-Path $Arquivo).Path)`"") }
    Start-Process powershell -Verb RunAs -ArgumentList $argv -Wait
    return
}

$Dest = Join-Path $env:ProgramFiles 'larperRadmin'
$Atalho = Join-Path ([Environment]::GetFolderPath('Programs')) 'larperRadmin.lnk'
$Tarefa = 'larperRadmin'
$Identidade = Join-Path $env:APPDATA 'larperradmin\identidade.txt'
$Adaptador = 'larperRadmin'

function Parar {
    Stop-ScheduledTask -TaskName $Tarefa -ErrorAction SilentlyContinue
    Get-Process larperd, larper-gui -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}

# Confere o .sha256 antes de instalar. Num pacote baixado, a ausência é erro; num arquivo
# local, só um aviso (quem passou o arquivo sabe de onde ele veio).
function Conferir-Hash([string]$Pacote, [string]$HashFile, [bool]$Baixado) {
    if (-not (Test-Path $HashFile)) {
        if ($Baixado) { throw "o release não publicou o checksum do pacote" }
        Write-Host "aviso: sem $HashFile para conferir; instalando o arquivo local assim mesmo"
        return
    }
    $esperado = ((Get-Content -Path $HashFile -TotalCount 1) -split '\s+')[0].ToLowerInvariant()
    $atual = (Get-FileHash -Path $Pacote -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($atual -ne $esperado) { throw "checksum não confere: esperado $esperado, veio $atual" }
    Write-Host '== checksum confere'
}

# A regra NRPT do DNS mágico (.larper). O serviço a tira ao sair, mas um serviço morto à força
# (ou desinstalado rodando) a deixaria para sempre.
function Tirar-Nrpt {
    Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object Comment -eq 'larperRadmin' | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
}

if ($Remover) {
    Parar
    Tirar-Nrpt
    Unregister-ScheduledTask -TaskName $Tarefa -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName 'larperRadmin (ping)' -ErrorAction SilentlyContinue
    Remove-Item $Atalho -Force -ErrorAction SilentlyContinue
    Remove-Item $Dest -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "larperRadmin removido (a identidade em $(Split-Path $Identidade) ficou)."
    Read-Host 'Enter para fechar' | Out-Null
    return
}

if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    throw 'ainda não há pacote para Windows ARM64 (a SDL3 do build é x86_64); use um PC x86_64 por enquanto.'
}
$alvo = 'windows-x86_64'
$tmp = Join-Path $env:TEMP "larperradmin-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $baixado = $false
    if ($Arquivo) {
        $pacote = $Arquivo
        $hashFile = "$Arquivo.sha256"
    } else {
        $url = "https://github.com/$Repo/releases/latest/download/larperRadmin-$alvo.zip"
        Write-Host "== baixando $url"
        $pacote = Join-Path $tmp 'pacote.zip'
        $hashFile = "$pacote.sha256"
        Invoke-WebRequest $url -OutFile $pacote -UseBasicParsing
        Invoke-WebRequest "$url.sha256" -OutFile $hashFile -UseBasicParsing
        $baixado = $true
    }
    Conferir-Hash $pacote $hashFile $baixado
    Expand-Archive -Path $pacote -DestinationPath $tmp -Force
    $src = Join-Path $tmp "larperRadmin-$alvo"
    if (-not (Test-Path (Join-Path $src 'bin\larperd.exe'))) { throw 'pacote estranho: falta bin\larperd.exe' }

    Parar
    Write-Host "== copiando para $Dest"
    Remove-Item $Dest -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $Dest | Out-Null
    Copy-Item -Path (Join-Path $src '*') -Destination $Dest -Recurse -Force
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

$larperd = Join-Path $Dest 'bin\larperd.exe'
$gui = Join-Path $Dest 'bin\larper-gui.exe'

Write-Host '== atalho no menu Iniciar'
$sh = New-Object -ComObject WScript.Shell
$lnk = $sh.CreateShortcut($Atalho)
$lnk.TargetPath = $gui
$lnk.WorkingDirectory = Join-Path $Dest 'bin'
$lnk.IconLocation = Join-Path $Dest 'share\larper-radmin\icon.ico'
$lnk.Description = 'Cliente do Radmin VPN'
$lnk.Save()

if (-not (Test-Path $Identidade)) {
    Write-Host ''
    Write-Host 'Este computador ainda não está registrado no Radmin.'
    $nome = Read-Host 'Nome deste computador (como os outros vão ver)'
    if ($nome) { & $larperd registrar --nome $nome } else { Write-Host 'sem nome: registre depois com  larperd registrar --nome NOME' }
}

Write-Host '== tarefa agendada (o serviço como administrador, ao entrar no Windows)'
$usuario = "$env:USERDOMAIN\$env:USERNAME"
# O larperd sai com 75 quando troca de identidade e pede para subir de novo; o "encerrar" da
# janela sai com 0, e 76 é outro larperd já atendendo: nesses, o laço acaba. (O "reiniciar em
# caso de falha" da tarefa só vale quando ela nem consegue começar, não olha o código de saída.)
$laco = "do { & '$($larperd.Replace("'", "''"))' servico; `$c = `$LASTEXITCODE; if (`$c -eq 75) { Start-Sleep -Seconds 1 } } while (`$c -eq 75)"
$codificado = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($laco))
$ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
# O conhost --headless roda o laço (e o larperd, programas de console) sem abrir janela.
$acao = New-ScheduledTaskAction -Execute (Join-Path $env:WINDIR 'System32\conhost.exe') -Argument "--headless `"$ps`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $codificado" -WorkingDirectory (Join-Path $Dest 'bin')
$gatilho = New-ScheduledTaskTrigger -AtLogOn -User $usuario
$quem = New-ScheduledTaskPrincipal -UserId $usuario -LogonType Interactive -RunLevel Highest
$conf = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $Tarefa -Action $acao -Trigger $gatilho -Principal $quem -Settings $conf -Force | Out-Null
Start-ScheduledTask -TaskName $Tarefa

# A rede virtual nasce como "rede não identificada" (pública), e o firewall bloqueia o ping de
# entrada: marca como privada e libera o ICMP nela, assim que o adaptador aparecer.
Write-Host '== rede virtual: privada, com ping liberado'
for ($i = 0; $i -lt 30 -and -not (Get-NetAdapter -Name $Adaptador -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
if (Get-NetAdapter -Name $Adaptador -ErrorAction SilentlyContinue) {
    Start-Sleep -Seconds 2
    Set-NetConnectionProfile -InterfaceAlias $Adaptador -NetworkCategory Private -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName 'larperRadmin (ping)' -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName 'larperRadmin (ping)' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -InterfaceAlias $Adaptador -Action Allow | Out-Null
} else {
    Write-Host '   o adaptador ainda não apareceu (sem identidade, ou o serviço demorou): rode o instalador de novo depois.'
}

Write-Host ''
Write-Host 'pronto. Abra o larperRadmin pelo menu Iniciar.'
Read-Host 'Enter para fechar' | Out-Null
