<div align="center">

<img src="assets/icon-128.png" width="96" height="96" alt="">

# larperRadmin

**Um cliente nativo e de código aberto para a rede do Radmin VPN, no Linux e no Windows.**

Zig 0.17 · SDL3 · Dear ImGui · [LarperKit](https://github.com/RshaCuDeVidro/LarperKit)

[English](README.md) · **Português** · [Site](https://rshacudevidro.github.io/larperRadmin/) · [Releases](https://github.com/RshaCuDeVidro/larperRadmin/releases) · [Mudanças](CHANGELOG.pt-BR.md)

[![ci](https://github.com/RshaCuDeVidro/larperRadmin/actions/workflows/ci.yml/badge.svg)](https://github.com/RshaCuDeVidro/larperRadmin/actions/workflows/ci.yml)

</div>

> [!NOTE]
> Começo de caminho. O larperRadmin fala com os servidores oficiais, e o caminho principal está
> testado contra eles: registrar o computador, entrar numa rede e falar com clientes oficiais do
> Windows pelo relay e por UDP direto, pelo nome com o DNS mágico. O build do Windows compila mas
> ainda não rodou numa máquina de verdade. Veja o [Estado](#estado).

![A tela de redes: as redes, os peers com túnel direto e pelo relay, e o detalhe do peer](docs/images/networks-pt.png)

## Por quê

Muita gente joga em LAN pela internet com o Radmin VPN, e o cliente oficial só existe para
Windows. O larperRadmin fala o mesmo protocolo, então uma máquina Linux fica nas mesmas redes que
os amigos no cliente oficial: o mesmo registro, as mesmas redes, os mesmos peers e os mesmos IPs
26.x. Jogo que procura o outro na LAN acha.

São dois programas:

- **`larperd`**, o motor. Mantém a sessão com o servidor, entra nas redes, abre os túneis com os
  peers e cuida da interface de rede virtual. Roda como serviço e também tem comandos avulsos.
- **`larper-gui`**, a janela. Não tem privilégio nenhum: conversa com o `larperd` por um socket
  local, recebe o estado a cada mudança e manda os comandos.

## Instalar

Os scripts baixam o pacote pronto do último release (sem precisar do Zig) e conferem o SHA-256.

**Linux** (x86_64):

```sh
curl -fsSL https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.sh | sh
```

Copia para `/usr/local` (pede o sudo), dá ao `larperd` só a permissão de criar a interface
virtual, põe o atalho no menu, registra o computador se ele ainda não tiver identidade, instala a
regra do polkit do DNS `.larper` e liga o serviço de usuário do systemd. A SDL3 vai no pacote.
Opções: `--uninstall`, `--no-service`, `--file PACOTE.tar.gz`, `--from-source` (compila deste
repositório) e `--prefix PASTA`, passadas com `curl … | sh -s -- --uninstall` (os nomes antigos
em português, como `--remover`, continuam valendo).

**Windows** (PowerShell):

```powershell
irm https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.ps1 | iex
```

Pede o UAC uma vez, instala em `C:\Program Files\larperRadmin`, põe o atalho no menu Iniciar,
registra o computador se precisar e cria a tarefa agendada que sobe o serviço como administrador
ao entrar no Windows (o Wintun exige), sem perguntar de novo. `-Uninstall` desinstala.

## Usar

```sh
larper-gui                        # a janela (sobe o larperd sozinha, se ele não estiver rodando)
larperd registrar --nome MEU-PC   # uma vez por máquina, se o instalador não fez: cria a identidade
larperd servico                   # ou o motor à parte, sem a janela
```

Tudo está na janela. O `larperd` também funciona pela linha de comando:

| Comando | O que faz |
| --- | --- |
| `sonda` | só o handshake com o servidor, sem conta |
| `registrar --nome NOME` | registra este computador e guarda a identidade |
| `conectar` | fica online e mostra as redes |
| `entrar --rede NOME [--senha SENHA]` | entra numa rede |
| `servico` | o motor para a janela |
| `listar` | mostra o estado do daemon que está rodando |
| `sair` / `criar` / `excluir --rede NOME` | sai, cria ou exclui uma rede |
| `expulsar` / `admin` / `membro --rede NOME --rid N` | expulsa, dá admin, ou aprova / tira o admin |
| `permitir --rede NOME (--nome PEER \| --rid N) [--segundos N]` | lista de permitidos, ou convidado com prazo |
| `proibir` / `liberar --rede NOME ...` | tira da lista / abre a rede para todos de novo |
| `exportar-identidade` / `importar-identidade --arquivo ARQ --senha SENHA` | leva a identidade para outro PC, cifrada |
| `testar-relay` | mede pings pelo relay oficial com duas identidades descartáveis |
| `verificar-atualizacao` | pergunta ao GitHub a última versão |

## O que tem

- **Redes.** Lista com presença ao vivo. Entrar, criar e sair, públicas e privadas. Gerenciar as
  suas pelo botão direito: expulsar, admin, excluir, uma lista de permitidos que expulsa quem não
  está nela e o passe de convidado de duas horas. Busca de lobbies públicos. Convite com QR.
  Apelidos locais e favoritos.
- **Túneis.** Relay TCP, TCP direto e UDP direto (ENET), com o relay de reserva. Cada peer mostra
  a rota e a latência. "Reconectar" tenta de novo, preferindo o caminho direto.
- **Jogos na LAN.** Broadcast e multicast passam pela interface virtual, então a descoberta de
  partidas funciona sozinha. Servidor de Minecraft (Java e Bedrock) num peer aparece como selo.
  No Linux, o DSCP marca o tráfego do túnel como interativo.
- **Envio de arquivo** entre dois larperRadmin. Quem recebe aceita ou recusa. O arquivo cai num
  `.part`, conferido bloco a bloco e pelo CRC32. Ele só ganha o nome no fim, nunca sobrescreve
  nada, e um recibo volta para quem mandou. Escolha o arquivo ou arraste em cima do peer.
- **DNS mágico.** `nome.larper` vira o 26.x do peer: no Linux pelo systemd-resolved (com uma
  permissão do polkit, uma vez só), no Windows pelo NRPT. Só os nomes de redes privadas
  resolvem, então um estranho num lobby não pega o nome do seu amigo.
- **Escudo para redes públicas.** Um firewall de entrada para quem só divide lobbies públicos com
  você: conexão não pedida cai, as respostas e as portas de jogo que você escolher passam. Também
  recusa ofertas de arquivo dessas pessoas.
- **Janela.** Sete temas, claro e escuro, português e inglês, a aba Atividade com o mapa vivo da
  rede, bandeja, um Mini-HUD que fica por cima do jogo e atalhos de teclado. Tem ainda um painel
  web opcional para o celular (só na LAN, com chave de acesso) e o backup cifrado da identidade
  (Argon2id + AES-256-GCM).

| | |
| --- | --- |
| ![Envio de arquivo: uma oferta chegando, uma transferência andando e uma sem resposta](docs/images/transfers-pt.png) | ![Atividade: o mapa vivo da rede e os eventos recentes](docs/images/activity-pt.png) |
| ![Entrar numa rede pelo nome ou pelos lobbies públicos](docs/images/join-pt.png) | ![Configurações: temas, idioma, rede e segurança](docs/images/settings-pt.png) |
| ![Modo claro](docs/images/light-pt.png) | ![O tema Vidro](docs/images/theme-vidro.png) |

## Estado

| Parte | Estado |
| --- | --- |
| Criptografia e sessão (RSA, SRP, CChannel) | pronta, testada contra o servidor oficial |
| Registro e login | pronto, testado contra o servidor oficial |
| Sessão longa (heartbeat, reconexão, redirect) | pronta |
| Redes: lista, avisos de mudança, entrar (pública e privada), sair e criar | pronto (entrar testado no oficial) |
| Gerenciar redes (expulsar, admin, excluir, permitidos, convidado) | pronto, ainda sem teste no oficial |
| Canal com os peers pelo relay TCP | pronto, testado com peers reais |
| Interface virtual no Linux (TAP) | pronta, testada com peers reais (ping pelo relay) |
| Windows | compila e passa nos testes num Windows de verdade (no CI); o app em si ainda não rodou numa máquina. Por enquanto vai só pelo relay: a rede do Zig 0.17 no Windows ainda falha no envio e no connect de UDP, então os caminhos diretos, as respostas do DNS mágico e o endereço de LAN do painel esperam por isso |
| UDP direto (ENET) | pronto, testado com um cliente oficial do Windows (~42 ms) |
| TCP direto e UES | prontos, testados em loopback; falta um peer real |
| Descoberta de jogos na LAN | pronta, ligada por padrão |
| Busca de lobbies, convite com QR, backup da identidade | prontos |
| Envio de arquivo entre larperRadmin | pronto, testado entre dois nós num relay local |
| DNS mágico | pronto, testado no Linux (`ping amigo.larper` num cliente oficial) |
| Escudo, painel web | prontos |
| Chat | fora: o formato do chat do Radmin é desconhecido |

## Como funciona

O protocolo está documentado em [`docs/spec`](docs/spec), e o código é escrito a partir dela. O
motor não depende de nada além da biblioteca do Zig; só a janela liga a SDL3 e o LarperKit.

```text
src/
├── channel.zig, md4.zig      # CChannel: AES-256-CBC + trailer MD4, frames
├── sh.zig, rsa.zig           # SRP-6a (SH) e o bloco RSA do bootstrap
├── tlv.zig, controle.zig     # as mensagens de controle (TLV)
├── sessao.zig, cliente.zig   # bootstrap, SH e rekey; identidade, registro e login
├── anexacao.zig              # a sessão longa: modelo das redes, heartbeat, entrar e sair
├── broker.zig, relay.zig     # pedir a conexão com um peer e o relay TCP
├── tcpdireto.zig, udp.zig, enet.zig, ues.zig   # os caminhos diretos
├── peer.zig, malha.zig       # o canal com o peer, e todos os canais com o caminho de cada quadro
├── ethernet.zig, tap.zig     # quadros, ARP, o escudo e a interface virtual (TAP / Wintun)
├── transferencia.zig         # o envio de arquivo entre dois larperRadmin
├── dns.zig, web.zig, qos.zig # DNS mágico, o painel do celular e o DSCP
├── ipc.zig                   # o estado e os comandos entre o larperd e a janela
├── cofre.zig, qr.zig         # a identidade cifrada e o QR do convite
├── larperd.zig               # o motor e os comandos avulsos
└── gui/                      # a janela: telas, temas, peças, preferências e o grafo
```

## Compilar

Zig 0.17:

```sh
zig build test --summary all    # os testes do motor
zig build larperd               # o motor
zig build gui                   # a janela, com a SDL3 e as fontes
zig build gui -Dtarget=x86_64-windows-gnu --prefix zig-out-windows
```

No Linux, a janela liga na SDL3 do sistema (`pkg-config sdl3`); no Windows, o build baixa.
`scripts/empacotar.sh` monta os pacotes do release do jeito que o CI faz.

### Permissões

O `larperd` cria a interface `larperN` com o seu IP 26.x:

- **Linux:** precisa de `CAP_NET_ADMIN`. O instalador dá; num build seu, uma vez a cada build:
  `sudo setcap cap_net_admin+ep zig-out/bin/larperd`. O DNS mágico precisa também de uma regra do
  polkit, porque o systemd-resolved não aceita a capacidade: o instalador põe, ou a janela, em
  **Configurações → DNS mágico → Permitir**.
- **Windows:** rode o `larperd` como administrador, com a `wintun.dll` na mesma pasta (o build já
  a põe lá).

Sem a permissão, o `larperd` funciona do mesmo jeito, só que sem a interface: os peers conectam e
pingam o seu IP, mas os programas desta máquina não enxergam a rede. A identidade fica em
`~/.config/larperradmin/identidade.txt` (no Windows, em `%APPDATA%`), legível só por você.

## Licença

- O motor (tudo fora de `src/gui/`, inclusive o `larperd`) é **MIT** ([LICENSE](LICENSE)).
- A janela (`src/gui/`, o binário `larper-gui`) é **GPL-3.0** ([src/gui/LICENSE](src/gui/LICENSE)),
  porque é feita com o LarperKit, que é GPL-3.0.
- Os pacotes levam também a Inter, a JetBrains Mono e o Font Awesome Free (SIL OFL), a SDL3
  (zlib) e, no Windows, a `wintun.dll` oficial assinada.

O larperRadmin não tem ligação com a Famatech. O Radmin VPN é marca da Famatech, e nenhum código
ou binário dela é distribuído aqui.
