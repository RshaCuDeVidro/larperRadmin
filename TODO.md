# TODO

## Revisão de 2026-11-27

Revisão de todo o código mexido desde 26/11, com os achados corrigidos:

- **Motor:** travamento remoto pelo envio de arquivo (u16 estourando); escudo contornável com
  fragmentos IP e decidindo "público" pelo tamanho da rede; `max_elos` trancando amigos fora em
  lobby grande; escrita no socket segurando a malha inteira (agora cada canal tem fila e
  escritor); `reconectar` sem preferir o direto; detector de LAN com jogos inventados.
- **Protocolo:** deadlock da lista de permitidos (callbacks sob `op_trava`); a leitura
  "tolerante" saiu: o op 29 só com o CID e o op 7 sem 0x1237 viraram regra do parser estrito,
  com teste; operações pendentes ganharam prazo; mensagem malformada do broker não derruba mais
  o relay.
- **Daemon:** identidades de mesmo nome se sobrescrevendo (agora `<nome>-<rid>.txt`, atômico);
  painel web aberto para a VPN e sem senha (agora só na LAN, com chave); `nova_identidade`
  usando os buffers da sessão viva; uso da sessão depois de ela acabar; DNS dizendo "ativo" sem
  estar; limpeza ao sair (SIGTERM, NRPT); trava de instância única com `flock`; relógio real no
  que é gravado; lista de permitidos por RID; `testar-relay` confiável; build do Windows
  quebrado pelo `qos.zig`.
- **Janela:** deadlock com um apelido salvo; Ping -t fechando o diálogo de entrar; senhas de
  rede em texto puro (e no backup "cifrado"); chamadas SDL fora da thread principal; grafo com
  índices velhos; serviço systemd em laço de reinício; atalhos disparando com um campo de texto
  em foco; mais de 16 redes derrubando a janela.
- **Envio de arquivo refeito** (`src/transferencia.zig`): oferta → aceite → blocos num `.part`
  conferidos → CRC → nome final sem sobrescrever → recibo. Na janela: seletor do sistema,
  arrastar em cima do peer e cartões de transferência.

## Feito recentemente

- [x] **Desempenho em redes grandes (100–250 peers):** limite e priorização no grafo (`max_nodes = 80`), virtualização da lista de peers e da aba Atividade, `herdarHistorico` O(N), `ipc.deModelo` O(N) com coalescing de 500 ms fora da trava do daemon.
- [x] **Redesign da busca de lobbies públicos:** abas deslizantes (**Por nome** / **Lobbies públicos**), atalho de globo, ordenação (**Mais livres** / **Mais cheios**), cards virtualizados com avatares, clique duplo para entrar e paginação por cursor.
- [x] **Controle de notificações, CPU e RAM:** `notify-send` assíncrono restrito a redes privadas pequenas (≤ 20 peers) com cooldown e toggle em Configurações; `max_elos = 32`, `max_iniciando = 4`, `max_negociacoes = 6`; liberação imediata do `Controle5` (~148 KiB), buffers `rx`/`tx` preguiçosos, `enet` alocado sob demanda com `espera()` ocioso em 1 s e `gravarEventos` limitado a 5 s.
- [x] **Estabilidade ao sair de rede e conexão no grafo:** leitura tolerante (`processarTolerante`) em `anexacao.zig` para não derrubar a sessão no `sair` / respostas fora do formato estrito; correção de corrida no `t.enet` em `udp.zig`; discagem priorizada em lobbies públicos para os nós conectarem no grafo.
- [x] **Segundo plano / bandeja do sistema:** `fechar_bandeja` ligado por padrão, `SDL_HINT_QUIT_ON_LAST_WINDOW_CLOSE=0`, menu da bandeja com limpeza no encerramento, zero renderização enquanto oculto e botão de minimizar para segundo plano no cabeçalho (largo e compacto).
- [x] **Presença e peers offline/inalcançáveis:** preservação de presença/servidor em `mesclar` e `aplicarMudancas`, marcação de peers cuja discagem falha como `inalcancavel` (exibidos como Offline), exigência de `servidor != null`, ordenação automática (**Direto** → **Relay** → **Sem canal** → **Offline**) e diferenciação visual de peers sem canal.

## Em desenvolvimento agora

### Motor e protocolo (`larperd`)
- [x] **Investigar e corrigir o `op 29` no protocolo:** leitura tolerante (`CandidatosUdp.lerTolerante`) em `controle.zig`, `anexacao.zig` e `broker.zig` (sem derrubar propósito 5 nem descartar candidatos UDP) + log diagnóstico único das tags recebidas.
- [x] **Perda e jitter:** a "perda" é a fração de pings sem resposta em 3 s (os transportes são confiáveis: não existe perda de pacote IP para medir); jitter EWMA sobre os pings.
- [x] **Reconectar preferindo o direto:** comando `"reconectar"`; a próxima discagem segura o relay até as tentativas diretas acabarem (ou 20 s depois do op 23). Não garante o direto.
- [x] **Escudo para redes públicas (firewall embutido):** filtro stateful em `ethernet.zig` + `malha.zig` bloqueando entradas não solicitadas de peers exclusivos de redes públicas, liberando fluxos locais e portas configuráveis (`opcoes.txt` + comando IPC `"escudo"`).
- [x] **Detector de servidores LAN:** só o que é verdade: o anúncio do Minecraft Java (224.0.2.60:4445) e o pong do Bedrock; o nome do servidor sai em `Vinculo.lanNome()`.
- [x] **Multi-identidade (trocar / criar nova identidade) e backup via IPC:** perfis em `<dados>/identidades/*.txt` + comandos IPC `"trocar_identidade"`, `"nova_identidade"`, `"exportar_identidade"` e `"importar_identidade"` no `larperd`.

### Interface e desktop (`larper-gui`)
- [x] **Single-instance da janela:** socket local `larperradmin-gui.sock` em `main.zig` traz a janela existente (inclusive oculta na bandeja) pra frente ao abrir uma segunda instância.
- [x] **Bandeja mais útil:** menu dinâmico com status (`Conectado · X túneis`), **Copiar IP: 26.x.x.x**, **Conectar / Desconectar**, **Abrir**, **Minimizar para segundo plano** e **Sair**.
- [x] **Filtros rápidos na lista de peers:** pílulas `Todos` / `Conectados` / `Ocultar offline` no topo da lista.
- [x] **Apelidos locais e favoritos:** persistência em `extras.txt`, diálogo de apelido local, estrela de favorito com fixação no topo de cada rede e busca por apelido.
- [x] **Notificação só para favoritos:** `avisarFavoritos` em `main.zig` + toggle **Notificar amigos favoritados** em Configurações.
- [x] **Histórico de lobbies recentes:** persistência das últimas 12 redes em `extras.txt` e pílulas de reconexão rápida no diálogo **Entrar**.
- [x] **QR Code / Convite com senha + colar convite:** senha da rede privada salva e embutida ao vivo no QR/texto do convite + botão **Colar convite** no diálogo **Entrar** preenchendo nome e senha.
- [x] **Ping contínuo (tipo `ping -t`):** botão `Ping -t` no detalhe do peer com RTT ao vivo (mín/méd/máx), jitter e perda de pacote.
- [x] **Ver log / Copiar diagnóstico na UI:** visualizador das últimas linhas de `larperd.log` e botão **Copiar diagnóstico** em Configurações.
- [x] **Backup/restauração, escudo e troca de identidade na UI:** seções em Configurações para ligar/configurar o escudo de redes públicas, trocar de identidade ativa, registrar nova identidade e exportar/importar cofre cifrado.

## Onda 2 — Em desenvolvimento agora

- [x] **DNS mágico (`.larper`) no Linux e Windows:** servidor DNS UDP embutido (`src/dns.zig`) resolvendo `<nome>.larper`, apelidos e PTR reverso, com configuração automática via `resolvectl` (Linux `systemd-resolved`) e NRPT `Add-DnsClientNrptRule` (Windows).
- [x] **Prioridade no roteador (DSCP / QoS):** marcação `IP_TOS` (DSCP EF `0xB8`) nos sockets UDP/TCP/Relay no Linux e Windows (`src/qos.zig`) + persistência e comando IPC `"dscp"`.
- [x] **Pausar/desligar rede individual (sem sair):** pausar qualquer rede (`malha.definirPausadas` + `pausadas.txt` + comando IPC `"pausar"`), derrubando canais e parando discagem sem perder a vaga/senha.
- [x] **Envio de arquivo entre dois larperRadmin:** refeito na revisão (ver acima). Falta testar com um amigo de verdade.
- [x] **Painel Web local (ver pelo celular):** `src/web.zig`, desligado por padrão; só no IP da LAN, com chave `?t=` na URL, `Host`/`Origin` conferidos e prazo por conexão.
- [x] **Teste automático de self-ping / relay (`larperd testar-relay`):** subcomando CLI e comando IPC `"testar_relay"` que sobe 2 identidades de sonda em paralelo, cria sala temporária e mede 5 pings reais pelo Relay oficial sem derrubar o daemon.
- [x] **Mini-HUD / Modo compacto de jogo:** janela flutuante compacta (always-on-top) mostrando só favoritos/conectados, ping ao vivo e selos de servidor LAN (`Ctrl+M` ou botão no cabeçalho).
- [x] **Atalhos de teclado completos na GUI:** `Ctrl+F` buscar, `Ctrl+J` entrar/lobbies, `Ctrl+N` criar rede, `Ctrl+C` copiar IP do peer, `Ctrl+P` ping, `Ctrl+1/2/3` abas, `Ctrl+H` bandeja, `Ctrl+M` Mini-HUD.
- [x] **Instalar serviço `systemd --user` em 1 clique pela GUI:** criar `larperd.service` e ativar via `systemctl --user` direto de Configurações → Serviço.

## Pendências

- [ ] Windows: os caminhos diretos (TCP/UDP), as respostas do DNS mágico e o IP de LAN do painel
      esperam a std do Zig 0.17 no Windows. No primeiro CI num Windows de verdade (29/11), todo
      envio UDP voltou `INVALID_ADDRESS_COMPONENT` (AFD.SEND_DATAGRAM), o `connect` de UDP voltou
      `INVALID_PARAMETER` e um `accept` com o socket fechado por fora caiu no `.CANCELLED =>
      unreachable` de `netAcceptWindows`. Até lá, o `larperd` roda só no relay no Windows e os 8
      testes desses caminhos são pulados lá. Vale abrir uma issue no Zig com esses logs.
- [ ] Testar com peers reais o que a revisão mudou: envio de arquivo entre dois larperRadmin, o
      DNS `.larper` no Linux (o `resolvectl` agora sobe com CAP_NET_ADMIN ambiente), o painel
      web com a chave no celular e a troca de identidade sob o systemd (sai com 75 e volta).
- [ ] O modelo não sabe se uma rede é pública: o escudo decide pela senha conhecida e por haver
      admin. Um `publica` em `anexacao.Rede` (do op 39/52/45, gravado) resolveria de vez.
- [ ] LarperKit: pular o quadro inteiro com a janela escondida (hoje apresenta um quadro vazio a
      cada `wake`; o lugar é `platform/window.zig`, junto do MINIMIZED/OCCLUDED).
- [ ] Publicar no GitHub (`RshaCuDeVidro/larperRadmin`) e soltar a primeira tag: o CI gera os
      pacotes e o `install.sh`/`install.ps1` passam a baixar o binário pronto.
- [ ] Primeira rodada do CI e do `install.ps1` (nunca rodaram): ajustar o que aparecer.
- [ ] Testar com peers reais: criar rede, gerenciar rede (expulsar, admin, excluir), registrar
      pela janela, descoberta de partidas com um jogo de verdade.
- [ ] Testar o Windows numa máquina de verdade (Wintun, firewall, tarefa agendada, UAC).
- [ ] Comparar direto e relay com um amigo longe (~200 ms direto): subir o daemon em modo só relay e
      medir. Se o relay ganhar com folga, a opção "preferir relay quando ele for mais rápido".
- [ ] Malha: uma desistência durante a conexão ao servidor do peer só é vista depois do 11
      (item 9 da revisão, gravidade baixa).
- [ ] Pacote Windows ARM64: a SDL3 que o build baixa é x86_64; falta a lib arm64.
- [ ] Testar a bandeja e o fechar-para-bandeja nos dois sistemas; no Linux o aviso usa o
      `notify-send` (se ele não existir, o evento só aparece na aba Atividade).
- [ ] Testar a busca de redes públicas, a aprovação de pendente e a lista de permitidos
      contra o servidor oficial.
- [ ] A busca do servidor oficial devolve alguns nomes truncados (24 bytes) ou com bytes
      inválidos. A janela agora corta num UTF-8 válido; falta descobrir se o cliente oficial usa
      um campo/ID escondido para entrar na rede certa nesses casos.

## Ideias escolhidas

### Instalação e identidade

- [ ] **Versão portátil no Windows:** rodar de um pendrive, sem instalar.
- [x] **Levar a identidade para outro PC:** `larperd exportar-identidade` /
      `importar-identidade`, com Argon2id + AES-256-GCM. Falta o botão na janela.

### Servidor e infraestrutura

- [ ] **Peer em servidor:** rodar o `larperd` numa VPS para ser um peer sempre ligado, por
      exemplo com o servidor do jogo morando dentro da rede do Radmin. Isso já funciona
      praticamente hoje; falta documentar.
- [ ] **Imagem Docker:** um contêiner com servidor de Minecraft que aparece como peer na rede do
      Radmin, com o `larperd` rodando do lado.
- [x] **Página de status pelo celular:** abrir o IP do PC no navegador do celular e ver quem
      está online, sem instalar nada.

### Admin de rede (com o protocolo oficial: usa o expulsar que já existe)

- [ ] **Lista de permitidos:** quem entrar na sua rede e não estiver na lista é expulso na hora.
      Serve para quando a senha vaza.
- [ ] **Convidado temporário:** liberar um amigo por 2 horas; depois disso, o larperRadmin
      expulsa sozinho.

### Jogo

- [x] **Prioridade no roteador:** marcar os pacotes do túnel com DSCP (a marca de tráfego
      interativo), para roteadores que respeitam isso darem preferência ao jogo.
- [ ] **Modo anti-lag:** em conexão instável, mandar cada pacote de jogo duas vezes, uma pelo
      direto e outra pelo relay, e o outro lado aproveita o que chegar primeiro. Troca banda por
      estabilidade, e pacote perdido praticamente some. Só entre dois larperRadmin.

### Rede entre larperRadmin

- [ ] **Expor a sua rede de casa:** deixar os amigos alcançarem um aparelho da sua LAN (um
      Raspberry com servidor de Minecraft, por exemplo) pela rede do Radmin. Só entre dois
      larperRadmin.
- [ ] **Saída pela internet do amigo:** usar a conexão de um peer como saída para a internet,
      como os exit nodes do Tailscale. Só entre dois larperRadmin, com o amigo liberando.

### Interface

- [ ] **Linha do tempo:** arrastar uma barra e ver quem estava online, e com que latência, em
      qualquer momento dos últimos dias.
- [x] **Mapa vivo da rede:** grafo de forças portado do `larperNotes/src/ui/graph.zig`, com você
      no centro, distância pela latência e cor da linha por rota. Partículas por tráfego ficam
      para depois.
- [x] **Nomes em vez de IPs (DNS mágico):** `joao.larper` vira o 26.x dele sozinho, com os
      nomes vindos da lista de peers. No Linux dá com o DNS por interface do systemd-resolved na
      `larper0`. Funciona até com quem usa o Radmin oficial, porque os nomes já vêm do servidor.
