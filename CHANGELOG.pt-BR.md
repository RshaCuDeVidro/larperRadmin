# Mudanças

[English](CHANGELOG.md) · **Português**

## 0.1.1 (29/11/2026)

- **Pacote do Linux corrigido.** A 0.1.0 saiu compilada para o processador da máquina do CI e
  quebrava com "Illegal instruction" em processadores sem AVX-512. Agora os pacotes saem para o
  x86-64 básico e rodam em qualquer PC de 64 bits.
- **Instaladores em inglês.** O `install.sh` e o `install.ps1` agora falam inglês, com opções
  novas: `--uninstall`, `--file`, `--from-source`, `--no-service` e `--prefix` no Linux, e
  `-Uninstall` e `-File` no Windows. Os nomes antigos em português continuam valendo.

## 0.1.0 (29/11/2026)

A primeira versão pública.

- **Motor (`larperd`).**
  - Registro, login e a sessão longa com os servidores oficiais.
  - Entrar, criar, sair e gerenciar redes: expulsar, admin, excluir, lista de permitidos e
    convidado com prazo.
  - Busca de lobbies públicos.
  - Túneis com os peers pelo relay TCP, TCP direto e UDP direto (ENET), com uma fila de escrita
    por canal.
  - A interface virtual (TAP no Linux, Wintun no Windows) com a descoberta de jogos na LAN.
- **Janela (`larper-gui`).**
  - Redes e peers, com a aba Atividade e o mapa vivo da rede.
  - Sete temas, claro e escuro, português e inglês.
  - Bandeja, Mini-HUD e atalhos de teclado.
  - Convite com QR, apelidos locais e favoritos.
- **Envio de arquivo** entre dois larperRadmin. A oferta é aceita ou recusada, gravada num
  `.part`, conferida pelo CRC32, nunca sobrescreve nada, e um recibo volta. Dá para mandar pelo
  seletor de arquivos do sistema ou arrastando em cima do peer.
- **DNS mágico** (`nome.larper`). No Linux, pelo systemd-resolved, com uma regra do polkit que o
  instalador ou a janela põe. No Windows, pelo NRPT.
- **Escudo para redes públicas**, um firewall de entrada para estranhos em lobbies públicos.
- **Painel web opcional** para o celular, só na LAN, com chave de acesso.
- **Backup cifrado da identidade** (Argon2id + AES-256-GCM).
- **Instaladores.** O `install.sh` instala no Linux, com serviço de usuário do systemd. O
  `install.ps1` instala no Windows, com tarefa agendada. Os dois conferem o SHA-256 do pacote.
- **Windows só pelo relay por enquanto.** A rede do Zig 0.17 no Windows ainda falha no UDP,
  então os caminhos diretos ficam desligados lá até isso ser resolvido.
