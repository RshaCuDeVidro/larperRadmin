# 04 — UDP direto, ENET e UES (descoberta de endpoint / NAT)

Esta parte descreve, do ponto de vista do protocolo, o caminho **UDP direto** entre dois peers:

- a descoberta do endpoint público (UES);
- a escolha, o anúncio e a filtragem dos candidatos UDP;
- o rendezvous por *punch* de 7 bytes;
- a variante de ENET usada como transporte confiável;
- o que trafega por cima do ENET;
- a ordem completa dos eventos, do NewConnection até o primeiro quadro Ethernet.

Ficam em outras partes: criptografia (RSession, CChannel, SH), layout geral das mensagens de controle (TLV, texto, opcodes), canal TCP direto e relay, e o servidor (a parte 05 detalha o roteamento 28→29 e 3→7). Aqui as mensagens de controle aparecem pelo opcode, e só os campos de candidato e de nonce são descritos.

## 0. Convenções

| Marca | Significado |
| --- | --- |
| **[P]** | Exigido pelo protocolo. Sem isso, não há interoperação com o cliente oficial. |
| **[B]** | Conferido no binário oficial (`RvROLClient.dll`, Radmin VPN 2.1.4952.2, PE32 i386) por desmontagem pontual. |
| **[C]** | Validação feita por clientes compatíveis conhecidos. Se você enviar algo diferente, esses clientes rejeitam. |
| **[I]** | Não exigido pelo protocolo (escolha de implementação). Pode mudar, desde que [P]/[C] continuem valendo. |
| **[?]** | Incerto, ou não verificado contra o peer ou o servidor oficial. |

- Todos os inteiros são **big-endian** (ordem de rede), salvo indicação em contrário.
- "Iniciador": peer que pediu a conexão (sessão de propósito 5). "Aceitante": peer alvo, que recebe o op 11 pela sessão de anexação. Os papéis são fixos durante toda a tentativa.
- "CID": identificador u64 da conexão intermediada (vem no op 11).
- TLV de controle: `tamanho u32` + `tag u32` + valor. Texto tipo `0x03`: UTF-16BE seguido do terminador `00 01`. Mais detalhes na spec de mensagens de controle.
- Os exemplos em hex foram gerados para esta spec, com entradas inventadas (endereços de documentação RFC 5737).

## 1. Visão geral

Um caminho UDP direto usa três peças, nesta ordem:

1. **UES**: consulta no estilo STUN clássico (RFC 3489, sem magic cookie) a hosts informados pelo servidor. Revela o IP:porta público de um socket UDP.
2. **Rendezvous**: troca de datagramas de 7 bytes (*punch*) com um nonce de 16 bits, até os dois lados escolherem o mesmo par de endpoints.
3. **ENET**: protocolo confiável sobre UDP, uma variante da biblioteca ENet. Leva as mesmas mensagens que o canal TCP entre peers leva (handshake SH e depois registros cifrados), uma mensagem ENET por registro.

Para cada conexão intermediada, cada peer abre **dois sockets UDP**, que geram duas tentativas UDP independentes [I]:

| Socket | Uso | Candidatos do outro lado vêm de |
| --- | --- | --- |
| **S_L** ("local") | anuncia os IPs da interface local (LAN) | op 29 |
| **S_M** ("mapeado") | consulta o UES e depois faz rendezvous com o endpoint público do outro lado | op 7 |

As duas tentativas usam o **mesmo nonce** e os **mesmos papéis**. TCP direto e relay correm em paralelo (outras partes). O primeiro caminho que concluir a autenticação de peer e o handshake do serviço Ethernet vence. Os outros são abandonados sem aviso no fio [I].

[P] na prática: o rendezvous mapeado precisa sair do **mesmo socket** (mesma porta local) usado na consulta UES. Senão o mapeamento NAT observado não vale para ele.

Nomes do binário oficial que correspondem a estas peças [B]: `CStunSocket` e `UESC_Init`/`UESC_GetAddress`/`UESC_GetTcpNatType`/`UESC_Free`/`UESC_Shutdown` em `RvUESClient.dll`; `SNatPenPacket`, `CNatPenPackets`, `CNatPenWaves`, `CENETConnector`, `CDirectEnetConnector`, `CMsgDEnetAddresses`, `CMsgEnetAddress`, `CRosPktPushDirectEnet`, `CRosPktPushEnet` e `ENETConnect::CEnetAbstractConnection` em `RvROLClient.dll`. A ligação exata entre essas classes e os opcodes 28/29/3/7 é inferida, não confirmada [?].

## 2. Sockets e endereços

| Item | Regra | Marca |
| --- | --- | --- |
| Bind | Porta efêmera (0) em todas as interfaces. Um socket dual-stack (`AF_INET6` com `IPV6_V6ONLY=0`, bind em `::`) atende candidatos IPv4 e IPv6 com um só socket. | [I] |
| Endereços IPv4 em socket dual-stack | Enviados como IPv4-mapeado (`::ffff:a.b.c.d`). Ao receber, normalize o IPv4-mapeado para IPv4 **antes** de comparar com candidatos. | [I] |
| UES | Só IPv4. | [P] |
| Após o rendezvous | O socket pode ser "conectado" (`connect()`) ao endpoint escolhido; aí o kernel descarta datagramas de outras origens. | [I] |
| Buffer de recepção | 4096 bytes bastam (MTU ≤ 1400). | [I] |

## 3. UES — descoberta do endpoint público

### 3.1 Lista de hosts

O servidor informa os hosts UES no **op 21 do servidor** (LoginComplete), tanto na sessão de anexação quanto na de propósito 5:

| Tag | Tipo | Conteúdo |
| --- | --- | --- |
| `0x1340` | contêiner | lista de hosts UES; ausente quando não há UES |
| `0x0e00036c` (dentro de `0x1340`, repetível) | ASCII + NUL | um IPv4 em texto decimal pontuado, terminado por `00` |

Validação no cliente [C]:

- cada valor tem de 2 a 16 bytes, termina em `00` e é um IPv4 válido;
- rejeita 0.0.0.0, multicast, 255.255.255.255 e loopback;
- duplicatas são ignoradas. Mais de 32 entradas `0x0e00036c` invalidam a lista, e o cliente trata isso como erro da mensagem; não há truncamento;
- com **menos de 2 hosts distintos**, o cliente não faz UES e não anuncia endpoint mapeado (op 3). O resto (UDP local, TCP, relay) segue normalmente.

[I] O iniciador usa a lista que chega no op 21 da sua sessão de propósito 5. Por isso o servidor deve mandar o op 21 **antes** do op 11 nessa sessão.

Exemplo de `0x1340` com os hosts 198.51.100.7 e 198.51.100.8:

```text
00 00 00 2a 00 00 13 40                         contêiner 0x1340, 42 bytes
  00 00 00 0d 0e 00 03 6c  31 39 38 2e 35 31 2e 31 30 30 2e 37 00   "198.51.100.7\0"
  00 00 00 0d 0e 00 03 6c  31 39 38 2e 35 31 2e 31 30 30 2e 38 00   "198.51.100.8\0"
```

### 3.2 Portas

- [P][B] Faixa fixa **17301–17399** (99 portas). O binário oficial monta a lista de portas de 17301 até 17301+98.
- Cada consulta vai para uma porta escolhida ao acaso dentro da faixa: `porta = 17301 + (r mod 99)`, com `r` um byte aleatório. Cada um dos dois hosts recebe a sua própria porta, sorteada de forma independente [I]. Como o cliente oficial escolhe a porta não foi determinado [?].
- Consequência para o servidor [P]: **cada** host UES precisa responder em **todas** as 99 portas.

### 3.3 Pedido (cliente → host UES)

Exatamente 20 bytes [P]:

| Offset | Tamanho | Campo | Valor |
| --- | --- | --- | --- |
| 0 | 2 | tipo da mensagem | `00 01` (Binding Request) |
| 2 | 2 | tamanho dos atributos | `00 00` |
| 4 | 16 | ID de transação | 16 bytes aleatórios, um por host consultado |

Não há magic cookie nem atributos.

### 3.4 Resposta (host UES → cliente)

| Offset | Tamanho | Campo | Valor |
| --- | --- | --- | --- |
| 0 | 2 | tipo | `01 01` (Binding Response) |
| 2 | 2 | tamanho dos atributos | total − 20 |
| 4 | 16 | ID de transação | eco do pedido |
| 20 | … | atributos | sequência de `tipo u16` + `tamanho u16` + valor |

Atributo MAPPED-ADDRESS (tipo `00 01`, tamanho `00 08`):

| Offset no valor | Tamanho | Campo | Valor |
| --- | --- | --- | --- |
| 0 | 1 | reservado | `00` |
| 1 | 1 | família | `01` (IPv4) |
| 2 | 2 | porta | porta de origem observada |
| 4 | 4 | IPv4 | IP de origem observado |

Valores em claro (sem XOR). O servidor compatível conhecido responde sempre com exatamente 32 bytes: um único atributo MAPPED-ADDRESS.

Validação no cliente [C]:

1. A origem do datagrama (IP **e** porta, após normalizar IPv4-mapeado) é igual ao host:porta para onde foi aquela consulta.
2. Comprimento ≥ 20, tipo `0x0101` e ID de transação igual ao da consulta enviada a esse host.
3. O campo de tamanho é **exatamente** igual ao comprimento total menos 20.
4. Na leitura dos atributos, cada cabeçalho precisa de 4 bytes e cada valor tem que caber no restante. Atributos de outros tipos são **pulados**. O valor não é arredondado para múltiplo de 4.
5. Exatamente um MAPPED-ADDRESS: um segundo invalida a resposta. Ele precisa ter tamanho 8, reservado 0 e família 1.
6. Porta ≠ 0. IP diferente de 0.0.0.0, multicast e 255.255.255.255.

Resposta inválida é ignorada, como se não tivesse chegado. Só a primeira resposta válida de cada host conta. [?] Não se sabe se os hosts UES oficiais incluem outros atributos (por exemplo SOURCE-ADDRESS e CHANGED-ADDRESS da RFC 3489). A regra 4 (pular atributos desconhecidos) cobre esse caso.

Exemplo: transação `a1 b2 … 90`, cliente visto como 203.0.113.77:61000.

```text
pedido   00 01 00 00 a1 b2 c3 d4 e5 f6 07 18 29 3a 4b 5c 6d 7e 8f 90
resposta 01 01 00 0c a1 b2 c3 d4 e5 f6 07 18 29 3a 4b 5c 6d 7e 8f 90
         00 01 00 08 00 01 ee 48 cb 00 71 4d
```

### 3.5 Consulta a dois hosts

Procedimento [I] (os valores são os usados por clientes compatíveis conhecidos):

1. Escolha 2 hosts **distintos** da lista. A escolha usada: sorteie o índice do primeiro e use o seguinte (módulo o tamanho da lista). Sorteie uma porta para cada host (3.2). Gere uma transação de 16 bytes para cada host.
2. Use **um único socket** (S_M) para as duas consultas, que correm em paralelo, sem esperar uma pela outra.
3. Envios nos instantes **0, 0,4, 0,9 e 1,5 s** desde o início. Em cada instante, envie o pedido só aos hosts que ainda não responderam. O reenvio repete **a mesma transação**.
4. **Prazo total: 2,5 s.**
5. Se os dois hosts responderem antes do prazo, termine na hora:
   - **concordam**: os dois endpoints (IP e porta) são iguais;
   - **varia por destino**: os endpoints diferem (NAT com mapeamento dependente do destino).
6. No prazo:
   - se só um host respondeu, use essa resposta (**servidor único**);
   - se nenhum respondeu, a descoberta falhou: não há op 3 e não há tentativa mapeada.

[I] A resposta solitária só é usada no prazo, e nunca antes: enquanto houver tempo, espera-se a segunda.

### 3.6 Uso do resultado

- O endpoint anunciado no op 3 é **o do primeiro host escolhido** nos casos "concordam" e "varia por destino", e o do host que respondeu no caso "servidor único" [I].
- A classificação é só diagnóstica [I]. Os três casos anunciam um endpoint. Não há previsão de portas nem varredura. No caso "varia por destino", o endpoint anunciado provavelmente não é o que o outro peer verá. Os punches do outro lado para ele não fazem mal, e os nossos punches ainda abrem caminho até um peer cujo NAT filtra só por endereço. A regra de portas aprendidas (5.5) cobre o resto.
- O socket S_M continua aberto e é o socket da tentativa mapeada.

### 3.7 Lado servidor do UES

Detalhado também na parte 05 (§14).

| Item | Regra | Marca |
| --- | --- | --- |
| Hosts | ≥ 2 IPv4 roteáveis **distintos** (podem ser dois IPs da mesma máquina). Com menos, omita `0x1340` no op 21. | [P] para ter UES; [C] para os 2 hosts |
| Sockets | Um socket UDP por (IP do host, porta), para cada porta de 17301 a 17399, ligado **ao IP específico**. | [P] |
| Aceitação | Datagrama de exatamente 20 bytes, começando por `00 01 00 00`, vindo de origem IPv4. Fora disso, descarte em silêncio. | [I] |
| Resposta | 32 bytes: `01 01 00 0c` + transação + `00 01 00 08 00 01` + porta de origem (BE) + IPv4 de origem, enviados **do mesmo socket** (mesmo IP:porta consultado) para a origem. | [P] (formato), [C] (origem casada) |
| Estado | Nenhum; uma resposta por pedido. | [I] |

## 4. Candidatos UDP

### 4.1 Candidatos locais (socket S_L)

Seleção [I]:

1. "IP de rota" = endereço local do socket TCP da sessão de controle autenticada (da sessão de propósito 5 no iniciador, da sessão de anexação no aceitante).
2. Ache a interface de rede que tem esse IP.
3. Pegue **todos** os endereços dessa interface, IPv4 e IPv6, e descarte: não especificado, multicast, loopback e IPv6 link-local (`fe80::/10`).
4. Ordene, remova duplicatas e limite a **32**. A porta de todos os candidatos é a porta local de S_L.
5. Se a lista ficar vazia, não anuncie UDP local (sem op 28).

O endpoint público (UES) **não** entra no op 28. Ele vai no op 3. O servidor compatível conhecido não acrescenta endereço reflexivo aos candidatos UDP (só aos TCP).

### 4.2 Anúncio dos candidatos locais: op 28 do cliente

| Tag | Tipo | Conteúdo |
| --- | --- | --- |
| `0x0100031f` | u32 | 28 |
| `0x020001c1` | u64 | CID |
| `0x127b` | contêiner | corpo de candidatos (abaixo) |

Corpo de `0x127b`:

| Tag | Tipo | Conteúdo | Marca |
| --- | --- | --- | --- |
| `0x127d` (repetível, ≤ 32) | contêiner | um candidato: `0x030001c2` (texto, IP em notação textual padrão, IPv4 pontuado ou IPv6) e `0x010001c3` (u32, porta 1..65535) | [P] |
| `0x0100020a` | u32 | nonce de rendezvous (1..65535). **Só o aceitante envia**; o iniciador omite a tag. | [P] (iniciador precisa recebê-lo, 4.5) |

Exemplo (aceitante, CID `0123456789abcdef`, candidato 192.168.1.20:50000, nonce `0x5a3c`):

```text
00 00 00 04 01 00 03 1f 00 00 00 1c              op do cliente = 28
00 00 00 08 02 00 01 c1 01 23 45 67 89 ab cd ef  CID
00 00 00 42 00 00 12 7b                          corpo (66 bytes)
  00 00 00 2e 00 00 12 7d                        candidato (46 bytes)
    00 00 00 1a 03 00 01 c2 00 31 00 39 00 32 00 2e 00 31 00 36 00 38
          00 2e 00 31 00 2e 00 32 00 30 00 01    "192.168.1.20" + 00 01
    00 00 00 04 01 00 01 c3 00 00 c3 50          porta 50000
  00 00 00 04 01 00 02 0a 00 00 5a 3c            nonce 0x5a3c
```

### 4.3 Anúncio do endpoint mapeado: op 3 do cliente

Enviado quando a descoberta UES termina com algum resultado (3.6).

| Tag | Tipo | Conteúdo |
| --- | --- | --- |
| `0x0100031f` | u32 | 3 |
| `0x020001c1` | u64 | CID |
| `0x1231` | contêiner | `0x030001c4` (texto, IPv4 mapeado) · `0x010001c5` (u32, porta mapeada) · `0x0b0001dc` (u32, 0) · `0x0b0001db` (u32, 0) · `0x0100020a` (u32, nonce; só o aceitante envia) |

[?] O significado de `0x0b0001dc` e `0x0b0001db` é desconhecido. Clientes compatíveis enviam 0 nos dois, e o servidor compatível não os repassa.

```text
00 00 00 04 01 00 03 1f 00 00 00 03              op do cliente = 3
00 00 00 08 02 00 01 c1 01 23 45 67 89 ab cd ef  CID
00 00 00 52 00 00 12 31                          corpo (82 bytes)
  00 00 00 1a 03 00 01 c4 00 32 00 30 00 33 00 2e 00 30 00 2e 00 31
          00 31 00 33 00 2e 00 37 00 37 00 01    "203.0.113.77" + 00 01
  00 00 00 04 01 00 01 c5 00 00 ee 48            porta 61000
  00 00 00 04 0b 00 01 dc 00 00 00 00
  00 00 00 04 0b 00 01 db 00 00 00 00
  00 00 00 04 01 00 02 0a 00 00 5a 3c            nonce (só no aceitante)
```

### 4.4 Repasse pelo servidor (resumo; detalhes na parte 05)

| Recebe do lado X | Envia ao outro lado Y | Marca |
| --- | --- | --- |
| op 28 com `0x127b` | **op 29 do servidor**: `0x020001c1` = CID, `0x127c` = corpo de `0x127b` **byte a byte** (inclui o nonce, se houver) | [P] formato; [I] repasse literal |
| op 3 com `0x1231` | **op 7 do servidor**: CID e `0x1237` { `0x030001c4` IP, `0x010001c5` porta, `0x0100020a` = **nonce do aceitante**, se já conhecido } | [P] formato; [I] origem do nonce |

O servidor grava como nonce do lado X qualquer `0x0100020a` ≠ 0 vindo em 28 ou 3 de X. Nas duas direções do op 7, usa o nonce do **aceitante**.

### 4.5 Nonce

| Item | Regra | Marca |
| --- | --- | --- |
| Gerador | O **aceitante** sorteia 16 bits; se sair 0, usa 1. Um nonce por conexão intermediada, o mesmo nas duas tentativas (S_L e S_M). | [I] |
| Transporte | Aceitante → servidor em 28 e 3; servidor → iniciador em 29 (dentro de `0x127c`) e em 7 (dentro de `0x1237`). | [P] para o iniciador |
| Iniciador | Só inicia a tentativa local se o op 29 trouxer candidatos **e** nonce 1..65535. Só inicia a tentativa mapeada se o op 7 trouxer nonce 1..65535 (sem nonce, o op 7 é rejeitado). | [C] |
| Aceitante | Usa o próprio nonce e ignora qualquer nonce nos 29/7 que recebe. | [I] |
| Segredo | O nonce só circula pelas sessões de controle autenticadas. Ele correlaciona punches, mas **não autentica**: a autenticação vem depois, pelo handshake SH sobre o ENET. | [P] (o SH é obrigatório) |

[?] Não se sabe se o servidor oficial apenas repassa o nonce do aceitante (como acima) ou se gera um nonce próprio quando o aceitante não manda. Para resistir aos dois casos, um aceitante pode aceitar punches com o próprio nonce **ou** com o nonce que vier no 29/7 recebido (sugestão não testada).

### 4.6 Filtragem dos candidatos recebidos (29 e 7)

Validação no cliente [C]:

- O opcode é o esperado e o CID (`0x020001c1`) é igual ao da conexão pendente. Candidatos antes do op 11 são erro.
- No op 29, cada `0x127d` é avaliado sozinho: um candidato malformado é descartado sem invalidar os outros. Mais de 32 entradas `0x127d` invalidam a mensagem inteira. Candidatos repetidos são removidos.
- IP textual, normalizando IPv4-mapeado (`::ffff:a.b.c.d`) para IPv4 antes de testar. Rejeita:
  - não especificado (0.0.0.0 ou `::`);
  - multicast;
  - IPv4 broadcast 255.255.255.255;
  - IPv4 em 0.0.0.0/8;
  - IPv6 link-local;
  - loopback, **a não ser que** o próprio IP de rota seja loopback (servidor local de teste).
- Porta 1..65535.
- A tag opcional `0x0b000360` (u32) dentro de um candidato, se vier, é ignorada para UDP.
- O op 7 tem exatamente um candidato, IPv4 apenas, com as mesmas regras.
- A tentativa só começa se houver ao menos 1 candidato válido.

## 5. Rendezvous (punch)

### 5.1 Datagrama de punch

Exatamente **7 bytes** [P][B]:

| Offset | Tamanho | Campo | Conteúdo |
| --- | --- | --- | --- |
| 0 | 2 | nonce | nonce da conexão (4.5) |
| 2 | 2 | porta remota | porta **de destino**, como o remetente endereça o datagrama |
| 4 | 2 | porta local | porta **local** (bind) do socket remetente; não é a porta mapeada pelo NAT |
| 6 | 1 | marcador | `50` `P`, `41` `A` ou `43` `C` |

[B] O parser oficial exige comprimento 7, nonce igual ao esperado e marcador em {`A`, `C`, `P`}, e extrai as duas portas. O construtor oficial grava nonce, porta remota e porta local nesta ordem. Que a porta remota é o destino e a local é a do socket foi inferido dos argumentos passados ao construtor [?]. Não foi determinado se o oficial usa as portas recebidas para algo além de registro.

| Marcador | Quem envia | Significado |
| --- | --- | --- |
| `P` | os dois lados, periodicamente, a todos os candidatos | sonda ("abra o NAT e me ouça") |
| `A` | só o **iniciador**, em resposta a cada `P` admitido | "recebi seu P por este caminho" |
| `C` | só o **aceitante**, em resposta ao primeiro `P` ou `A` admitido (e a cada `P`/`A` posterior vindo do endpoint escolhido) | "escolhi este caminho". O iniciador para e envia CONNECT. |

### 5.2 Validação do punch recebido

Um datagrama é punch válido se [C]:

- o comprimento é exatamente 7;
- o nonce é igual ao esperado;
- as duas portas são ≠ 0 (o parser oficial não testa isso; envie sempre portas ≠ 0);
- o marcador é `P`, `A` ou `C`.

Um punch válido só é processado se a origem for **admitida** (5.5). Qualquer outro datagrama durante o rendezvous é ignorado.

### 5.3 Papéis e máquina de estados

O papel no rendezvous segue o papel na conexão: o **iniciador é o conector ENET** (envia CONNECT) e o **aceitante é o servidor ENET** (espera CONNECT) [P][B para as reações a P/A/C].

Iniciador (conector):

| Estado | Evento | Ação |
| --- | --- | --- |
| PUNCHING | tick do cronograma (5.4) | envia `P` a cada candidato e a cada porta aprendida |
| PUNCHING | `P` válido de origem admitida | responde `A` a essa origem (porta remota = porta da origem) e continua |
| PUNCHING | `A` válido de origem admitida | só registra progresso e continua |
| PUNCHING | `C` válido de origem admitida | **escolhe** essa origem como endpoint → ENET_CONNECTING (envia CONNECT, 6.7) |
| PUNCHING | prazo esgotado | a tentativa falha |

Aceitante (servidor ENET):

| Estado | Evento | Ação |
| --- | --- | --- |
| PUNCHING | tick do cronograma | envia `P` a cada candidato e a cada porta aprendida |
| PUNCHING | `P` ou `A` válido de origem admitida | responde `C` a essa origem, **escolhe** essa origem → ENET_WAIT_CONNECT |
| PUNCHING | `C` válido | ignora |
| PUNCHING | prazo esgotado | a tentativa falha |
| ENET_WAIT_CONNECT e depois | `P` ou `A` válido do endpoint escolhido | responde `C` de novo (cobre a perda do `C` anterior) |

Notas:

- Um lado pode receber `C` antes de qualquer `P`. Isso é normal.
- Depois de escolher, cada lado só conversa com o endpoint escolhido. A escolha é consistente porque o iniciador escolhe a origem do `C`, e esse `C` saiu do aceitante para a origem que o aceitante escolheu.
- O iniciador não reenvia `A` em resposta a `A`, e o aceitante nunca envia `A`.

### 5.4 Cronograma

| Item | Valor | Marca |
| --- | --- | --- |
| Primeira rodada de `P` | imediata, ao iniciar a tentativa | [I] |
| Intervalo entre rodadas | **100 ms** nos primeiros **2 s**; depois **250 ms** | [I] |
| Rodada | um `P` para cada candidato e cada porta aprendida | [I] |
| Prazo da tentativa (janela de rendezvous) | **14 s** a partir do início da tentativa, nos dois papéis (no iniciador, limitado pelo tempo que resta da conexão) | [I] |
| Envio com buffer cheio | punch, `A` e `C` são *best effort*: se o kernel recusar por falta de espaço, descarte | [I] |

[I] O mesmo prazo de 14 s continua valendo durante o handshake ENET, o handshake SH e o handshake do serviço que vêm em seguida (6.12). Só depois que o canal fica pronto o prazo é retirado.

[?] O binário oficial tem `CNatPenWaves` ("ondas" de punch). O cronograma oficial não foi medido.

### 5.5 Admissão de origem e portas aprendidas

[I] Regra de segurança usada por clientes compatíveis:

1. Normalize a origem (IPv4-mapeado → IPv4).
2. Se a origem (IP **e** porta) for um candidato anunciado ou uma porta já aprendida nesta tentativa, ela é admitida.
3. Senão, se o **IP** da origem for igual ao IP de algum candidato anunciado e houver menos de **8** portas aprendidas nesta tentativa, aprenda a origem (IP:porta) e admita.
4. Caso contrário, ignore.

- A admissão só é avaliada **depois** de o punch passar na validação (nonce correto). No aceitante, só para `P`/`A`. A correlação, portanto, é pelo nonce.
- Portas aprendidas também recebem `P` nas rodadas seguintes.
- Motivo: um NAT com mapeamento dependente de destino dá ao peer uma porta que ele não tinha como anunciar. Hosts que não são candidatos nunca são admitidos e nenhuma porta é prevista.

Limites [I]: no máximo 32 candidatos por tentativa; nonce ≠ 0; o aceitante exige ≥ 1 candidato.

### 5.6 Exemplo

Nonce `0x5a3c`, punch enviado de um socket local na porta 51515 para o candidato `x.x.x.x:40000`:

```text
P  5a 3c 9c 40 c9 3b 50
A  5a 3c 9c 40 c9 3b 41
C  5a 3c 9c 40 c9 3b 43
```

## 6. ENET

### 6.1 É ENet padrão (lsalzman/enet)?

**Não.** O protocolo **não** é compatível no fio com a ENet atual (1.3.x). É uma **variante**:

- formato de cabeçalho e de comandos da geração antiga da ENet: cabeçalho de 8 bytes com checksum no início, CONNECT de 40 bytes, VERIFY_CONNECT de 36 bytes, 12 tipos de comando, ID de peer de 15 bits;
- checksum CRC próprio, sempre ligado.

[B] O binário oficial contém:

- a tabela de tamanhos de comando `{0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16}`, com 12 entradas e sem o comando 12 da 1.3;
- o MTU padrão 1400 (`0x578`) gravado na criação do host;
- um callback de checksum que zera o campo antes de calcular, no envio e na recepção;
- o laço de CRC descrito em 6.3, com a tabela MSB-first do polinômio 0x04C11DB7 em `.rdata`.

As semelhanças com a ENet ≤ 1.2 (janela máxima 32768, ID de peer máximo 0x7FFF, até 32 comandos por datagrama, MTU mínimo 576) sugerem uma base 1.2.x modificada [?]. Não houve comparação com o código-fonte da 1.2.

Diferenças em relação à lsalzman/enet 1.3.x:

| # | Item | Variante Radmin | ENet 1.3.x |
| --- | --- | --- | --- |
| 1 | Cabeçalho | `checksum u32` · `peerID u16` · `sentTime u16`: 8 bytes, ou 6 sem `sentTime` | `peerID u16` · `sentTime u16` opcional; checksum opcional **depois** do cabeçalho |
| 2 | Checksum | **obrigatório**, primeiro campo, CRC próprio (6.3), campo **zerado** durante o cálculo | opcional (callback); CRC-32 refletido padrão (IEEE); campo preenchido com o connectID durante o cálculo |
| 3 | Bits de `peerID` | `0x8000` = há `sentTime`; 15 bits de ID (`0x7FFF` = "sem ID") | `0x8000` sentTime, `0x4000` comprimido, `0x3000` sessão, 12 bits de ID (`0xFFF`) |
| 4 | Compressão | não existe | flag `0x4000` |
| 5 | CONNECT | 40 bytes: `outgoingPeerID u16`, **`mtu u16`**, 7 × u32, `connectID u32`; sem IDs de sessão, sem `data` | 48 bytes: `outgoingPeerID u16`, `incomingSessionID u8`, `outgoingSessionID u8`, `mtu u32`, …, `connectID u32`, `data u32` |
| 6 | VERIFY_CONNECT | 36 bytes: igual ao CONNECT sem `connectID` | 44 bytes, com IDs de sessão e `connectID` |
| 7 | Tipos de comando | 1..11 | 1..12 (12 = SEND_UNRELIABLE_FRAGMENT) |
| 8 | Janela máxima | 32768 | 65536 |

Iguais à ENet padrão: o cabeçalho de comando (4 bytes), os layouts de ACK, DISCONNECT, PING, SEND_RELIABLE, SEND_UNRELIABLE, SEND_FRAGMENT, SEND_UNSEQUENCED, BANDWIDTH_LIMIT e THROTTLE_CONFIGURE, o canal `0xFF` para comandos de controle de conexão, a semântica de entrega confiável e ordenada por canal e o ACK por comando.

### 6.2 Cabeçalho do datagrama

| Offset | Tamanho | Campo | Conteúdo | Marca |
| --- | --- | --- | --- | --- |
| 0 | 4 | checksum | CRC do datagrama inteiro (6.3), u32 BE | [P][B] |
| 4 | 2 | peerID | bits 0–14: ID que **o receptor** atribuiu a este peer (o `outgoingPeerID` que ele anunciou no CONNECT ou no VERIFY); `0x7FFF` enquanto esse ID não é conhecido. Bit 15 (`0x8000`): o campo `sentTime` está presente. | [P][B] |
| 6 | 2 | sentTime | só se o bit 15 estiver ligado: relógio do remetente em ms, módulo 65536 | [P][B] |

- Sem o bit 15, o cabeçalho tem **6 bytes** e os comandos começam no offset 6. Na ENet, datagramas só com comandos não confiáveis (por exemplo, só ACKs) costumam sair assim. O receptor **precisa** aceitar os dois tamanhos [P].
- Todo datagrama com comando confiável (flag `0x80`) traz `sentTime` [P]. Comando confiável sem `sentTime` é erro de protocolo [C].
- `sentTime` pode vir de qualquer relógio monotônico em ms, porque só é ecoado. Clientes compatíveis usam ms desde a criação da instância ENET [I].
- Depois do cabeçalho vêm de 1 a 32 comandos [P para ≤ 32]. Clientes compatíveis **enviam um comando por datagrama** [I] e **aceitam vários** [P].

Filtro de recepção [C]:

- descarte datagramas com menos de 8 bytes ou com checksum errado;
- descarte se `peerID & 0x7FFF` não for o ID que você anunciou (clientes compatíveis anunciam e esperam 0);
- exceção: no papel de servidor ENET, aceite também `0x7FFF` (CONNECT de quem ainda não conhece seu ID).

### 6.3 Checksum

Algoritmo [P][B]:

- Mensagem `M` = o datagrama inteiro, com os 4 bytes do campo checksum **trocados por `00 00 00 00`**. Cobre cabeçalho, todos os comandos e todos os dados.
- Tabela de 256 entradas, MSB-first, polinômio `P = 0x04C11DB7`: `T[v] = (v · x³²) mod P(x)`. Na prática, ponha `v` no byte alto de um registrador de 32 bits e repita 8 vezes "desloque 1 bit à esquerda; se o bit que saiu era 1, faça XOR com `0x04C11DB7`".
- Registrador: `R₀ = 0xFFFFFFFF`. Para cada byte `bᵢ`, em ordem:
  `Rᵢ₊₁ = (((Rᵢ << 8) mod 2³²) OR bᵢ) XOR T[Rᵢ >> 24]`
  O byte de dados entra no byte **baixo** do registrador, e o byte que sai pelo alto é reduzido pela tabela.
- `checksum = Rₙ XOR 0xFFFFFFFF`, gravado em big-endian nos bytes 0..3.
- Forma polinomial equivalente: `checksum = NOT((0xFFFFFFFF · x^(8n) + M(x)) mod P(x))`, com `M(x)` lido MSB-first e **sem** os 32 bits zero de "aumento".

Não é CRC-32/IEEE (zlib), nem CRC-32/BZIP2, nem CRC-32/MPEG-2. O `zlib.crc32` da stdlib do Python não serve.

| Entrada | Esta função | Para comparação |
| --- | --- | --- |
| `"123456789"` (ASCII) | `0xB995A485` | IEEE/zlib `0xCBF43926`; MPEG-2 `0x0376E6E7` |
| vazio | `0x00000000` | |
| `00 00 00 00` | `0x38FB2284` | |
| `"a"` | `0xB1F7402A` | |
| `T[1]`, `T[2]`, `T[3]`, `T[4]` | `0x04C11DB7`, `0x09823B6E`, `0x0D4326D9`, `0x130476DC` | |

Na verificação, zere os bytes 0..3 de uma cópia (ou comece o registrador já tendo absorvido 4 zeros), calcule e compare com o valor recebido.

[B] O binário oficial inicia o registrador com `0xFFFFFFFF`, aplica `(R << 8 | byte) XOR T[R >> 24]` sobre os buffers do datagrama, faz NOT e converte para a ordem de rede. Antes do cálculo, grava 0 no campo checksum, tanto no envio quanto na recepção.

### 6.4 Cabeçalho de comando

| Offset | Tamanho | Campo | Conteúdo |
| --- | --- | --- | --- |
| 0 | 1 | command | bits 0–3: tipo (6.5). Bit 7 (`0x80`): confiável, exige ACK. Bit 6 (`0x40`): unsequenced (não usado). |
| 1 | 1 | channelID | `0xFF` para controle da conexão (CONNECT, VERIFY, PING etc.); `0x00` para dados |
| 2 | 2 | reliableSequenceNumber | número de sequência confiável do canal (6.8) |

### 6.5 Tamanhos por comando

O tamanho inclui o cabeçalho de 4 bytes e **não** inclui os dados que vêm depois [P][B].

| Tipo | Nome | Tamanho fixo | Dados depois? | Comprimento dos dados |
| --- | --- | --- | --- | --- |
| 0 | (nenhum) | 0 | — | inválido |
| 1 | ACKNOWLEDGE | 8 | não | — |
| 2 | CONNECT | 40 | não | — |
| 3 | VERIFY_CONNECT | 36 | não | — |
| 4 | DISCONNECT | 8 | não | — |
| 5 | PING | 4 | não | — |
| 6 | SEND_RELIABLE | 6 | sim | u16 no offset 4 |
| 7 | SEND_UNRELIABLE | 8 | sim | u16 no offset 6 |
| 8 | SEND_FRAGMENT | 24 | sim | u16 no offset 6 |
| 9 | SEND_UNSEQUENCED | 8 | sim | u16 no offset 6 |
| 10 | BANDWIDTH_LIMIT | 12 | não | — |
| 11 | THROTTLE_CONFIGURE | 16 | não | — |
| 12–15 | — | — | — | inválido |

Comando truncado, de tipo inválido, dados que não cabem no datagrama, ou bytes sobrando depois de 32 comandos: o datagrama é malformado. Clientes compatíveis tratam isso como erro e encerram o canal [I]. Descartar só o datagrama também é aceitável [I], já que o checksum confere.

### 6.6 Layout de cada comando

Offsets relativos ao início do comando (o cabeçalho de comando ocupa 0..3).

**ACKNOWLEDGE (1)**, 8 bytes, nunca confiável (`command = 0x01`):

| Offset | Tamanho | Campo | Conteúdo |
| --- | --- | --- | --- |
| 0 | 1 | command | `0x01` |
| 1 | 1 | channelID | canal do comando confirmado |
| 2 | 2 | reliableSequenceNumber | ignorado na recepção. A ENet padrão repete aqui o número confirmado; clientes compatíveis enviam 0. |
| 4 | 2 | receivedReliableSequenceNumber | número de sequência do comando confirmado |
| 6 | 2 | receivedSentTime | **eco exato** do `sentTime` do cabeçalho do datagrama que trouxe o comando confirmado |

[P] O eco de `receivedSentTime` é obrigatório. A ENet do peer oficial usa esse valor para o RTT e descarta ACKs cujo tempo pareça estar "no futuro".

**CONNECT (2)**, 40 bytes, enviado pelo conector:

| Offset | Tamanho | Campo | Valor enviado | Marca |
| --- | --- | --- | --- | --- |
| 0 | 1 | command | `0x82` | [P] |
| 1 | 1 | channelID | `0xFF` | [P] |
| 2 | 2 | reliableSequenceNumber | `1` | [P] |
| 4 | 2 | outgoingPeerID | ID que o **outro lado** deve pôr no `peerID` dos datagramas para nós (< `0x7FFF`). Clientes compatíveis usam 0. | [P] |
| 6 | 2 | mtu | 1400 | [P] campo; [I] valor |
| 8 | 4 | windowSize | 32768 | [I] |
| 12 | 4 | channelCount | 1 | [P] |
| 16 | 4 | incomingBandwidth | 0 | [I] |
| 20 | 4 | outgoingBandwidth | 0 | [I] |
| 24 | 4 | packetThrottleInterval | 5000 | [C] |
| 28 | 4 | packetThrottleAcceleration | 2 | [C] |
| 32 | 4 | packetThrottleDeceleration | 2 | [C] |
| 36 | 4 | connectID | 4 bytes aleatórios | [P] |

O datagrama de CONNECT sai com `peerID = 0xFFFF` (`0x7FFF` com o bit `0x8000`).

**VERIFY_CONNECT (3)**, 36 bytes, enviado pelo servidor ENET:

| Offset | Tamanho | Campo | Valor enviado |
| --- | --- | --- | --- |
| 0 | 1 | command | `0x83` |
| 1 | 1 | channelID | `0xFF` |
| 2 | 2 | reliableSequenceNumber | `1` |
| 4 | 2 | outgoingPeerID | ID que o conector deve usar para nós (clientes compatíveis: 0) |
| 6 | 2 | mtu | MTU negociado (6.7) |
| 8 | 4 | windowSize | 32768 |
| 12 | 4 | channelCount | 1 |
| 16 | 4 | incomingBandwidth | 0 |
| 20 | 4 | outgoingBandwidth | 0 |
| 24 | 4 | packetThrottleInterval | 5000 |
| 28 | 4 | packetThrottleAcceleration | 2 |
| 32 | 4 | packetThrottleDeceleration | 2 |

[P] Na ENet, o conector rejeita (marca o peer como zumbi) um VERIFY cujo `channelCount` ou cujos três parâmetros de throttle não repitam os do CONNECT. Repita os valores recebidos. Os valores fixos acima são os que o peer oficial usa.

**DISCONNECT (4)**, 8 bytes: cabeçalho (canal `0xFF`) + `data u32`. Clientes compatíveis não enviam DISCONNECT ao encerrar [I] e tratam o recebimento como fim do canal.

**PING (5)**, 4 bytes: só o cabeçalho, confiável (`0x85`), canal `0xFF`. Serve para manter a ENet do outro lado viva. A resposta é o ACK. [?] Espera-se que o peer oficial envie PINGs quando ocioso (padrão da ENet: a cada ~500 ms). Clientes compatíveis não enviam PING [I].

**SEND_RELIABLE (6)**, 6 bytes + dados:

| Offset | Tamanho | Campo | Valor |
| --- | --- | --- | --- |
| 0 | 1 | command | `0x86` |
| 1 | 1 | channelID | `0x00` |
| 2 | 2 | reliableSequenceNumber | próximo número do canal 0 |
| 4 | 2 | dataLength | tamanho dos dados |
| 6 | n | dados | mensagem inteira (≤ MTU − 32) |

**SEND_UNRELIABLE (7)**, 8 bytes + dados: cabeçalho, `unreliableSequenceNumber u16`, `dataLength u16`. Não é usado pelo protocolo; ver 6.14.

**SEND_FRAGMENT (8)**, 24 bytes + dados:

| Offset | Tamanho | Campo | Valor |
| --- | --- | --- | --- |
| 0 | 1 | command | `0x88` |
| 1 | 1 | channelID | `0x00` |
| 2 | 2 | reliableSequenceNumber | `start + índice` (mod 2¹⁶): cada fragmento consome um número |
| 4 | 2 | startSequenceNumber | número do primeiro fragmento da mensagem |
| 6 | 2 | dataLength | bytes neste fragmento |
| 8 | 4 | fragmentCount | total de fragmentos |
| 12 | 4 | fragmentNumber | índice deste fragmento (0..count−1) |
| 16 | 4 | totalLength | tamanho da mensagem inteira |
| 20 | 4 | fragmentOffset | offset destes bytes na mensagem |
| 24 | n | dados | |

**SEND_UNSEQUENCED (9)**, 8 bytes + dados: cabeçalho, `unsequencedGroup u16`, `dataLength u16`. Não é usado.

**BANDWIDTH_LIMIT (10)**, 12 bytes: cabeçalho + `incomingBandwidth u32` + `outgoingBandwidth u32`. **THROTTLE_CONFIGURE (11)**, 16 bytes: cabeçalho + `interval u32` + `acceleration u32` + `deceleration u32`. Podem chegar do peer oficial (canal `0xFF`). Basta confirmar (ACK) se forem confiáveis e ignorar o conteúdo [I].

### 6.7 Handshake

Logo depois do rendezvous (o iniciador recebeu `C`; o aceitante enviou `C`):

| # | Quem | Datagrama | Efeito |
| --- | --- | --- | --- |
| 1 | conector | CONNECT (`peerID` 0xFFFF) | fica pendente, chave (canal 0xFF, seq 1), retransmitido como os outros confiáveis (6.9) |
| 2 | servidor ENET | VERIFY_CONNECT (`peerID` = outgoingPeerID do CONNECT \| 0x8000) | fica pendente, chave (0xFF, 1) |
| 3 | servidor ENET | ACK do CONNECT (canal 0xFF, seq 1, eco do sentTime) | |
| 4 | conector | ACK do VERIFY (canal 0xFF, seq 1) | ao **receber o VERIFY**, o conector considera o CONNECT confirmado e passa a CONNECTED |
| 5 | — | — | ao **receber o ACK do VERIFY** (e removê-lo das pendências), o servidor ENET passa a CONNECTED |

Os passos 2 e 3 podem vir em qualquer ordem: clientes compatíveis enviam o VERIFY antes do ACK, em datagramas separados.

Validações no servidor ENET ao receber CONNECT [C]:

- `peerID` do cabeçalho = `0x7FFF`, ou o ID que você anunciou;
- bit `0x8000` presente;
- `command = 0x82`, canal `0xFF`, seq 1;
- `outgoingPeerID < 0x7FFF`;
- `channelCount = 1` e throttle `5000/2/2`.

Na primeira vez:

- guarde `outgoingPeerID` (passa a ir no `peerID` de tudo o que você envia);
- MTU = `min(1400, max(576, mtu recebido))`;
- guarde `connectID`;
- enfileire o VERIFY.

Um CONNECT repetido com o mesmo `outgoingPeerID` e o mesmo `connectID` é só reconfirmado com ACK. Se algum dos dois mudar, é erro [I].

Validações no conector ao receber VERIFY [C]:

- é confiável (`0x83`), canal `0xFF`, seq 1;
- `channelCount = 1` e throttle `5000/2/2`;
- `outgoingPeerID < 0x7FFF`.

Efeitos:

- guarde `outgoingPeerID`;
- MTU = `min(MTU atual, max(576, mtu recebido))`;
- remova a pendência (0xFF, 1);
- marque CONNECTED.

Um VERIFY repetido (o ACK anterior se perdeu) é reconfirmado com ACK.

[I] Um CONNECT recebido pelo conector, ou um VERIFY recebido pelo servidor ENET, é tratado como erro fatal por clientes compatíveis. Ignorar também seria razoável.

[I] O conector pode começar a enviar dados logo após o VERIFY. O servidor ENET aceita dados no canal 0 mesmo antes de concluir o próprio handshake.

### 6.8 Canais e números de sequência

| Item | Regra | Marca |
| --- | --- | --- |
| Canais | `channelCount = 1`. Dados só no canal **0**. O canal `0xFF` é reservado para comandos de conexão. | [P] |
| Sequência do canal 0 (envio) | Contador de 16 bits que começa em 0 e é **incrementado antes de cada uso**: o primeiro comando de dados tem seq 1. Cada SEND_RELIABLE consome 1 número; uma mensagem fragmentada consome `fragmentCount` números consecutivos. | [P] |
| Wraparound | Módulo 2¹⁶: depois de `0xFFFF` vem `0x0000`, que é um número válido. Toda comparação é feita pela diferença `d = (seq − base) mod 2¹⁶`, onde `base` é o último número entregue (recepção) ou o pendente mais antigo (envio). | [P] |
| Canal 0xFF (envio) | CONNECT e VERIFY usam seq 1. Clientes compatíveis não enviam outros comandos confiáveis no 0xFF. Quem enviar PING deve continuar a contagem (2, 3, …), como faz a ENet. | [P] |
| Canal 0xFF (recepção) | PING, BANDWIDTH_LIMIT e THROTTLE_CONFIGURE do peer oficial chegam com seq 2, 3, … no canal 0xFF. Não são ordenados: confirme e ignore. | [I] |

### 6.9 Envio confiável, retransmissão e janela

Cada comando confiável enviado (CONNECT, VERIFY, SEND_RELIABLE, SEND_FRAGMENT) fica numa tabela de pendências com a chave (canal, seq), guardando os bytes do comando, a hora da última transmissão, o número de transmissões feitas e a hora em que entrou.

| Regra | Valor | Marca |
| --- | --- | --- |
| ACK | **por comando, não cumulativo.** Um ACK (canal, seq) remove exatamente a pendência com essa chave. ACK de chave desconhecida é ignorado. | [P] (semântica ENet) |
| Exceção | Para o conector, receber o VERIFY também remove a pendência do CONNECT (0xFF, 1). | [P] |
| Intervalo de retransmissão | fixo, **400 ms** desde a última transmissão, sem backoff e sem RTT | [I] |
| Retransmissão | mesmos bytes do comando, num datagrama novo (cabeçalho com `sentTime` atual e checksum recalculado) | [P] (cabeçalho novo); [I] (resto) |
| Limite de tentativas | quando um comando já foi transmitido **20** vezes e vence de novo, o canal cai, **a menos que** o peer tenha enviado algum datagrama válido nos últimos **5 s**. Nesse caso, continua retransmitindo. | [I] |
| Limite absoluto | um comando pendente há **35 s** (desde que entrou) derruba o canal, mesmo com o peer ativo | [I] |
| Janela de envio | Seja `o` a seq do comando pendente **mais antigo** do canal 0 e `s` a última seq usada. Em voo = `(s − o) mod 2¹⁶ + 1`, ou 0 sem pendências. É um **intervalo de sequência**, não uma contagem: buracos já confirmados não reabrem a janela enquanto o mais antigo não for confirmado. Uma mensagem que precisa de `k` comandos só é enviada se `em voo + k ≤ 256`. | [I] |
| Janela cheia | a mensagem é **descartada antes de ser cifrada** (ver 7.3). Para o tráfego encapsulado, isso equivale a uma perda por congestionamento. | [I], mas o "antes de cifrar" é [P] |
| Agregação | um comando por datagrama, ACKs inclusive | [I] |

Com o peer em silêncio, o tempo até a queda é de ≈ 8 s (20 transmissões × 400 ms). Com o peer ativo mas sem confirmar, o limite é de 35 s.

### 6.10 Recepção confiável e ordenação (canal 0)

Seja `u` a última seq entregue em ordem (começa em 0) e `d = (seq − u) mod 2¹⁶` para um comando recebido. As regras de descarte e os limites são [I]; a entrega em ordem e sem duplicatas é [P].

| Caso | Ação | ACK? |
| --- | --- | --- |
| `d = 0` ou `d > 0x8000` (duplicata ou antigo) | descarta os dados | **sim**: reconfirme duplicatas |
| `d > 512` (fora da janela de recepção) | descarta | **não**: o remetente retransmite depois |
| `d = 1` | entrega e avança `u`; depois entrega em cadeia o que estiver guardado com `u + 1` | sim |
| `1 < d ≤ 512`, com espaço | guarda para reordenar; se a seq já estiver guardada, vale a primeira chegada | sim |
| `1 < d ≤ 512`, sem espaço (≥ 256 mensagens guardadas, ou ≥ 256 entregues que a aplicação ainda não consumiu) | descarta | não |

- O próximo esperado (`d = 1`) é sempre aceito, mesmo com o buffer cheio. Sem isso o canal travaria.
- Na ordenação, uma mensagem fragmentada ocupa a posição `startSequenceNumber` e, ao ser entregue, avança `u` em `fragmentCount`.
- Um comando confiável só é confirmado quando é aceito (guardado ou entregue) ou quando é duplicata. A recusa por falta de espaço não gera ACK.
- [I] Controle de fluxo local: com muitas mensagens entregues e não consumidas (128), pare de ler o socket e deixe o buffer do kernel segurar o resto.

### 6.11 Fragmentação e remontagem

Envio:

- Tamanho máximo de dado por comando: `F = MTU − 32`. Os 32 bytes são 8 de cabeçalho + 24 de SEND_FRAGMENT. Com MTU 1400, `F = 1368`.
- Uma mensagem de `L` bytes (1 ≤ L ≤ 65536) com `L ≤ F` vai num SEND_RELIABLE: datagrama de `8 + 6 + L` bytes.
- Com `L > F`, use `count = ⌈L / F⌉` SEND_FRAGMENTs. Cada fragmento `i` leva os bytes `[i·F, min((i+1)·F, L))`, com `fragmentOffset = i·F`, `totalLength = L`, `fragmentNumber = i`, `startSequenceNumber = s₀` e `reliableSequenceNumber = s₀ + i`. Nenhum datagrama passa do MTU.
- Os limites (`L ≤ 65536`, portanto ≤ 48 fragmentos com MTU 1400) são [I]. Na prática, as mensagens têm no máximo um quadro Ethernet cifrado (< 2 fragmentos).

Remontagem (limites [I]; a montagem correta é [P]):

1. `start` = `startSequenceNumber`, com `d = (start − u) mod 2¹⁶`. Se `d = 0` ou `d > 0x8000` (já entregue), ou se a mensagem inteira já estiver guardada para reordenação: confirme e descarte.
2. Valide:
   - `1 ≤ fragmentCount ≤ 128`;
   - `fragmentNumber < fragmentCount`;
   - `1 ≤ totalLength ≤ 65536`;
   - `fragmentOffset ≤ totalLength`;
   - `dataLength ≤ totalLength − fragmentOffset`;
   - `reliableSequenceNumber = start + fragmentNumber (mod 2¹⁶)`.

   Violação é erro de protocolo (clientes compatíveis encerram o canal).
3. Se `d > 512`, ou se já houver 16 mensagens em remontagem e esta for nova e não for a próxima esperada: recuse **sem ACK**.
4. Guarde o fragmento num buffer de `totalLength` bytes, no `fragmentOffset`. Fragmento repetido não sobrescreve. `fragmentCount` e `totalLength` diferentes dos de fragmentos anteriores do mesmo `start` são erro.
5. Quando todos os `fragmentCount` chegarem, confira que, **na ordem dos índices**, o offset de cada fragmento é a soma dos tamanhos anteriores e a soma total é `totalLength`. Buraco ou sobreposição é erro. A mensagem montada entra na ordenação de 6.10 como uma unidade.
6. Se a mensagem completa não couber na ordenação (falta de espaço), **mantenha os fragmentos** e não confirme o último: o remetente só retransmite o que não foi confirmado.
7. Descarte remontagens incompletas cujo `start` já ficou para trás de `u`.

Exemplo de cabeçalhos de comando para uma mensagem de 3000 bytes com MTU 1400, começando na seq `0xFFFE` (mostra o wraparound):

```text
frag 0: 88 00 ff fe ff fe 05 58 00 00 00 03 00 00 00 00 00 00 0b b8 00 00 00 00   datagrama 1400 B
frag 1: 88 00 ff ff ff fe 05 58 00 00 00 03 00 00 00 01 00 00 0b b8 00 00 05 58   datagrama 1400 B
frag 2: 88 00 00 00 ff fe 01 08 00 00 00 03 00 00 00 02 00 00 0b b8 00 00 0a b0   datagrama  296 B
```

### 6.12 Prazos do canal

| Prazo | Valor | Marca |
| --- | --- | --- |
| Handshake | o mesmo prazo do rendezvous (14 s desde o início da tentativa) vale até o canal autenticado ficar pronto. Depois disso é retirado. | [I] |
| Liveness | sem nenhum comando ENET válido do peer (passou checksum e filtro de `peerID`, de qualquer tipo, ACK inclusive) por **35 s**, o canal cai. Punches não contam. | [I] |
| "Peer ativo" | recebeu algo válido nos últimos **5 s** (6.9) | [I] |
| Espera por uma mensagem durante os handshakes | 10 s por mensagem; o aceitante espera até 25 s pela primeira mensagem SH | [I] |

O túnel envia um keepalive cifrado a cada 15 s (spec do canal), e a ENet do peer oficial envia PINGs. Por isso os 35 s de liveness não disparam num canal saudável.

[I] Antes de verificar liveness e retransmissões, leia tudo o que estiver na fila do socket (até 64 datagramas por passada). Assim um processo que ficou parado não derruba canais saudáveis por causa de ACKs já recebidos e ainda não lidos.

### 6.13 Congestionamento local (buffer de envio cheio)

| Situação | Ação | Marca |
| --- | --- | --- |
| `sendmsg`/`sendto` falha com `EAGAIN`/`EWOULDBLOCK`/`ENOBUFS` (Windows: `WSAEWOULDBLOCK`, `WSAENOBUFS`) para um comando confiável | não conta como transmissão: o comando continua pendente com a mesma contagem de tentativas e vence de novo em **10 ms** | [I] |
| Mesma falha para ACK, punch ou pedido UES | descarta (o peer retransmite, ou o reenvio cobre) | [I] |
| Congestionamento prolongado | coberto pelo limite absoluto de 35 s por comando | [I] |
| Qualquer outro erro de socket | encerra o canal | [I] |

### 6.14 Tratamento de cada comando recebido

Depois do checksum e do filtro de `peerID`, para cada comando do datagrama:

| Tipo | Canal | Ação | ACK se confiável |
| --- | --- | --- | --- |
| 1 ACK | qualquer | remove a pendência (canal, `receivedReliableSequenceNumber`). Se for (0xFF, 1) no servidor ENET e havia pendência, marca CONNECTED. | — |
| 2 CONNECT | 0xFF | 6.7 (só no servidor ENET) | sim |
| 3 VERIFY_CONNECT | 0xFF | 6.7 (só no conector, só se confiável) | sim |
| 4 DISCONNECT | 0xFF | encerra o canal | — |
| 5 PING | 0xFF | nada | sim |
| 6 SEND_RELIABLE | 0 | 6.10 | conforme 6.10 |
| 8 SEND_FRAGMENT | 0 | 6.11 | conforme 6.11 |
| 10, 11 | 0xFF | ignora o conteúdo | sim |
| 6/8 em canal ≠ 0, 7, 9 | — | não usados pelo protocolo; clientes compatíveis encerram o canal [I] | — |

- Cada ACK sai **imediatamente**, num datagrama próprio, com o `sentTime` do datagrama que trouxe o comando [I quanto ao momento; P quanto ao eco].
- Por que o protocolo só usa entrega confiável e ordenada no canal 0: os registros cifrados formam uma cadeia CBC contínua (spec de criptografia). Uma perda ou reordenação dessincronizaria a decifração. Por isso não se espera SEND_UNRELIABLE nem UNSEQUENCED do peer oficial, embora os contadores genéricos da ENet ("outgoingUnreliableCommands") apareçam no binário [?].

### 6.15 Encerramento

Clientes compatíveis encerram só fechando o socket, sem DISCONNECT [I]. O peer oficial detecta pela falta de ACK das suas retransmissões (ENet: ~5 a 30 s). Enviar DISCONNECT (`0x84`, canal 0xFF, próxima seq do 0xFF, `data = 0`) seria o gesto padrão da ENet, mas isso não foi testado contra o oficial [?].

### 6.16 Exemplos de datagramas

Checksums calculados com 6.3. Entre `|` está o cabeçalho de 8 bytes.

CONNECT (`connectID 1f 2e 3d 4c`, `sentTime 0x0007`), 48 bytes:

```text
|75 39 aa b9 ff ff 00 07| 82 ff 00 01 00 00 05 78 00 00 80 00 00 00 00 01
 00 00 00 00 00 00 00 00 00 00 13 88 00 00 00 02 00 00 00 02 1f 2e 3d 4c
```

VERIFY_CONNECT (servidor ENET, `peerID` 0 do conector, `sentTime 0x0003`), 44 bytes:

```text
|37 76 e5 46 80 00 00 03| 83 ff 00 01 00 00 05 78 00 00 80 00 00 00 00 01
 00 00 00 00 00 00 00 00 00 00 13 88 00 00 00 02 00 00 00 02
```

ACK do CONNECT (eco de `0x0007`) e ACK do VERIFY (eco de `0x0003`):

```text
|98 66 88 4a 80 00 00 04| 01 ff 00 00 00 01 00 07
|a9 5a ca db 80 00 00 12| 01 ff 00 00 00 01 00 03
```

SEND_RELIABLE seq 1 com 16 bytes `10..1f` e o ACK correspondente:

```text
|51 6d 4c bc 80 00 00 15| 86 00 00 01 00 10 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
|3e 82 50 33 80 00 00 16| 01 00 00 00 00 01 00 15
```

O mesmo ACK com cabeçalho de 6 bytes (sem `sentTime`, bit 15 desligado), como a ENet costuma enviar:

```text
|3f f2 47 29 00 00| 01 00 00 00 00 01 00 15
```

## 7. O que trafega por cima do ENET

### 7.1 Conteúdo

Os mesmos registros do canal TCP entre peers, na mesma ordem [P]:

1. as 6 mensagens do handshake SH de peer, alternadas e começando pelo **iniciador** (spec de criptografia);
2. os registros cifrados pelo CChannel. Os primeiros são os do handshake do serviço Ethernet:
   1. o iniciador envia um marcador de 4 bytes;
   2. o iniciador envia um identificador de 16 bytes;
   3. SYN do iniciador;
   4. SYN-ACK do aceitante;
   5. ACK do iniciador.

   Depois vêm os quadros Ethernet encapsulados e os keepalives, especificados na spec do canal/túnel.

### 7.2 Enquadramento

| Transporte | Enquadramento de um registro |
| --- | --- |
| TCP direto / relay | `tamanho u32 BE` + registro |
| ENET | **uma mensagem ENET = exatamente um registro**, sem o prefixo de 4 bytes. A mensagem é o campo de dados de um SEND_RELIABLE ou a remontagem de uma série de SEND_FRAGMENT, sempre no canal 0. |

Não há agrupamento de vários registros numa mensagem nem divisão de um registro em várias mensagens, além da fragmentação ENET [P]. Isso não foi conferido no binário [?]; a confiança é alta, porque clientes compatíveis interoperam assim.

### 7.3 Interação com a cifra

[P] A decisão de enviar ou descartar (janela cheia, 6.9) precisa ser tomada **antes** de cifrar. A cadeia CBC continua de um registro para o seguinte: um registro cifrado e não enviado dessincroniza o peer. Para estimar o tamanho cifrado antes de cifrar, use a regra de tamanho da spec de criptografia.

## 8. Sequência completa: do NewConnection ao primeiro quadro Ethernet

I = iniciador, A = aceitante, S = servidor. Os tempos são típicos. O que não é [P] é [I].

| # | Quem | Evento |
| --- | --- | --- |
| 1 | I → S | Abre a sessão de controle de propósito 5 para o RID alvo (outras partes). |
| 2 | S → I | **op 21** (ID do servidor, hosts UES em `0x1340`) e depois **op 11** (CID, segredo da conexão). |
| 3 | S → A | **op 11** pela sessão de anexação do aceitante (mesmo CID, RID do iniciador). |
| 4 | I | Envia op 2 (pede candidatos TCP). Cria S_L, calcula os candidatos locais (4.1) e envia **op 28 sem nonce**. Cria S_M e começa o UES (3.5). Envia op 22 (pede relay). |
| 5 | A | (Listener TCP e op 2, outras partes.) Sorteia o nonce N. Cria S_L e envia **op 28 com candidatos + N**. Cria S_M e começa o UES. |
| 6 | S | 28 do I → **op 29** ao A (sem nonce); 28 do A → **op 29** ao I (com N). |
| 7 | A | Ao receber o 29 (candidatos locais do I): começa o rendezvous no papel de aceitante em S_L, com nonce N. |
| 8 | I | Ao receber o 29 (candidatos locais do A + N): começa o rendezvous no papel de iniciador em S_L, com nonce N. |
| 9 | I, A | UES termina (≤ 2,5 s): cada um envia **op 3** com o endpoint mapeado; o do A leva N. |
| 10 | S | 3 de um lado → **op 7** ao outro, com N (nonce do aceitante). |
| 11 | I, A | Com o op 7 recebido **e** o próprio UES concluído (em qualquer ordem): começa a segunda tentativa em S_M, com os mesmos papéis e nonce N, tendo como candidato o endpoint mapeado do outro lado. |
| 12 | I ↔ A | Em cada tentativa: `P` nos dois sentidos (100 ms); o I responde `A` aos `P`; o A responde `C` ao primeiro `P`/`A` admitido e escolhe o caminho; o I, ao receber `C`, escolhe o caminho. |
| 13 | I → A | CONNECT. A → I: VERIFY_CONNECT e ACK. I → A: ACK do VERIFY. Os dois em CONNECTED (6.7). |
| 14 | I ↔ A | Handshake SH (6 mensagens ENET, o I começa). Ao final, os dois têm a chave do CChannel. |
| 15 | I ↔ A | Registros cifrados: marcador, identificador, SYN, SYN-ACK, ACK (7.1). O canal está pronto: o prazo de 14 s é retirado e só restam liveness e retransmissões. |
| 16 | I ↔ A | **Primeiro quadro Ethernet** encapsulado e cifrado, numa mensagem ENET no canal 0. Keepalive a cada 15 s. |
| — | I, A | As tentativas perdedoras (outra tentativa UDP, TCP, relay) são canceladas sem mensagem no fio. O desempate entre caminhos que concluem ao mesmo tempo está na spec do canal. |

Dependências que importam [P]:

- 2 antes de 4: os hosts UES do op 21 precisam chegar antes do op 11;
- 6 antes de 8: o iniciador precisa do nonce;
- 12 antes de 13;
- 13 antes de 14.

O resto corre em paralelo.

Orçamentos da negociação [I]:

- iniciador: até ~30 s aceitando candidatos;
- aceitante: 40 s no total, e abandona a oferta se nada (candidato, ticket, conexão TCP) chegar em 15 s;
- relay: espera 4 a 8 s (até 16 s se uma tentativa direta já recebeu punch válido) antes de competir. Detalhes na spec do relay.

## 9. Constantes (consolidado)

| Constante | Valor | Marca |
| --- | --- | --- |
| Portas UES | 17301–17399 (99) | [P][B] |
| Pedido / resposta UES | 20 B / 32 B (servidor compatível) | [P] |
| Hosts UES mínimos | 2 distintos | [C] |
| Reenvios UES | 0; 0,4; 0,9; 1,5 s | [I] |
| Prazo UES | 2,5 s | [I] |
| Punch | 7 B; marcadores `P` `A` `C` | [P][B] |
| Intervalo de punch | 100 ms (< 2 s), depois 250 ms | [I] |
| Janela de rendezvous | 14 s | [I] |
| Portas aprendidas por tentativa | 8 | [I] |
| Candidatos por anúncio / por tentativa | 32 | [C] |
| Cabeçalho ENET | 8 B (6 sem `sentTime`) | [P][B] |
| Comandos por datagrama | ≤ 32 | [P] |
| MTU | 1400 proposto; mínimo 576; negociado = mínimo dos dois | [P] (campo), [I] (valor) |
| Fragmento | MTU − 32 = 1368 B | [I] (ENet) |
| `outgoingPeerID` próprio | 0 | [I] |
| `peerID` "desconhecido" | 0x7FFF (no fio 0xFFFF) | [P] |
| CONNECT: windowSize / channelCount / throttle | 32768 / 1 / 5000, 2, 2 | [P] para 1 e o throttle ecoado |
| Retransmissão | 400 ms fixo | [I] |
| Tentativas | 20 (ignorado se o peer enviou algo em 5 s) | [I] |
| Limite por comando | 35 s | [I] |
| Liveness | 35 s | [I] |
| Janela de envio | 256 números de sequência | [I] |
| Janela de recepção | 512 números de sequência | [I] |
| Buffers de reordenação | 256 mensagens; 16 remontagens; ≤ 128 fragmentos por mensagem | [I] |
| Mensagem máxima | 65536 B | [I] |
| Retry com buffer cheio | 10 ms | [I] |

## 10. Incertezas e lacunas

1. **Nonce no servidor oficial**: não se sabe se ele só repassa o nonce do aceitante ou se gera um nonce próprio (4.5).
2. **Portas do punch**: o formato está confirmado no binário. A semântica (porta de destino / porta local) foi inferida dos argumentos do construtor oficial, e o uso que o oficial faz delas na recepção não foi determinado.
3. **Cronograma oficial de punch** e a escolha de portas UES pelo oficial não foram medidos. O que está aqui é suficiente para interoperar, mas não reproduz o oficial.
4. **Respostas UES oficiais** podem trazer atributos extras; o cliente deve pulá-los.
5. **Tags `0x0b0001dc` e `0x0b0001db`** do op 3: significado desconhecido (enviadas como 0).
6. **Comandos ENET não usados** (7, 9) e **DISCONNECT de saída**: comportamento do oficial não testado.
7. **Um registro por mensagem ENET** (7.2): alta confiança, mas não conferido no binário.
8. **Base ENet 1.2.x**: hipótese apoiada pelos tamanhos de comando e pelas constantes, sem comparação com o código-fonte da 1.2. O checksum e o campo zerado estão confirmados no binário oficial, seja qual for a origem.
9. A string do binário oficial `(TCP:0/1 ENET:2/4 TRS:3)` sugere dois tipos de canal ENET (talvez local e mapeado, como S_L/S_M). Não confirmado.
