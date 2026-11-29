# 03 — Canal entre peers (TCP direto e relay) e camada de dados

Este documento descreve o que acontece entre dois peers depois que o servidor
de coordenação os apresenta: papéis, sinalização de candidatos, TCP direto,
relay TCP, o handshake autenticado do canal, as mensagens trocadas dentro dele
e a camada Ethernet/IPv4 que ele transporta. Também reúne os fatos de sistema
do Linux necessários para o modo TAP.

Ficam em outros documentos desta série:

| Assunto | Onde |
| --- | --- |
| RSA/RSession, CChannel (AES-256-CBC + trailer MD4), matemática do SH | documento de criptografia |
| Layout completo das mensagens de controle (11, 2, 6, 22, 23, 28, 29, 3, 7, 21, 44, 16, Login) | documento de mensagens de controle |
| UDP direto: punch, nonce, ENET, UES | documento de UDP/ENET/UES |

Aqui as mensagens de controle aparecem só com os campos que a camada de peers
consome (seção 3). Se houver divergência, vale o documento de controle.

---

## 0. Convenções

### 0.1 Tipos e ordem de bytes

| Notação | Significado |
| --- | --- |
| `u8`, `u16be`, `u32be`, `u64be` | inteiro sem sinal, big-endian |
| `u32le`, `u64le` | inteiro sem sinal, little-endian |
| `bytes[n]` | sequência opaca de n bytes |
| `‖` | concatenação |
| offset | sempre em bytes, a partir de 0 |

### 0.2 TLV (resumo)

As mensagens estruturadas do canal de peer (S1/S2/S3, hello do relay) usam o
mesmo TLV do plano de controle:

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 4 | comprimento do valor, `u32be` (não inclui os 8 bytes de cabeçalho) |
| 4 | 4 | tag, `u32be` |
| 8 | n | valor |

O byte mais alto da tag indica o tipo do valor. Os tipos usados neste documento são:

| Byte alto | Tipo do valor |
| --- | --- |
| `0x00` | contêiner (valor = sequência de TLVs) |
| `0x01` | `u32be` |
| `0x02` | `u64be` |
| `0x03` | texto UTF-16BE seguido dos 2 bytes `00 01` |
| `0x09` | bytes opacos |
| `0x0a` | bytes secretos |
| `0x0b` | `u32be` usado como flag |
| `0x0e` | texto ASCII terminado em `00` |

Regras de parsing: um campo singleton duplicado invalida a mensagem; tags
desconhecidas são ignoradas.

### 0.3 Legenda de marcação

| Marca | Significado |
| --- | --- |
| **EXIGIDO** | O peer ou servidor oficial exige o comportamento, ou o handshake falha de forma determinística sem ele. |
| **OBSERVADO** | Comportamento observado no serviço ou no cliente oficial (análise de tráfego ou do binário), sem validação de ponta a ponta em todos os cenários. |
| **ESCOLHA** | Não exigido pelo protocolo (escolha de implementação). Os valores dados são recomendações que já funcionaram. |
| **INCERTO** | Não confirmado; ver seção 12. |

### 0.4 Termos

| Termo | Definição |
| --- | --- |
| Iniciador (I) | Peer que pede a conexão ao servidor por uma sessão de controle de propósito 5. |
| Aceitador (A) | Peer alvo; recebe a oferta pela sua sessão de anexação (propósito 4), já aberta. |
| Abridor / respondedor | Papéis **por conexão de transporte**. Abridor: quem disca o TCP direto, quem faz o *connect* ENET ou, no relay, o iniciador. Respondedor: o outro lado. |
| CID | Identificador da conexão intermediada, `u64`, diferente de zero. |
| Segredo da conexão | Bytes entregues aos dois peers no NewConnection (tag `0x0a0001cd`). |
| SID | ID do servidor, `u32` (tag `0x0100025b` do LoginComplete). |
| VIP | Endereço IPv4 virtual do peer, em 26.0.0.0/8. |
| Registro | Unidade de mensagem do canal de peer (ver 5.1). |

---

## 1. Visão geral

```
 Iniciador I                 Servidor                    Aceitador A
 (nova sessão, propósito 5)                              (sessão de anexação, propósito 4)
   |-- RSession + SH + Login(alvo=A) -->|                        |
   |<-- op 21 (SID, hosts UES) ---------|                        |
   |<-- op 11 (CID, RID=A, segredo) ----|-- op 11 (CID, RID=I, segredo) -->|
   |-- op 2 (pedido TCP) -------------->|<-- op 2 (pedido + escuta TCP) ---|
   |-- op 28 / op 3 (UDP) ------------->|<-- op 28 / op 3 (UDP + nonce) ---|
   |-- op 22 (pedido de relay) -------->|<-- op 22 (pedido de relay) ------|  (A pede o próprio)
   |<-- op 6 (candidatos TCP de A) -----|                        |
   |<-- op 29 / op 7 (UDP de A) --------|-- op 29 / op 7 (UDP de I) ------>|
   |<-- op 23 (relay, ticket de I) -----|-- op 23 (relay, ticket de A) --->|
   |                                                             |
   |==== caminhos em paralelo: TCP direto, UDP direto, relay =========|
   |   em cada caminho: [preâmbulo TCP] -> SH em claro -> CChannel     |
   |                    -> marcador, GUID, S1 -> S2 -> S3 -> dados     |
   |   o primeiro caminho a concluir S1/S2/S3 vence; os demais fecham  |
```

---

## 2. Papéis

### 2.1 Quem inicia

| Item | Regra | Marca |
| --- | --- | --- |
| Elegibilidade do alvo P | P não é o próprio nó; o estado de presença de P (tag `0x010003a0` do membro) vale 1 ou 5; P tem endereço de servidor (tag `0x030001c9`); os dois compartilham ao menos uma rede em que **ambos** têm papel diferente de 0 (0 = pendente de aprovação). | ESCOLHA para a política; o servidor recusa com op 44 quando não pode intermediar (os motivos exatos no servidor oficial são INCERTOS) |
| Onde conectar | Nova conexão TCP de controle ao **servidor de P** (texto da tag `0x030001c9` do roster), na porta de controle (17301). | OBSERVADO; o SID desse servidor entra no preâmbulo TCP (4.4) |
| Autenticação | Igual à sessão de anexação: RSession com propósito **5**, SH com o próprio RID e a própria credencial, CChannel. | EXIGIDO |
| Login | Login normal acrescido de `0x0200030b` = RID de P (`u64`) e `0x01000377` = 0. Sem o contêiner de SO usado no propósito 4. Layout no documento de controle. | EXIGIDO (campos), INCERTO (semântica de `0x01000377`) |
| Escopo da sessão | Uma sessão de propósito 5 por tentativa de conexão. Ela fica aberta enquanto o canal resultante viver e é fechada quando o canal termina. O cliente não envia heartbeat nela. | ESCOLHA (ver 12) |

### 2.2 O que o servidor envia

| Para | Sessão | Mensagens, em ordem |
| --- | --- | --- |
| Iniciador | propósito 5 | op 21 (LoginComplete com SID `0x0100025b` e, opcionalmente, hosts UES `0x1340`), depois op 11 |
| Aceitador | anexação (propósito 4) | op 11 |
| Iniciador, em recusa | propósito 5 | op 44 (recusa; por exemplo, alvo offline ou sem rede aprovada em comum) e fechamento; ou op 16 (desconexão) |

### 2.3 NewConnection (op 11)

| Campo | Tag | Tipo | Conteúdo |
| --- | --- | --- | --- |
| CID | `0x020001c1` | `u64be` | Igual nos dois lados; ≠ 0. |
| contêiner | `0x1235` | contêiner | — |
| ↳ RID do outro lado | `0x020001e1` | `u64be` | No iniciador é o RID do alvo; no aceitador é o RID do iniciador. |
| ↳ segredo | `0x0a0001cd` | bytes | Igual nos dois lados. Aceitar tamanhos de 6 a 1024 bytes. Recomendação para servidor próprio: 32 bytes aleatórios (ESCOLHA). |

Uso por lado:

| Lado | Verificações | Uso do segredo e do CID |
| --- | --- | --- |
| Iniciador | RID do op 11 = RID do alvo pedido; um único op 11 por sessão (duplicado ⇒ abortar). | Senha do SH em todos os caminhos (5.2); CID nos ops 2/22/28/3 e no preâmbulo TCP. |
| Aceitador | RID ≠ 0; o RID é membro elegível (mesmas regras de 2.1); CID ainda desconhecido. | Igual. O CID correlaciona os ops 6/7/23/29 que chegam depois pela sessão de anexação. |

Segredo e CID nunca são reutilizados. Cada retentativa obtém um op 11 novo.
**EXIGIDO**: o segredo é a senha do SH do canal de peer. A senha da rede
privada e a credencial da conta **não** participam.

### 2.4 Decisão do lado incoming (aceitador)

| Situação ao chegar um op 11 com RID = P | Ação | Marca |
| --- | --- | --- |
| Já existe canal estabelecido com P | Ignorar a oferta. | ESCOLHA |
| Já existe oferta pendente com o mesmo CID | Ignorar; nunca substituir o segredo guardado. | ESCOLHA (recomendado) |
| Já existe oferta pendente de P (outro CID) | Ignorar a nova. | ESCOLHA |
| Existe tentativa **de saída** em andamento para P | Se RID próprio > RID de P: cancelar a própria tentativa e aceitar a oferta. Se RID próprio < RID de P: manter a própria tentativa e deixar a oferta expirar. Resultado: prevalece a conexão iniciada pelo RID **menor**. | ESCOLHA (regra determinística; o cliente oficial provavelmente resolve isso de outro modo, ver 7.6) |
| P não elegível (ainda não está no roster, pendente, offline) | Guardar a oferta, sem abrir nada, até ela expirar; se P ficar elegível nesse intervalo, aceitar. | ESCOLHA |
| Nenhum dos casos acima | Aceitar: iniciar o setup de aceitador (7.3). | — |

Registros de controle com CID desconhecido são descartados. Os registros
6/7/23/29 que chegam antes do setup começar ficam guardados (até 8 por
oferta) e são entregues quando ele começa (ESCOLHA). Uma oferta não usada
expira em 30 s (ESCOLHA; também funciona com 40 s).

### 2.5 Papéis por transporte

| Transporte | Quem abre | Quem responde | Cliente SH (abridor) | Servidor SH (respondedor) |
| --- | --- | --- | --- | --- |
| TCP direto, escuta anunciada pelo aceitador | I disca o candidato de A | A aceita | I, identidade = RID de A | A, identidade = próprio RID |
| TCP direto, escuta anunciada pelo iniciador (opcional) | A disca o candidato de I | I aceita | A, identidade = RID de I | I, identidade = próprio RID |
| UDP/ENET | I faz *connect* | A faz *accept* | I | A |
| Relay | os dois discam o relay | — | I | A |

Regra geral (**EXIGIDO** dentro de cada conexão): o abridor é cliente SH e
envia marcador, GUID e S1; o respondedor é servidor SH e responde S2. A
identidade SH é sempre o **RID do respondedor**.

No caso padrão só o aceitador escuta e só o iniciador disca. Anunciar uma
escuta também no iniciador é opcional (ESCOLHA). Há indícios de que o cliente
oficial, no papel de aceitador, disca candidatos recebidos no op 6 (INCERTO).

---

## 3. Sinalização de candidatos pelo servidor (resumo)

| Op | Quem envia | Conteúdo relevante | Ação do servidor | Chega ao outro lado como |
| --- | --- | --- | --- | --- |
| 2 sem lista | I | `0x020001c1` CID | Marca o lado como "pediu candidatos TCP" | — |
| 2 com lista | A (opcionalmente I) | CID + `0x1230` { `0x127d` {`0x030001c2` IP texto, `0x010001c3` porta `u32`} × n }, n ≤ 32 | Marca "pediu" e guarda a lista | op 6, enviado só ao lado que **pediu** |
| 6 | servidor | CID + `0x1236` { `0x127d` {IP, porta, opcional `0x0b000360` flag} × n } | — | — |
| 28 → 29, 3 → 7 | ambos | Candidatos UDP, nonce | ver documento de UDP | 29 (`0x127c`), 7 (`0x1237`) |
| 22 | ambos (cada um o seu) | CID | Gera o par de tickets da conexão se ainda não existir | op 23, enviado **ao solicitante** |
| 23 | servidor | CID + `0x123f` {`0x030001cb` host texto, `0x010001cc` porta `u32`, `0x090001ca` ticket bytes[256]} | — | — |

Regras para quem recebe:

* Cada registro 6/7/23/29 tem o CID verificado de novo. Divergência: ignorar o registro.
* Op 6 com mais de 32 entradas: rejeitar a mensagem (ESCOLHA defensiva).
* O op 6 pode trazer endereços que o anunciante não conhecia. O servidor
  próprio acrescenta o IPv4 público observado na conexão de controle do
  anunciante, com a primeira porta anunciada, quando esse IP é global, não
  privado e ainda não está na lista (ESCOLHA do servidor). O significado da
  flag `0x0b000360` vinda do servidor oficial é INCERTO; ela não prova
  alcançabilidade e pode ser ignorada.
* **OBSERVADO**: o servidor oficial não envia o op 23 ao aceitador por conta
  própria; o aceitador recebe ticket só se pedir com op 22 na sessão de
  anexação. O servidor próprio pode, quando o iniciador pede, mandar também o
  ticket do aceitador (útil para clientes que nunca pedem; ESCOLHA).

---

## 4. TCP direto

### 4.1 Escuta (respondedor)

| Item | Regra | Marca |
| --- | --- | --- |
| Socket | TCP em porta efêmera, de preferência dual-stack (`[::]:0` com IPV6_V6ONLY desligado); se IPv6 não estiver disponível, `0.0.0.0:0`. Backlog 8. | ESCOLHA |
| Endereços anunciados | Todos os endereços unicast da **interface** que contém o endereço local da conexão de controle, com a porta da escuta. Excluir: não especificado, multicast, loopback e IPv6 link-local. Ordenar, remover duplicatas, no máximo 32. Alternativa mínima: só o endereço local da conexão de controle. | ESCOLHA |
| Formato | IPv4 em decimal com pontos; IPv6 na forma textual. Os dois como texto UTF-16BE (tag `0x030001c2`); porta `u32be` (tag `0x010001c3`). | EXIGIDO (formato) |
| Momento | A escuta é aberta e o op 2 enviado assim que o setup do aceitador começa. A escuta fecha quando o setup termina, com sucesso ou não. | ESCOLHA |

### 4.2 Candidatos (abridor)

O abridor descarta candidatos com estes endereços (ESCOLHA defensiva,
recomendada). IPv4 mapeado em IPv6 é normalizado para IPv4 antes do teste.

| Endereço | Ação |
| --- | --- |
| não especificado (`0.0.0.0`, `::`) | descartar |
| multicast | descartar |
| `255.255.255.255` ou `0.x.x.x` | descartar |
| IPv6 link-local (`fe80::/10`) | descartar |
| loopback | descartar, salvo se a própria conexão de controle usar loopback (servidor local) |
| porta fora de 1–65535 | descartar |
| duplicado | descartar |

Endereços IPv4 e IPv6 privados (LAN) continuam válidos.

### 4.3 Ordem e paralelismo das tentativas

Pré-condições para o TCP direto começar: chegou o op 6 com ao menos um
candidato válido **e** o SID é conhecido. Sem SID não há tentativa TCP
direta, porque o preâmbulo exige SID ≠ 0.

Ordenação (ESCOLHA): os candidatos são separados em quatro grupos e
intercalados um a um, nesta ordem de grupos:

| Grupo | Critério |
| --- | --- |
| 0 | IPv4 público |
| 1 | IPv6 público |
| 2 | IPv4 privado: 10/8, 172.16/12, 192.168/16, loopback, 169.254/16 |
| 3 | IPv6 "privado": ULA `fc00::/7`, loopback, `2001:0000::/32` (Teredo) |

Lista final: primeiro do grupo 0, primeiro do grupo 1, primeiro do grupo 2,
primeiro do grupo 3, segundo do grupo 0, e assim por diante (grupos vazios
são pulados).

Paralelismo (ESCOLHA): com N candidatos, L = min(4, N) trilhas. A trilha k
(k = 0…L−1) recebe os candidatos de índice k, k+L, k+2L… da lista final e os
tenta em sequência. A primeira trilha que conclui o handshake completo vence.

| Prazo | Valor recomendado |
| --- | --- |
| orçamento de cada trilha | 8 s a partir do início dela |
| timeout do connect TCP | 2 s |
| orçamento total por candidato (connect + preâmbulo + SH + S1/S2/S3) | 3 s |

Alternativa mais simples, que também interopera: tentar sequencialmente os 4
primeiros candidatos, com connect de 1,5 s, resposta ao preâmbulo em até 2 s
e handshake em até 30 s.

Opções de socket recomendadas (ESCOLHA): TCP_NODELAY ligado; SO_KEEPALIVE
opcional.

### 4.4 Preâmbulo de rendezvous

Primeiro dado enviado pelo abridor depois do connect, em claro, **sem**
prefixo de comprimento. É o protocolo de conexão que o binário oficial chama
de `CUniversalConnector` / `CUniversalListener` (nomes vistos no
`RvROLClient.dll`; a correspondência exata é INCERTA).

Preâmbulo (abridor → respondedor), 24 bytes:

| Offset | Tamanho | Campo | Valor |
| --- | --- | --- | --- |
| 0 | 4 | assinatura | `00 14 00 01` (provavelmente `u16be` 20 = tamanho do corpo e `u16be` 1 = tipo; INCERTO) |
| 4 | 8 | RID do abridor | `u64be` |
| 12 | 8 | CID | `u64be` |
| 20 | 4 | SID | `u32be`; o SID que o **abridor** recebeu no LoginComplete da sua sessão (propósito 5 para o iniciador) |

Resposta (respondedor → abridor), 4 bytes:

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 4 | checksum de rendezvous dos bytes 4–23 do preâmbulo (20 bytes), `u32be` |

O abridor compara a resposta com o checksum que ele mesmo calcula. Se não
bater, fecha e passa ao próximo candidato. Depois da resposta o mesmo socket
passa ao stream de registros (5.1).

### 4.5 Checksum de rendezvous

Definição (**EXIGIDO**, bit a bit). Sejam d₀…d₍ₙ₋₁₎ os bytes de entrada e
M(x) o polinômio sobre GF(2) formado pelos 8n bits, com d₀ como byte mais
significativo e, dentro de cada byte, o bit 7 primeiro. Seja
P(x) = x³² + x²⁶ + x²³ + x²² + x¹⁶ + x¹² + x¹¹ + x¹⁰ + x⁸ + x⁷ + x⁵ + x⁴ + x² + x + 1
(constante `0x1_04C1_1DB7`). Então:

R = (0xFFFFFFFF · x⁸ⁿ + M(x)) mod P(x)   e   checksum = R ⊕ 0xFFFFFFFF.

Como registrador: comece com R = 0xFFFFFFFF. Para cada byte, desloque R 8
bits para a esquerda, coloque o byte nos 8 bits **menos** significativos e
reduza módulo P os 8 bits que saíram pelo topo. No final, complemente R.

Atenção: isto **não** é o CRC-32/MPEG-2 padrão, que injeta o byte nos bits
altos (equivale a multiplicar M por x³²). Para "123456789" o MPEG-2 dá
`0376e6e7`; este checksum dá `b995a485`.

| Entrada (hex) | Checksum |
| --- | --- |
| (vazia) | `00000000` |
| `31 32 33 34 35 36 37 38 39` ("123456789") | `b995a485` |
| `01` | `b1f7404a` |
| `ff ff ff ff` | `c704dd7b` |
| 20 bytes `00` | `b1d9abf0` |

O UDP/ENET usa outro checksum (ver documento de UDP).

### 4.6 Verificações no lado que aceita

O respondedor lê exatamente 24 bytes e só responde se **todas** as condições valerem:

| # | Condição |
| --- | --- |
| 1 | bytes 0–3 = `00 14 00 01` |
| 2 | RID (offset 4) = RID do outro lado do CID (vindo do op 11) e ≠ 0 |
| 3 | CID (offset 12) = CID da oferta em andamento e ≠ 0 |
| 4 | SID (offset 20) ≠ 0. O valor não é comparado com nada. |

Falha em qualquer item: fechar o socket sem responder e continuar aceitando
outras conexões.

| Limite do respondedor (ESCOLHA) | Valor |
| --- | --- |
| prazo para receber os 24 bytes | 3 s após o accept |
| conexões aceitas por oferta | 8; depois disso não aceitar mais |
| validações de preâmbulo simultâneas | 4 (um preâmbulo incompleto não bloqueia os outros) |
| handshakes SH/serviço por TCP | serializados: um de cada vez, 10 s cada, contados a partir da vez dele |

Serializar o handshake TCP evita que dois endereços do mesmo peer produzam
dois vencedores TCP. Um preâmbulo validado conta como "peer ouvido pelo caminho direto" (condição G de 7.4).

---

## 5. Handshake do canal de peer (comum a TCP direto, relay e UDP)

### 5.1 Registros por transporte

| Transporte | Como um registro é delimitado |
| --- | --- |
| TCP direto (depois do preâmbulo) e relay (depois do pareamento) | `u32be` comprimento (> 0) ‖ payload |
| UDP/ENET | uma mensagem confiável ENET = um registro (ver documento de UDP) |

| Limite | Valor |
| --- | --- |
| tamanho máximo de um registro de peer | 65536 bytes (ESCOLHA defensiva; o maior registro legítimo cabe com folga) |
| registro de tamanho 0 | inválido |

### 5.2 Fase 1 — SH em claro

As seis mensagens SH trafegam **sem cifra**, uma por registro. O formato
interno (registros SH com 5 bits de tipo e 27 de tamanho, índices e
validações) e a matemática estão no documento de criptografia. Aqui fica só o
que é específico do peer:

| Msg | Sentido | Índice | Conteúdo | Observação para peers |
| --- | --- | --- | --- | --- |
| SH-1 | abridor → respondedor | 1 | tipo `0x20000000`: **RID do respondedor**, `u64le` (8 bytes) | O respondedor exige igualdade com o próprio RID. |
| SH-2 | respondedor → abridor | 2 | primo do grupo (`0x30000000`), gerador 5 (`0x40000000`), salt de 16 bytes (`0x50000000`) | Mesmo grupo fixo do controle; o abridor compara byte a byte. Salt aleatório novo a cada handshake. |
| SH-3 | abridor → respondedor | 3 | público A (`0x60000000`) | — |
| SH-4 | respondedor → abridor | 4 | público B (`0x60000000`) | — |
| SH-5 | abridor → respondedor | 5 | prova M1, 20 bytes (`0x70000000`) | O respondedor verifica antes de liberar qualquer chave. |
| SH-6 | respondedor → abridor | 6 | prova M2, 20 bytes (`0x70000000`) | O abridor verifica. |

Parâmetros do SH no canal de peer (**EXIGIDO**):

| Parâmetro | Valor |
| --- | --- |
| identidade | RID do respondedor; na derivação, os bytes do `u64le` com os bytes de cada par de 16 bits trocados (definição no documento de criptografia) |
| senha | o segredo do op 11 (`0x0a0001cd`), bytes crus como recebidos |
| grupo | o mesmo do SH de controle (primo de 1536 bits, g = 5) |
| resultado | chave de 40 bytes (dois SHA-1 encadeados) |

O SH autentica os dois lados ao mesmo tempo: só quem recebeu o segredo do
op 11 (os dois peers e o servidor) consegue produzir M1 e M2.

### 5.3 Fase 2 — canal cifrado

| Item | Regra |
| --- | --- |
| Chave | os **primeiros 32 bytes** da chave SH de 40 bytes |
| Instância | um CChannel novo por conexão; IV de envio e IV de recepção começam em zero; a mesma chave nos dois sentidos |
| Encadeamento | o IV de cada sentido continua de registro em registro durante toda a vida do canal (CBC contínuo; documento de criptografia) |
| Ordem | todo registro a partir daqui é um texto cifrado CChannel completo |

**EXIGIDO**: o encadeamento torna o canal sensível a perdas. Um registro
cifrado e não enviado dessincroniza o peer, então a decisão de descartar por
falta de espaço tem de ser tomada **antes** de cifrar.

### 5.4 Fase 3 — abertura do serviço

Logo após o SH-6 (abridor) e logo após enviar o SH-6 (respondedor):

| Passo | Sentido | Plaintext do registro cifrado | Tamanho do plaintext | Cifrado |
| --- | --- | --- | --- | --- |
| 1 | abridor → | marcador `EF BE AD DE` (0xDEADBEEF em `u32le`) | 4 | 16 |
| 2 | abridor → | GUID de 16 bytes | 16 | 32 |
| 3 | abridor → | S1 (pedido de serviço) | 42 | 64 |
| 4 | ← respondedor | S2 (resposta de serviço) | 42 | 64 |
| 5 | abridor → | S3 (confirmação) | 28 | 48 |

O abridor envia os passos 1–3 em sequência, sem esperar resposta. O
respondedor só envia S2 depois de validar 1–3.

**GUID (passo 2)**: 16 bytes aleatórios novos por canal, no formato de um GUID
versão 4 na disposição de memória do Windows: o nibble alto do byte 7 vale
`4`, os 2 bits altos do byte 8 valem `10`. O respondedor só verifica o
tamanho. Uso pelo cliente oficial: INCERTO (provavelmente ligado ao
`CChannelRaceResolver` visto no binário).

**S1 — pedido de serviço** (abridor → respondedor), TLVs nesta ordem:

| Tag | Tipo | Valor |
| --- | --- | --- |
| `0x01000302` | `u32be` | versão de serviço oferecida: **8** |
| `0x09000304` | bytes[6] | MAC do abridor (unicast: bit 0 do byte 0 = 0) |
| `0x020001e1` | `u64be` | RID do abridor |

**S2 — resposta de serviço** (respondedor → abridor):

| Tag | Tipo | Valor |
| --- | --- | --- |
| `0x02000303` | `u64be` | status: **0** = aceito |
| `0x01000302` | `u32be` | versão escolhida v = min(versão de S1, 8) |
| `0x09000304` | bytes[6] | MAC do respondedor |

**S3 — confirmação** (abridor → respondedor):

| Tag | Tipo | Valor |
| --- | --- | --- |
| `0x02000303` | `u64be` | 0 |
| `0x01000302` | `u32be` | versão aceita v' = min(versão de S2, 8) |

Verificações (**EXIGIDO** para interoperar; o peer oficial faz o equivalente
do seu lado):

| Quem | Verifica | Se falhar |
| --- | --- | --- |
| Respondedor | passo 1 = `EF BE AD DE` exatamente | fechar |
| Respondedor | passo 2 tem 16 bytes | fechar |
| Respondedor | S1: RID = RID do outro lado do CID; min(versão, 8) ≥ 5; MAC com 6 bytes e unicast | fechar |
| Abridor | S2: status = 8 bytes zero; min(versão, 8) ≥ 5; MAC com 6 bytes e unicast | fechar (status ≠ 0 é recusa do peer; valores INCERTOS) |
| Respondedor | S3: status = 0 e versão = v que ele mesmo escolheu | fechar |

O canal está estabelecido para o abridor quando ele envia S3 e para o
respondedor quando ele valida S3. A partir daí os dois podem enviar dados
(seção 8).

Versões: só os valores 5 a 8 são conhecidos e todos usam o mesmo envelope
Ethernet sem compressão (flags = 0). Outras versões ou flags ≠ 0 podem
significar compressão/offload (INCERTO).

### 5.5 Resumo das checagens de identidade

| O quê | Onde | Contra o quê |
| --- | --- | --- |
| RID do alvo | op 11 no iniciador | RID pedido no Login de propósito 5 |
| RID do abridor | preâmbulo TCP (offset 4) | RID do outro lado do CID |
| CID | preâmbulo TCP (offset 12), todos os ops 6/7/23/29 | CID do op 11 |
| Identidade SH | SH-1 | RID do respondedor |
| Posse do segredo | SH-5 / SH-6 | segredo do op 11 |
| RID do abridor | S1 | RID do outro lado do CID |
| MAC do peer | S1 / S2 | Guardado como **o** MAC do peer no canal; todo quadro recebido tem de usá-lo como origem (9.6) |
| VIP do peer | não trafega no canal | Vem do roster (tag `0x01000305` do membro). Fixa o IP de origem aceito (9.6). |

Mudanças no roster durante a vida do canal (ESCOLHA, recomendado): se o VIP,
o servidor ou a presença do peer mudarem, ou se ele deixar de ser elegível
(saiu da rede, foi expulso ou voltou a pendente), o canal é fechado e os
quadros já recebidos dele que ainda estão na fila são descartados. Uma troca
de presença entre 1 e 5 não invalida o canal.

O MAC recebido no handshake não é comparado com o MAC derivado do VIP (9.1).
Um peer correto envia o MAC derivado.

### 5.6 Prazos do handshake

| Etapa | Prazo recomendado | Marca |
| --- | --- | --- |
| Respondedor esperando SH-1 (relevante no relay e no UDP) | 25 s | ESCOLHA; tem de ser maior que a espera máxima do abridor antes de autenticar no relay (16 s, 7.4) |
| TCP direto, lado abridor | dentro dos 3 s por candidato (4.3) | ESCOLHA |
| TCP direto, lado respondedor | 10 s por handshake | ESCOLHA |
| Relay e UDP | dentro do orçamento total da tentativa (45 s iniciador, 40 s aceitador) | ESCOLHA |
| Leitura de cada registro durante o handshake | até 10 s | ESCOLHA |

Um peer oficial pode impor orçamentos curtos parecidos (INCERTO). Responda
cada passo sem atraso.

### 5.7 Falhas

Qualquer falha de parsing, prova SH inválida, falha de decifração ou falha
nas verificações de 5.4 fecha **aquela** conexão de transporte. Não existe
mensagem de recusa conhecida no canal de peer, fora o status de S2. As outras
tentativas em andamento continuam.

---

## 6. Relay TCP (porta 17302)

O binário oficial chama este caminho de TRS (`CTRSConnector`,
`CRequestTrsPacket`, `NTrsConnect::CConnector`).

### 6.1 Obtenção do ticket

| Lado | Como pede | Quando |
| --- | --- | --- |
| Iniciador | op 22 (CID) na sessão de propósito 5 | Logo após o op 11 (ESCOLHA; pedir cedo sobrepõe o pareamento às tentativas diretas) |
| Aceitador | op 22 (CID) na sessão de anexação | 2 s depois de iniciar o setup, se ainda não chegou op 23; em modo só relay, 300 ms (ESCOLHA) |

Resposta: op 23 com host (texto, IPv4 literal), porta (normalmente 17302) e
ticket de 256 bytes. **Cada lado recebe um ticket diferente**; os dois
pertencem à mesma conexão.

Proteção opcional (ESCOLHA): se, até 5 s depois de um op 22 do aceitador, a
sessão de anexação receber op 44 ou op 16, desative os pedidos de op 22 do
aceitador até o fim do processo, para não arriscar a sessão compartilhada.

### 6.2 Layout do ticket

O ticket é **opaco para o cliente**: 256 bytes copiados do op 23 para o hello,
sem interpretação. A estrutura interna dos tickets do servidor oficial não é
conhecida (INCERTO; pode ser um blob cifrado ou assinado pelo servidor). O
cliente só exige exatamente 256 bytes.

Servidor próprio (ESCOLHA): 256 bytes aleatórios por lado, imprevisíveis, de
uso único, mapeados para o par (CID, lado).

### 6.3 Hello

Cada lado abre uma conexão TCP para host:porta do **seu** op 23 e envia **um**
registro (`u32be` comprimento ‖ corpo), com o corpo assim:

| Ordem | Tag | Tipo | Valor | Marca |
| --- | --- | --- | --- | --- |
| 1 | `0x010001df` | `u32be` | 1 (apresentação de ticket) | EXIGIDO |
| 2 | `0x0100032b` | `u32be` | 2 | EXIGIDO pelo uso; significado INCERTO |
| 3 | `0x090001ca` | bytes[256] | o ticket deste lado | EXIGIDO |

Tamanho do corpo: 12 + 12 + 264 = 288 bytes; no fio, 292 bytes
(prefixo `00 00 01 20`).

### 6.4 Resposta e pareamento

O servidor de relay responde com **um** registro:

| Corpo | Significado |
| --- | --- |
| `0x010001df` = **2** | Os dois lados chegaram; a partir do próximo byte a conexão é um túnel transparente até o outro lado. |
| qualquer outro valor, ou fechamento | Ticket recusado ou pareamento expirado. O servidor próprio envia `0x010001df` = 3 antes de fechar (ESCOLHA); o valor do servidor oficial é INCERTO. |

O lado que chega primeiro fica esperando, sem resposta, até o outro chegar.
Os dois recebem o `= 2` no momento do pareamento.

Prazo do cliente para receber a resposta (ESCOLHA): min(prazo total da
tentativa, 33 s após enviar o hello).

### 6.5 Depois do pareamento

O relay é transparente: os bytes de um lado chegam iguais ao outro. Por cima
roda exatamente o handshake da seção 5, **sem** preâmbulo de rendezvous:

1. Iniciador (abridor/cliente SH) envia SH-1 quando a política de seleção libera o relay (7.4).
2. Aceitador (respondedor/servidor SH) espera SH-1 por até 25 s.
3. Segue SH-2…SH-6, CChannel, marcador, GUID, S1, S2, S3 e dados.

Fechar um lado faz o servidor de relay fechar o outro. Não há keepalive
próprio do relay; os keepalives do canal (8.3) passam por ele.

### 6.6 Servidor de relay (para o servidor próprio)

| Regra | Valor | Marca |
| --- | --- | --- |
| Porta | TCP 17302; o endereço anunciado no op 23 é o endereço do servidor visto pelo cliente | ESCOLHA (porta conhecida do serviço oficial) |
| Prazo para receber o hello | 15 s | ESCOLHA |
| Validação | `0x010001df` = 1 e ticket conhecido, não expirado, ainda não usado; o ticket é consumido ao ser apresentado; `0x0100032b` é ignorado | ESCOLHA |
| Validade do ticket | 120 s após a emissão | ESCOLHA |
| Espera pelo par | até 75 s; depois fecha | ESCOLHA |
| Pareamento | ao chegar o segundo lado do mesmo par: enviar `0x010001df`=2 aos dois (primeiro ao que esperava) e copiar bytes nos dois sentidos | EXIGIDO (o cliente espera esse registro) |
| Término | quando um sentido termina, fechar os dois sockets | ESCOLHA |
| Emissão (op 22 → 23) | o primeiro op 22 de uma conexão gera os dois tickets; cada op 22 recebe o op 23 com o ticket do próprio lado | ESCOLHA |

---

## 7. Seleção de transporte e fallback

### 7.1 Princípios

| Princípio | Marca |
| --- | --- |
| A ordem de preferência é TCP direto → UDP direto → relay. Os caminhos rodam **em paralelo**, cada um começando quando seus dados chegam. O relay recebe uma desvantagem de tempo antes de autenticar. | OBSERVADO para a ordem do cliente oficial; os tempos são ESCOLHA |
| Vence o primeiro caminho que conclui SH + S1/S2/S3. Os demais (inclusive um relay pareado e não usado) são cancelados e fechados. | ESCOLHA |
| Um canal estabelecido não migra de transporte. Se cair, faz-se uma nova tentativa completa (novo op 11). | ESCOLHA |
| Só abrir um socket não estabelece canal. Conta só o handshake completo. | EXIGIDO |

### 7.2 Janela do iniciador (valores recomendados, ESCOLHA)

| Evento | Prazo |
| --- | --- |
| Orçamento total da tentativa (do connect de controle até S3) | 45 s |
| Leitura de registros na sessão de propósito 5 | até 30 s; ao chegar o op 23, encurtar para no máximo 12 s a partir dali; parar depois de 32 registros |
| Ao receber o op 11 | enviar op 2 (pedido), abrir socket UDP e enviar op 28, iniciar a descoberta UES (que depois gera op 3) e enviar op 22 |
| TCP direto | começa com op 6 + SID (4.3) |
| UDP direto | começa com op 29 / op 7 + nonce; janela de 14 s (documento de UDP) |
| Pré-pareamento do relay | começa assim que chega o op 23: connect (timeout 8 s), hello, espera pelo `=2` |
| Autenticação no relay | quando a regra 7.4 liberar |
| Falha | todas as tentativas terminaram sem vencedor e não há relay pendente, ou estourou o orçamento |

### 7.3 Janela do aceitador (valores recomendados, ESCOLHA)

| Evento | Prazo |
| --- | --- |
| Orçamento total do setup | 40 s |
| Abandono antecipado | 15 s sem nenhum registro 6/7/23/29 e sem nenhuma conexão TCP aceita |
| Ao iniciar | abrir a escuta e enviar op 2 com a lista; abrir socket UDP e enviar op 28 com nonce; iniciar a descoberta UES (op 3 com nonce) |
| Pedido do próprio ticket | op 22 em 2 s (só relay: 300 ms), se ainda não chegou op 23 |
| TCP aceito | 4.6 |
| Pré-pareamento do relay | assim que chega o op 23 |
| Autenticação no relay (esperar SH-1) | quando a regra 7.4 liberar; em modo só relay, imediatamente |

### 7.4 Regra de liberação do relay

Notação:

* T = instante em que chegou o op 23.
* S = instante em que começou a tentativa direta mais recente (TCP ou UDP); se não houve nenhuma, ou se foi antes de T, S = T.
* G ("peer ouvido pelo caminho direto") = alguma tentativa direta **em andamento** já ouviu o peer: no TCP, checksum de rendezvous válido recebido (abridor) ou preâmbulo válido aceito (respondedor); no UDP, punch válido (documento de UDP).
* E ("nenhum caminho direto restante") = no iniciador: todas as tentativas diretas terminaram sem sucesso, a descoberta UES terminou e já chegaram os ops 6, 29 e 7 esperados (em modo só relay, E é verdadeiro desde o início). No aceitador, E só é verdadeiro em modo só relay.

A autenticação no relay pode começar quando o relay já estiver pareado e:

* E for verdadeiro; **ou**
* G for verdadeiro e agora ≥ T + 16 s; **ou**
* G for falso e agora ≥ min(S + 4 s, T + 8 s).

Os números 4 s, 8 s e 16 s são ESCOLHA. Restrição de interoperabilidade: a
espera do respondedor por SH-1 no relay (25 s) tem de ser maior que a
desvantagem máxima do abridor (16 s).

### 7.5 Modo só relay (ESCOLHA)

| Papel | Comportamento |
| --- | --- |
| Iniciador | Não envia op 2, não abre UDP, não envia op 28 nem op 3, ignora ops 6/29/7. Envia só op 22 e autentica assim que o relay parear. |
| Aceitador | Não abre escuta nem UDP. Pede op 22 em 300 ms e espera SH-1 no relay assim que parear. |

### 7.6 Corridas: caminhos concorrentes e canais simultâneos

1. **Dois caminhos completam na mesma conexão intermediada.** O abridor
   considera o canal pronto ao enviar S3; o respondedor, ao receber S3. Com
   atrasos de rede os dois podem escolher vencedores diferentes; nesse caso o
   lado que perdeu o seu caminho vê o socket fechar, e uma nova tentativa
   resolve. Para reduzir a chance: serializar handshakes TCP no respondedor
   (4.6) e segurar o relay (7.4). O cliente oficial tem um componente dedicado
   (`CChannelRaceResolver` no binário) que provavelmente usa o GUID do passo 2
   (INCERTO).
2. **Os dois peers iniciam um para o outro ao mesmo tempo.** Regra de 2.4:
   prevalece a conexão do RID menor.
3. **Oferta para um peer já conectado.** Ignorar (2.4).

### 7.7 Encerramento, retentativa e reconexão

| Evento | Ação recomendada | Marca |
| --- | --- | --- |
| Canal fecha (erro de transporte, registro inválido, falta de resposta) | Fechar o socket, fechar a sessão de propósito 5 associada e agendar retentativa | ESCOLHA |
| Falha na tentativa | Retentativa com backoff | ESCOLHA |
| Backoff | Na k-ésima falha seguida: base_k = 1,5 s · 2^min(k−1, 3), ou seja 1,5 / 3 / 6 / 12 s. Espera sorteada em [base_k, 3·base_k], com jitter diferente por peer. k volta a 1 se o canal anterior durou ≥ 60 s. Alternativa simples: 30 a 39 s fixos. | ESCOLHA |
| Recusa (op 44) | Mesma fila de retentativa, sem prioridade | ESCOLHA |
| Prioridade de setups | ofertas recebidas > peers que já estiveram conectados > outras retentativas > peers novos | ESCOLHA |
| Queda da sessão de anexação | Fechar todos os canais e ofertas pendentes, reconectar o controle com backoff de 1, 2, 4… até 30 s e recomeçar | ESCOLHA (não se sabe se o cliente oficial mantém os canais; INCERTO) |

### 7.8 Máquinas de estado

**Iniciador** (uma instância por peer alvo):

| Estado | Evento | Ação | Próximo |
| --- | --- | --- | --- |
| I0 Ocioso | decisão de conectar a P elegível | conectar ao servidor de P (17301), RSession propósito 5, SH | I1 |
| I1 Autenticando | SH concluído | enviar Login (propósito 5, RID de P) | I2 |
| I2 Aguardando oferta | op 21 | guardar SID e hosts UES | I2 |
| I2 | op 11 com RID = P | guardar CID e segredo; enviar op 2, op 28, op 22; iniciar descoberta UES | I3 |
| I2 | op 44, op 16, timeout de 30 s, op 11 com RID errado | falha | I5 |
| I3 Negociando | op 6 e SID conhecido | iniciar trilhas TCP | I3 |
| I3 | op 29 ou op 7 (com nonce) | iniciar UDP | I3 |
| I3 | descoberta UES concluída | enviar op 3 | I3 |
| I3 | op 23 (o primeiro) | iniciar pré-pareamento do relay | I3 |
| I3 | relay pareado e regra 7.4 satisfeita | iniciar handshake no relay | I3 |
| I3 | algum caminho enviou S3 | cancelar os outros caminhos | I4 |
| I3 | op 44 / op 16, orçamento estourado, nada restante | falha | I5 |
| I4 Estabelecido | (seção 8) | anúncio ARP, keepalives, dados | I4 |
| I4 | erro, peer inelegível ou fechamento | fechar canal e sessão de propósito 5 | I5 |
| I5 Fechado | — | agendar retentativa (7.7) | I0 |

**Aceitador** (uma instância por CID aceito):

| Estado | Evento | Ação | Próximo |
| --- | --- | --- | --- |
| A0 | op 11 na anexação | regras de 2.4 | A1 ou descartar |
| A1 Pendente | registros 6/7/23/29 do CID | guardar (até 8) | A1 |
| A1 | P elegível e há vaga de setup | iniciar setup | A2 |
| A1 | 30 s sem iniciar | descartar a oferta | — |
| A2 Setup | início | escuta + op 2; UDP + op 28; descoberta UES | A2 |
| A2 | conexão TCP com preâmbulo válido | responder checksum; handshake (serializado) | A2 |
| A2 | op 29 ou op 7 | iniciar UDP | A2 |
| A2 | 2 s (ou 300 ms) sem op 23 | enviar op 22 | A2 |
| A2 | op 23 | pré-pareamento do relay; quando 7.4 permitir, esperar SH-1 | A2 |
| A2 | algum caminho validou S3 | cancelar os outros caminhos e fechar a escuta | A3 |
| A2 | 15 s sem nada, ou 40 s no total | falha | A4 |
| A3 Estabelecido | (seção 8) | — | A3 / A4 |
| A4 Fechado | — | liberar o peer para novas ofertas e tentativas | — |

**Uma conexão de transporte** (vista pelo abridor; o respondedor é o espelho):

| Passo | Abridor envia | Abridor espera |
| --- | --- | --- |
| 0 (só TCP direto) | preâmbulo de 24 bytes | checksum de 4 bytes |
| 0 (só relay) | hello | `0x010001df` = 2 |
| 1 | SH-1 | SH-2 |
| 2 | SH-3 | SH-4 |
| 3 | SH-5 | SH-6 (verifica M2) |
| 4 | marcador, GUID, S1 (cifrados) | S2 |
| 5 | S3 | — (estabelecido) |

---

## 8. Mensagens dentro do canal (fase de dados)

### 8.1 Formato geral

Todo registro da fase de dados, depois de decifrado, começa com `u16be`
**kind**:

| Kind | Nome | Tamanho do plaintext | Marca |
| --- | --- | --- | --- |
| 0 | Quadros Ethernet | ≥ 24 | EXIGIDO |
| 3 | Keepalive (pedido) | exatamente 6 | EXIGIDO |
| 7 | Keepalive (resposta) | exatamente 6 | EXIGIDO |
| outro | desconhecido | qualquer | ignorar o registro (ele já foi decifrado, então o encadeamento continua íntegro) |

### 8.2 Kind 0 — quadros Ethernet

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 2 | kind = `00 00` |
| 2 | 4 | flags do quadro 1, `u32le`, tem de ser 0 |
| 6 | 4 | comprimento L₁ do quadro 1, `u32le`, 14 ≤ L₁ ≤ 65535 |
| 10 | L₁ | quadro Ethernet 1 (destino, origem, ethertype, payload; sem FCS) |
| 10+L₁ | 4 | flags do quadro 2 (opcional) … |
| … | … | repete até o fim do registro |

Regras:

* Um registro pode trazer **vários** quadros, um após o outro, até o fim. O
  cliente oficial percorre vários quadros por registro (OBSERVADO no binário),
  então quem recebe **tem de** aceitar mais de um. Quem envia pode mandar um
  quadro por registro (ESCOLHA).
* Cada entrada precisa de pelo menos 22 bytes restantes (8 de cabeçalho + 14
  de quadro mínimo), comprimento dentro do registro e flags = 0.
* O registro inteiro é validado **antes** de qualquer quadro ser entregue. Uma
  entrada inválida rejeita o registro todo. Registro sem nenhuma entrada é
  inválido.
* Depois de entregues ao destino, os quadros passam pela validação de 9.6, que
  descarta quadros individualmente sem derrubar o canal.

### 8.3 Kinds 3 e 7 — keepalive

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 2 | kind: 3 = pedido, 7 = resposta |
| 2 | 4 | sequência, `u32be` |

| Regra | Valor | Marca |
| --- | --- | --- |
| Responder a um pedido | imediatamente, kind 7 com a **mesma** sequência | EXIGIDO |
| Intervalo dos pedidos | 15 s, nos dois lados, de forma independente | ESCOLHA (valor que funcionou com peers oficiais) |
| Sequência | contador por canal começando em 1 e incrementado a cada pedido; evitar 0 | ESCOLHA |
| Registro de keepalive com tamanho ≠ 6 | inválido (fechar o canal) | ESCOLHA |
| Inatividade | sem prazo definido pelo protocolo. Recomendado: fechar o canal após 65 s sem receber nenhum registro (com keepalive a cada 15 s, são 4 intervalos perdidos) | ESCOLHA / INCERTO quanto ao prazo do cliente oficial |

### 8.4 Ping/RTT autenticado

O RTT é medido com o próprio keepalive, sem ICMP: envie um kind 3 com
sequência nova, guarde o instante e espere o kind 7 com essa mesma sequência.
RTT = chegada da resposta − envio. Respostas com outra sequência não contam.
Sem resposta em 3000 ms: sem resposta (ESCOLHA). Há no máximo uma medição
pendente por canal (ESCOLHA). As respostas passam pelo CChannel, então a
medição é autenticada.

Um ping ICMP pelo túnel é só tráfego IPv4 normal (9.4).

### 8.5 Encerramento

Não existe mensagem de encerramento conhecida no canal de peer. O fim é o
fechamento do transporte: FIN/RST no TCP direto, fechamento no relay
(propagado pelo servidor) ou desconexão ENET no UDP. Em seguida, feche a
sessão de propósito 5 associada (lado iniciador). Não há indicação de que o
cliente oficial envie algo antes de fechar (INCERTO).

### 8.6 Erros na fase de dados

| Erro | Ação |
| --- | --- |
| Falha de decifração/autenticação do CChannel | fechar o canal (o IV já avançou; não há como ressincronizar) |
| Envelope kind 0 malformado, flags ≠ 0, keepalive com tamanho errado | fechar o canal (ESCOLHA; o mínimo é descartar o registro) |
| Quadro reprovado em 9.6 | descartar só o quadro |
| Kind desconhecido | ignorar |

### 8.7 Tamanhos e overhead

* Plaintext de um registro kind 0 com quadros de tamanhos Lᵢ: 2 + Σ(8 + Lᵢ).
* Texto cifrado CChannel: 16 · ⌈(plaintext + 9) / 16⌉.
* No TCP e no relay, somar 4 bytes de prefixo.

| Quadro | Plaintext | Cifrado | No fio TCP |
| --- | --- | --- | --- |
| 42 (ARP) | 52 | 64 | 68 |
| 60 | 70 | 80 | 84 |
| 1514 (máximo) | 1524 | 1536 | 1540 |
| keepalive | 6 | 16 | 20 |

---

## 9. Camada de dados

### 9.1 Endereços

| Item | Regra | Marca |
| --- | --- | --- |
| Rede | 26.0.0.0/8 | EXIGIDO (atribuição do servidor) |
| Broadcast dirigido da rede | 26.255.255.255 | EXIGIDO |
| MAC de um nó | `02 1A` ‖ os 4 octetos do VIP. Ex.: 26.10.20.30 → `02:1a:1a:0a:14:1e`. É o MAC que se anuncia em S1/S2 e se usa como origem. | OBSERVADO que peers oficiais aceitam esse MAC; se o cliente oficial usa a mesma fórmula para o próprio MAC é INCERTO, por isso o MAC do peer vem sempre de S1/S2 |
| MAC efetivo do peer | o recebido em S1/S2 (5.5) | EXIGIDO |
| MAC de grupo IPv4 | 255.255.255.255 e 26.255.255.255 → `ff:ff:ff:ff:ff:ff`; multicast 224.0.0.0/4 → `01:00:5e` ‖ (octeto2 AND 0x7f) ‖ octeto3 ‖ octeto4 | padrão Ethernet/IPv4 |
| MAC de grupo IPv6 | `33:33` ‖ últimos 32 bits do grupo | padrão Ethernet/IPv6 |
| IPv6 do nó | o registro entrega um endereço de 16 bytes (prefixo `fdfd::`, documento de controle). Seu uso no túnel não foi verificado. | INCERTO |

### 9.2 ARP

Formato (IPv4 sobre Ethernet), quadro de 42 bytes, **sem** padding até 60:

| Offset | Tamanho | Campo | Valor |
| --- | --- | --- | --- |
| 0 | 6 | destino Ethernet | requisição: `ff:ff:ff:ff:ff:ff`; resposta: MAC do solicitante; anúncio: `ff:ff:ff:ff:ff:ff` |
| 6 | 6 | origem Ethernet | MAC do remetente |
| 12 | 2 | ethertype | `08 06` |
| 14 | 2 | htype | `00 01` |
| 16 | 2 | ptype | `08 00` |
| 18 | 1 | hlen | `06` |
| 19 | 1 | plen | `04` |
| 20 | 2 | operação | `00 01` requisição, `00 02` resposta |
| 22 | 6 | MAC do remetente | — |
| 28 | 4 | IP do remetente | — |
| 32 | 6 | MAC alvo | requisição: zeros; resposta: MAC do solicitante; anúncio: `ff:ff:ff:ff:ff:ff` |
| 38 | 4 | IP alvo | requisição: IP procurado; anúncio: o próprio VIP |

| Uso | Regra | Marca |
| --- | --- | --- |
| Resolução | Os peers resolvem os MACs uns dos outros por ARP normal pelo túnel. O MAC respondido é o do canal (02:1a:VIP). | OBSERVADO |
| Anúncio ao conectar | Quando um canal fica estabelecido, cada lado envia por ele um ARP de resposta gratuito: destino Ethernet broadcast, operação 2, remetente = próprio MAC/VIP, MAC alvo `ff…ff`, IP alvo = próprio VIP. Também reenviar a todos os canais quando a interface local é recriada. | ESCOLHA (ajuda o outro lado a aprender o MAC) |
| Resposta com origem arbitrária | Respostas ARP podem anunciar remetentes que não são o próprio canal (proxy ARP, anúncios de terceiros). Política em 9.6. | INCERTO quanto ao cliente oficial |

### 9.3 IPv4, ICMP e UDP

| Item | Regra |
| --- | --- |
| IPv4 aceito | versão 4; IHL ≥ 5; 20 ≤ IHL·4 ≤ comprimento total ≤ bytes disponíveis; checksum do cabeçalho válido. Opções permitidas. |
| IP de origem | tem de ser o VIP do remetente (9.6) |
| Fragmentos | transportados como qualquer IPv4; o túnel não remonta |
| ICMP echo | quadro IPv4 comum, protocolo 1; tipo 8 = pedido, tipo 0 = resposta; checksum ICMP sobre a mensagem ICMP |
| UDP | protocolo 17; checksum com pseudo-cabeçalho (origem, destino, 0, 17, comprimento UDP); checksum 0 = ausente; um checksum calculado igual a 0 é enviado como `ffff` |
| Payload UDP máximo sem fragmentar | 1472 bytes (1500 − 20 − 8) |

Cabeçalho recomendado para pacotes gerados localmente (ESCOLHA): TOS 0,
ID 0, flags/offset 0, TTL 64.

### 9.4 Respostas geradas localmente (modo sem TAP; ESCOLHA)

Sem interface TAP, um cliente pode responder sozinho para que o nó seja
"pingável":

| Recebido de P | Condições | Resposta enviada a P |
| --- | --- | --- |
| ARP requisição | IP alvo = próprio VIP | ARP resposta: destino Ethernet = MAC de P, origem = próprio MAC, remetente = próprio MAC/VIP, alvo = MAC de P / VIP de P |
| ICMP echo request | destino = próprio VIP; não fragmentado (offset 0, MF 0); tipo 8; checksum ICMP válido; ≥ 8 bytes | mesma mensagem com tipo 0, código 0 e checksum recalculado (identificador, sequência e dados iguais); IPv4 próprio VIP → VIP de P, TTL 64; Ethernet próprio MAC → MAC de P |

Com TAP, os quadros vão para o kernel e é ele quem responde.

### 9.5 Broadcast, multicast e destinatários

| Destino | Quem recebe a cópia | Marca |
| --- | --- | --- |
| IPv4 unicast | o peer cujo VIP é o destino **e** cujo MAC é o destino Ethernet | ESCOLHA estrita (variante permissiva em 9.6) |
| IPv4 255.255.255.255 ou 26.255.255.255 (Ethernet `ff…ff`) | todos os peers com canal estabelecido e elegível | OBSERVADO (descoberta de LAN de jogos funciona assim) |
| IPv4 multicast (Ethernet `01:00:5e…` correspondente) | todos os peers com canal estabelecido e elegível | OBSERVADO |
| ARP requisição em broadcast para o VIP de P | variante estrita: só P; variante permissiva: todos | ESCOLHA |
| ARP anúncio gratuito | todos | ESCOLHA |
| IPv6 multicast (`33:33…`) e outros ethertypes com destino de grupo | variante estrita: ninguém (descartado); variante permissiva: todos | ESCOLHA / INCERTO |

Regras comuns:

* "Elegível" = compartilha uma rede aprovada com o nó (papel ≠ 0 dos dois
  lados), opcionalmente restrito ao conjunto de redes selecionadas pelo
  usuário.
* Uma cópia por peer, mesmo que ele compartilhe várias redes.
* Quadros de grupo **recebidos** são entregues só localmente e nunca
  reenviados a outros peers. A malha é ponto a ponto; não há bridging entre
  peers.
* Uma política local de broadcast (enviar a todos, só a uma lista de RIDs ou
  a todos menos uma lista) é ESCOLHA. Ela vale só para a saída e não afeta a
  recepção nem o unicast.

### 9.6 Validação de quadros

Notação: na **saída**, "remetente" é o próprio nó (VIP e MAC próprios) e o
destino é avaliado para cada peer candidato. Na **entrada** vinda do peer P,
"remetente" é P (VIP de P pelo roster, MAC de P pelo handshake) e "destino" é
o próprio nó. A mesma tabela vale nos dois sentidos.

Regras de base (as duas variantes):

| # | Regra |
| --- | --- |
| B1 | 14 ≤ tamanho do quadro ≤ 1514; fora disso, descartar. |
| B2 | IPv4 (`08 00`): cabeçalho válido (9.3); IP de origem = VIP do remetente; MAC de origem Ethernet = MAC do remetente. |
| B3 | IPv4 com destino 255.255.255.255, 26.255.255.255 ou multicast: o destino Ethernet tem de ser **exatamente** o MAC de grupo correspondente (9.1); aceito para todos. |
| B4 | IPv4 unicast: aceito para o peer se o IP de destino é o VIP dele e o destino Ethernet é o MAC dele. |
| B5 | ARP (`08 06`): exige ≥ 42 bytes, htype 1, ptype `0800`, hlen 6, plen 4, operação 1 ou 2. |
| B6 | ARP requisição (e resposta não isenta, ver abaixo): IP do remetente = VIP do remetente; MAC de origem Ethernet = MAC do remetente; MAC do remetente no ARP = MAC do remetente. |
| B7 | ARP para o peer: IP alvo = VIP dele **e** (destino Ethernet = MAC dele **ou** destino Ethernet = broadcast). |

Diferenças entre as variantes (ESCOLHA; não se sabe o que o peer oficial
valida, INCERTO):

| Caso | Variante estrita | Variante permissiva |
| --- | --- | --- |
| ARP resposta com remetente que não é o canal | Isenta de B6 **só** se for gratuita (operação 2 e IP do remetente = IP alvo); vai para todos. Outras respostas seguem B6. | **Toda** resposta ARP fica isenta de B6 (MAC Ethernet de origem, MAC e IP do remetente arbitrários). |
| ARP com destino Ethernet de grupo | Requisição gratuita (IP alvo = IP do remetente, destino broadcast) vai para todos; as demais seguem B7 (só o peer do IP alvo). | Qualquer destino Ethernet com bit de grupo vai para todos. |
| IPv4 unicast com destino Ethernet de grupo (ex.: broadcast de sub-rede diferente de 26.255.255.255) | Descartado (não satisfaz B4). | Aceito para todos. |
| Outros ethertypes (IPv6, LLDP…) | Descartados. | MAC de origem = MAC do remetente; aceitos se o destino Ethernet é o MAC do peer ou tem bit de grupo. |

Recomendação: use a variante estrita na saída do TAP (combinada com
`addrgenmode none`, seção 10, para o kernel não gerar IPv6) e aceite, na
entrada, pelo menos o que a variante estrita aceita.

Na entrada, depois da validação, conferir de novo que o canal de origem ainda
é o vínculo atual e elegível daquele RID (5.5) antes de entregar ao TAP.

### 9.7 MTU e quadros grandes

| Item | Valor | Marca |
| --- | --- | --- |
| MTU IP da interface virtual | 1500 | OBSERVADO / ESCOLHA |
| Maior quadro Ethernet transportado | 1514 (14 + 1500; sem FCS e sem tag 802.1Q) | ESCOLHA, coerente com o MTU |
| Campo de comprimento do envelope | até 65535 | formato |
| Quadro maior que 1514 vindo do TAP ou de um peer | descartar | ESCOLHA |
| Pacote IP maior que 1500 | fragmentação IPv4 pelo emissor (no modo TAP, o kernel) | — |
| Registro maior que o MTU UDP | o ENET fragmenta (MTU ENET 1400; documento de UDP) | — |

---

## 10. Linux: fatos de sistema para o modo TAP

| Item | Fato |
| --- | --- |
| Dispositivo | `/dev/net/tun`, aberto em leitura e escrita (recomendado também O_NONBLOCK e O_CLOEXEC) |
| ioctl de criação/anexação | `TUNSETIFF` = `_IOW('T', 202, int)`: **`0x400454CA`** em x86, x86-64, ARM, ARM64, RISC-V (asm-generic); `0x800454CA` em MIPS, PowerPC, SPARC e Alpha |
| Argumento | `struct ifreq`: 16 bytes de nome (IFNAMSIZ, terminado em NUL; nome com até 15 caracteres; `%d` é expandido pelo kernel) seguidos de um `short` de flags na mesma union; 40 bytes no total em 64 bits. O kernel devolve o nome real nesse campo. |
| Flags | `IFF_TAP` = `0x0002`, `IFF_NO_PI` = `0x1000` → `0x1002`. Opcional `IFF_TUN_EXCL` = `0x8000` (o ioctl falha com EBUSY se a interface já existe; evita sequestrar uma interface alheia) → `0x9002`. Não usar `IFF_VNET_HDR` (`0x4000`), para não haver offloads. |
| Privilégio | Criar interface exige `CAP_NET_ADMIN`. Uma interface persistente criada antes com dono definido (`TUNSETOWNER` = `0x400454CC`, `TUNSETGROUP` = `0x400454CE`, persistência `TUNSETPERSIST` = `0x400454CB`; ou `ip tuntap add dev NOME mode tap user U`) pode ser anexada depois por esse usuário sem privilégio. A configuração de endereço continua exigindo privilégio. |
| Vida útil | Sem `TUNSETPERSIST`, a interface e suas rotas somem quando o último descritor fecha. |
| E/S | Com `IFF_NO_PI`, cada `read()` devolve exatamente um quadro Ethernet completo (destino primeiro, sem cabeçalho PI de 4 bytes, sem FCS), e cada `write()` tem de conter exatamente um quadro. Buffer de leitura ≥ 1514 bytes (65536 é seguro). |
| MAC | `02:1a:` + VIP (9.1), configurado antes de subir a interface |
| MTU | 1500 |
| Endereço | VIP/8 com broadcast 26.255.255.255 (equivalente a `ip address add VIP/8 broadcast 26.255.255.255 dev NOME`). A rota conectada 26.0.0.0/8 nasce disso. |
| IPv6 | Para não emitir IPv6 link-local (que a variante estrita descarta): `addrgenmode none` na interface, ou o sysctl `net.ipv6.conf.NOME.disable_ipv6=1`. ESCOLHA ligada à política de 9.6. |
| Multicast/broadcast | Manter a flag multicast ligada. Rotas opcionais pela interface, com origem = VIP e métrica alta (ex.: 500) para não competir com a rede física: `224.0.0.0/4` e `255.255.255.255/32`. Servem para descoberta de LAN de jogos (ESCOLHA). |
| Ordem de configuração | abrir e TUNSETIFF → definir MAC e MTU → adicionar endereço → subir a interface → rotas opcionais |
| Nome | 1–15 caracteres ASCII; evitar espaços e `/`; ex.: `radminvpn0` |

---

## 11. Limites de escala

Nenhum destes limites é exigido pelo protocolo; todos são ESCOLHA.
Os que afetam a interoperabilidade estão marcados com ★.

| Limite | Valor que funcionou |
| --- | --- |
| ★ Entradas de candidatos TCP/UDP por mensagem | ≤ 32 (enviar no máximo 32; rejeitar mais) |
| ★ Tamanho de um registro de peer | ≤ 65536 bytes |
| ★ Tamanho do segredo aceito | 6–1024 bytes |
| ★ Ticket de relay | exatamente 256 bytes |
| Handshakes de peer simultâneos | 128 no total, até 96 de saída (reserva para ofertas recebidas) |
| Ofertas pendentes | 256 (um cliente mínimo funciona com 64) |
| Registros guardados por oferta pendente | 8 |
| Fila de mensagens de setup por oferta | 16 |
| Trilhas TCP por tentativa | 4 |
| Conexões aceitas por oferta | 8; 4 validações de preâmbulo simultâneas |
| Fila de transmissão por peer | 64 quadros (128 também funciona); fila cheia descarta o quadro sem bloquear |
| Fila única de saída (antes da distribuição aos peers) | 64 itens |
| Lote de envio por peer | até 32 quadros ou 20 ms por volta |
| Leitura TCP | até 8 KiB por chamada, mantendo bytes já lidos para o próximo registro |
| Escrita TCP | até 5 s; estourou, o canal cai |
| Peers simultâneos | sem teto definido pelo protocolo; 400 canais simultâneos já foram mantidos num único processo em carga sintética local |

---

## 12. Lacunas e incertezas

| # | Assunto | Situação |
| --- | --- | --- |
| 1 | Estrutura interna do ticket de relay do servidor oficial | desconhecida; tratar como opaco |
| 2 | Significado de `0x0100032b` = 2 no hello e de `0x01000377` = 0 no Login de propósito 5 | desconhecido; enviar os valores fixos |
| 3 | Resposta do relay oficial a ticket inválido | desconhecida; o cliente trata qualquer valor ≠ 2 ou fechamento como recusa |
| 4 | Assinatura `00 14 00 01` do preâmbulo | interpretação como tamanho/tipo não confirmada; deriva do binário (CUniversalConnector). O TCP direto contra um peer oficial não tem validação ao vivo registrada nesta análise; relay + SH + S1/S2/S3 com peers oficiais tem. |
| 5 | Uso do GUID do passo 2 e do `CChannelRaceResolver` oficial | desconhecido; o respondedor só verifica o tamanho |
| 6 | Valores de status ≠ 0 em S2 e versões fora de 5–8 | desconhecidos |
| 7 | Flag `0x0b000360` nos candidatos do op 6 oficial | significado desconhecido |
| 8 | O aceitador oficial disca candidatos do op 6? | há indícios de que sim; não confirmado |
| 9 | Prazo de inatividade do peer oficial e se ele espera keepalive a cada 15 s | desconhecido; 15 s funciona |
| 10 | O servidor oficial derruba a sessão de propósito 5 ociosa, ou o canal se ela fechar? | desconhecido; manter aberta enquanto o canal viver |
| 11 | IPv6 no túnel (endereço `fdfd::`, `AllowLinkLocalIp6` no registro do Windows) | não especificado; o cliente oficial parece filtrar IPv6 link-local por padrão |
| 12 | O peer oficial valida origem IP/MAC dos quadros recebidos? | desconhecido; enviar sempre origem correta |
| 13 | O cliente oficial mantém os canais se a sessão de anexação cair? | desconhecido |
| 14 | Prazos internos do cliente oficial (preferência ao direto, espera no relay) | desconhecidos; os prazos deste documento são recomendações |
| 15 | Fluxo exato do servidor oficial para os ops 2 → 6 (exige o op 2 "pedido" do iniciador?) | modelado como "só envia op 6 a quem pediu"; enviar o op 2 sempre |

---

## Apêndice A — Vetores de teste

Gerados para este documento com entradas novas e conferidos por ida e volta.
O checksum foi conferido também contra a fórmula de 4.5.

Entradas:

| Item | Valor |
| --- | --- |
| RID do iniciador (abridor) | 5000001 = `0x00000000004c4b41` |
| RID do aceitador (respondedor) | 10000001 = `0x0000000000989681` |
| CID | `0x1122334455667788` |
| SID | 7 |
| VIP do iniciador | 26.10.20.30 → MAC `02:1a:1a:0a:14:1e` |
| VIP do aceitador | 26.40.50.60 → MAC `02:1a:1a:28:32:3c` |
| Segredo da conexão | 32 bytes `40 41 42 … 5f` |
| Salt do respondedor | `a1a2a3a4a5a6a7a8a9aaabacadaeafb0` |
| Expoente privado final do abridor | `0x29fe43a0d1eefa83200e4a6ffcf3f7f3aae474a70125141cb38f14c40ce8e83b` |
| Expoente privado final do respondedor | `0xf7200a389f9add395a7bf016959e6a440c44ef524326221a33c492cce8968e96` |
| GUID do passo 2 | `00112233445566778899aabbccddeeff` |

### A.1 Preâmbulo e checksum

```
preâmbulo (24): 00 14 00 01 00 00 00 00 00 4c 4b 41 11 22 33 44 55 66 77 88 00 00 00 07
resposta  (4):  04 c3 27 a5
```

### A.2 MACs de grupo

```
224.0.0.251      -> 01:00:5e:00:00:fb
239.255.255.250  -> 01:00:5e:7f:ff:fa
224.0.2.60       -> 01:00:5e:00:02:3c
26.255.255.255   -> ff:ff:ff:ff:ff:ff
255.255.255.255  -> ff:ff:ff:ff:ff:ff
```

### A.3 SH no canal de peer

Identidade = RID do respondedor (10000001); senha = segredo acima.

```
SH-1 (20):  10 00 00 04 00 00 00 01 20 00 00 08 81 96 98 00 00 00 00 00
SH-2 (229): SHA-256 = dd3b0a273c72801303de53f70a5371f789a2bb72f98e2ee59a6343e000925ba1
SH-3 (204): começa 10 00 00 04 00 00 00 03 60 00 00 c0 0e 01 f7 1c
            SHA-256 = 470d53131a95e3ac0c63e65a9480588463436ec6437949755b3958041974ab08
SH-4 (204): começa 10 00 00 04 00 00 00 04 60 00 00 c0 67 aa 60 d1
            SHA-256 = 353a1df0da5f349e1890795eb39ab9e44d119fbcd5b71a9bb10d725de66b7a39
SH-5 (32):  10 00 00 04 00 00 00 05 70 00 00 14 0b b4 d3 98 2d 74 8c 43
            81 f0 9a 81 dc 15 45 7b 88 ba 76 02
SH-6 (32):  10 00 00 04 00 00 00 06 70 00 00 14 d6 87 9e 70 47 96 19 cd
            8f 25 6b 21 c9 d8 bb 96 93 5a 01 f8
chave (40): ea 6c f5 83 26 f4 53 5f 91 d8 b5 5e df 58 83 e9 e0 9a b7 72
            07 10 d0 5b 6e f9 38 86 32 b8 e0 99 7f 20 bb ec 50 97 fb 88
chave CChannel = 32 primeiros bytes
```

### A.4 S1, S2, S3 (plaintext)

```
S1 (42): 00 00 00 04 01 00 03 02 00 00 00 08
         00 00 00 06 09 00 03 04 02 1a 1a 0a 14 1e
         00 00 00 08 02 00 01 e1 00 00 00 00 00 4c 4b 41
S2 (42): 00 00 00 08 02 00 03 03 00 00 00 00 00 00 00 00
         00 00 00 04 01 00 03 02 00 00 00 08
         00 00 00 06 09 00 03 04 02 1a 1a 28 32 3c
S3 (28): 00 00 00 08 02 00 03 03 00 00 00 00 00 00 00 00
         00 00 00 04 01 00 03 02 00 00 00 08
```

### A.5 Registros cifrados (CChannel com a chave de A.3, IVs zerados)

Sentido abridor → respondedor, nesta ordem na cadeia:

```
1 marcador EF BE AD DE (ct 16):
  aa 6a 9b c0 89 b2 e0 45 04 bc 35 1d 84 0d 57 1e
2 GUID (ct 32):
  b0 2b 59 1a 38 f4 a2 d3 fa 34 25 82 e4 a0 84 73 97 3c 7d c4 ab 23 bd 98 5a 49 72 08 24 5e 98 68
3 S1 (ct 64):
  11 00 e2 34 d0 7a cd f1 9d 71 6e 8e 8c d6 6f ca 15 96 22 b0 50 8d b3 12 cb 4c 3b b5 77 ec c8 ac
  bf db 00 90 51 0f cf e8 e0 e8 5e 06 bf f7 bb ba 32 d3 27 97 42 9e 56 cd 7b 90 4d 1b e0 73 40 80
4 S3 (ct 48):
  fc 2d 9d a0 8b 09 fb dc cd a5 58 16 c5 63 c6 07 61 33 22 62 3c a9 13 d2 6b 7a 9d cb d0 a6 10 05
  88 48 a2 08 21 9f b6 66 6e 83 ff 64 7b cf 77 e7
5 kind 0 com o ARP gratuito do iniciador (ct 64):
  4b d5 b2 29 6a 81 af f1 e0 32 f9 f8 07 3a 83 00 3e c8 db 23 18 e9 2b 98 71 1f e9 4e 4f f6 ec bd
  d8 99 de c4 57 d7 b2 31 78 66 43 95 5e e9 f4 80 87 60 78 55 da 73 64 3d d2 58 29 43 9a 0c fa d0
```

Sentido respondedor → abridor:

```
1 S2 (ct 64):
  dd d3 12 7f b2 0c 03 34 c4 a2 3b 7b cc 4b 12 72 d6 93 11 48 80 48 37 fb 32 54 3b ed 6a 67 e7 44
  4c a8 1a 0e bb fd 27 91 a9 5f 33 cc 28 6b 58 fb a8 7b 86 f3 1c 09 17 8a c6 e1 41 9d 43 5e 4b b6
2 keepalive pedido, sequência 1 (ct 16):
  2c 4a a8 05 fb c1 06 e0 d7 ff e6 a7 e2 8d b8 e8
```

No TCP, o registro 1 do abridor vai como `00 00 00 10` seguido dos 16 bytes cifrados.

### A.6 Mensagens de dados (plaintext)

```
keepalive pedido seq=1:          00 03 00 00 00 01
keepalive resposta seq=1:        00 07 00 00 00 01
keepalive pedido seq=0x01020304: 00 03 01 02 03 04

ARP gratuito do aceitador (42):
  ff ff ff ff ff ff 02 1a 1a 28 32 3c 08 06 00 01 08 00 06 04 00 02
  02 1a 1a 28 32 3c 1a 28 32 3c ff ff ff ff ff ff 1a 28 32 3c

kind 0 com esse quadro (52):
  00 00 | 00 00 00 00 | 2a 00 00 00 | ff ff ff ff ff ff 02 1a 1a 28 32 3c 08 06 00 01 08 00 06 04
  00 02 02 1a 1a 28 32 3c 1a 28 32 3c ff ff ff ff ff ff 1a 28 32 3c

ARP requisição I -> A (42):
  ff ff ff ff ff ff 02 1a 1a 0a 14 1e 08 06 00 01 08 00 06 04 00 01
  02 1a 1a 0a 14 1e 1a 0a 14 1e 00 00 00 00 00 00 1a 28 32 3c

ARP resposta A -> I (42):
  02 1a 1a 0a 14 1e 02 1a 1a 28 32 3c 08 06 00 01 08 00 06 04 00 02
  02 1a 1a 28 32 3c 1a 28 32 3c 02 1a 1a 0a 14 1e 1a 0a 14 1e

kind 0 com dois quadros (requisição + resposta acima) (102):
  00 00
  00 00 00 00 2a 00 00 00 <ARP requisição, 42 bytes>
  00 00 00 00 2a 00 00 00 <ARP resposta, 42 bytes>

ICMP echo request I -> A, id 0x4242, seq 1, dados "spec-c-echo" (53):
  02 1a 1a 28 32 3c 02 1a 1a 0a 14 1e 08 00
  45 00 00 27 00 00 00 00 40 01 00 4b 1a 0a 14 1e 1a 28 32 3c
  08 00 af b7 42 42 00 01 73 70 65 63 2d 63 2d 65 63 68 6f

ICMP echo reply A -> I (53):
  02 1a 1a 0a 14 1e 02 1a 1a 28 32 3c 08 00
  45 00 00 27 00 00 00 00 40 01 00 4b 1a 28 32 3c 1a 0a 14 1e
  00 00 b7 b7 42 42 00 01 73 70 65 63 2d 63 2d 65 63 68 6f

UDP multicast 26.10.20.30:50000 -> 224.0.2.60:4445, dados "[MOTD]x[/MOTD]" (56):
  01 00 5e 00 02 3c 02 1a 1a 0a 14 1e 08 00
  45 00 00 2a 00 00 00 00 40 11 6a 5f 1a 0a 14 1e e0 00 02 3c
  c3 50 11 5d 00 16 f0 56 5b 4d 4f 54 44 5d 78 5b 2f 4d 4f 54 44 5d

UDP broadcast 26.10.20.30:50001 -> 26.255.255.255:50002, dados "hi" (44):
  ff ff ff ff ff ff 02 1a 1a 0a 14 1e 08 00
  45 00 00 1e 00 00 00 00 40 11 31 a9 1a 0a 14 1e 1a ff ff ff
  c3 51 c3 52 00 0a c7 a5 68 69
```

### A.7 Relay

Ticket de exemplo: 256 bytes de SHAKE-256("spec-c ticket").

```
hello, corpo (288), primeiros 40 bytes:
  00 00 00 04 01 00 01 df 00 00 00 01
  00 00 00 04 01 00 03 2b 00 00 00 02
  00 00 01 00 09 00 01 ca b6 c8 1b 48 0e 06 65 f8 ...
no fio: 00 00 01 20 ‖ corpo

pareado (corpo 12):          00 00 00 04 01 00 01 df 00 00 00 02
recusado, servidor próprio:  00 00 00 04 01 00 01 df 00 00 00 03
```
