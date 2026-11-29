# 02 — Protocolo de controle (mensagens dentro do canal cifrado)

Este documento descreve **o que trafega dentro do canal de controle já autenticado e cifrado**: a
codificação das mensagens, o catálogo de opcodes por propósito de sessão, as sequências do cliente,
o comportamento esperado do servidor de coordenação, os dados de identidade que o cliente precisa
persistir e exemplos em hex.

Fora de escopo, descrito no documento de criptografia: o marcador `03 00 00 00`, o RSession (RSA
PKCS#1 v1.5 com o propósito 3/4/5), o registro cifrado (AES-256-CBC com trailer MD4) e a troca SH
(estilo SRP) que autentica o RID e faz o rekey. Aqui, "mensagem" é sempre **o plaintext de um
registro cifrado**, já decifrado e verificado.

---

## 0. Convenções

* Inteiros multi-byte são **big-endian**, salvo indicação explícita ("LE").
* Hex é escrito na ordem de transmissão. `‖` é concatenação.
* `[x]*` = zero ou mais ocorrências; `[x]` = opcional.
* Termos:
  * **RID**: identificador u64 de um nó (dispositivo).
  * **VIP**: endereço IPv4 virtual do nó, em 26.0.0.0/8.
  * **NID**: identificador de rede, GUID de 16 bytes.
  * **CID**: identificador u64 de uma conexão peer-a-peer intermediada pelo servidor.
  * **Servidor**: servidor de coordenação (TCP 17301).
  * **Iniciador / aceitante**: o nó que pede a conexão a um peer / o nó que a recebe.
  * **Servidor próprio**: o servidor de coordenação compatível que vamos implementar. Os
    comportamentos descritos como "do servidor próprio" são **[E]**: um conjunto coerente, que os
    clientes compatíveis aceitam, mas não necessariamente idêntico ao serviço oficial.

### 0.1 Marcadores de confiabilidade

Cada fato importante leva um marcador:

| Marcador | Significado |
| --- | --- |
| **[P]** | Exigido pelo protocolo: formato ou comportamento usado contra o serviço oficial (ou visível no cliente oficial). Siga à risca. |
| **[I]** | Inferido: coerente com toda a evidência disponível, mas não confirmado contra o serviço oficial. |
| **[E]** | Não exigido pelo protocolo (escolha de implementação). Outro valor serve, desde que o formato seja mantido. Serve de default razoável. |
| **[?]** | Desconhecido. |

---

## 1. Transporte das mensagens de controle

| Item | Valor |
| --- | --- |
| Porta do servidor | TCP 17301 **[P]** |
| Enquadramento | Cada registro cifrado vai num quadro `u32 comprimento ‖ ciphertext`. Comprimento entre 1 e 4 194 304 (4 MiB). **[P]** (limite: **[E]**) |
| Mensagens por quadro | Exatamente uma mensagem de controle por registro cifrado e um registro por quadro. Não há concatenação de mensagens num registro. **[P]** |
| Tamanho do plaintext | 1 a 4 MiB. Mensagem vazia é inválida. **[E]** |
| Handshake | Quadros do handshake (antes do rekey) com até 65 536 bytes. **[E]** |
| Primeira mensagem após o rekey | Sempre o **Login** (op cliente 20), enviado pelo cliente. O servidor pode lê-lo com limite de 65 536 bytes. **[P]** (limite: **[E]**) |
| Identidade da sessão | O RID vem do SH hello, e o propósito (3, 4 ou 5) vem do RSession. O Login não repete nenhum dos dois. **[P]** |

Propósitos de sessão:

| Propósito | Nome neutro | Quem abre | Duração |
| --- | --- | --- | --- |
| 3 | Registro (provisionamento) | Cliente sem identidade | Curta: termina após receber a identidade |
| 4 | Sessão de attachment | Cliente com identidade, no seu servidor de origem | Longa: dura enquanto o cliente está online |
| 5 | Broker de conexão (coordenador) | Iniciador, no servidor do peer-alvo | Uma por conexão peer-a-peer tentada |

---

## 2. Codificação das mensagens

### 2.1 Registro TLV

Uma mensagem é uma sequência de registros TLV concatenados até o fim do buffer, sem contador nem
terminador. **[P]**

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 4 | `L`: comprimento do valor, u32 (não inclui o cabeçalho de 8 bytes) |
| 4 | 4 | `tag`: u32 |
| 8 | `L` | valor |

Um **contêiner** é um registro cujo valor é, ele mesmo, uma sequência de registros TLV no mesmo
formato. O aninhamento observado vai até 4 níveis (ex.: mensagem → 0x1316 → 0x1317 → campo). **[P]**

Regras de parsing de um nível. Os limites são **[E]**, e todo cliente compatível os aplica:

* Restarem de 1 a 7 bytes ao fim → cabeçalho truncado → mensagem inválida.
* `L` maior que os bytes restantes → corpo truncado → mensagem inválida.
* Buffer maior que 4 MiB, ou mais de 16 384 registros num único nível → inválida.
* Contêineres são decodificados sob demanda. Ao decodificar recursivamente para diagnóstico, limite a
  profundidade a 8.

### 2.2 Tipo do campo no byte alto da tag **[I]**

Todas as tags conhecidas seguem `tag = (tipo << 24) | id`, com `id` de 24 bits. O mesmo `id` aparece
com tipos diferentes para dados relacionados: 0x305 é o VIP (u32) e também o endereço companion
(16 bytes); 0x304 é o nome do nó (texto) e também o MAC do serviço de peer (6 bytes).

| Tipo (byte alto) | Significado | Codificação do valor |
| --- | --- | --- |
| 0x00 | Contêiner | Sequência de registros TLV |
| 0x01 | Inteiro de 32 bits | Exatamente 4 bytes, BE |
| 0x02 | Inteiro de 64 bits | Exatamente 8 bytes, BE |
| 0x03 | Texto | UTF-16BE seguido do terminador `00 01` (ver 2.4) |
| 0x09 | Bytes binários (endereço, MAC, ticket) | Bytes brutos de tamanho fixo por campo |
| 0x0a | Segredo ou blob (credencial, segredo de conexão, blob SH, verificador) | Bytes brutos |
| 0x0b | Booleano ou flag | 4 bytes BE, valores 0 ou 1 |
| 0x0d | GUID | Exatamente 16 bytes |
| 0x0e | Texto ASCII terminado em NUL | Bytes ASCII seguidos de `00` |

Decodifique cada campo pelo tipo que a tabela de tags (seção 3) define. O byte alto serve de
verificação cruzada.

### 2.3 Inteiros

Um campo u32 precisa ter exatamente 4 bytes, e um u64 exatamente 8. Outro tamanho torna a mensagem
inválida. **[P]** (a rejeição é **[E]**)

### 2.4 Texto (tipo 0x03)

* Unidades UTF-16 **big-endian**, seguidas da unidade **0x0001** (bytes `00 01`) como terminador.
  O terminador **não** é `00 00`. **[P]**
* O comprimento total é par e inclui o terminador. O texto vazio é só `00 01`. É aceito, por exemplo,
  como consulta vazia na busca. **[P]**
* Limites de decodificação: de 2 a 8 192 bytes, incluindo o terminador. **[E]**
* Limites de codificação dos campos do próprio cliente: até 512 bytes antes do terminador
  (256 unidades) e nenhum caractere de controle. **[E]** Nomes de nó e de rede: de 1 a 255 unidades
  UTF-16, sem caracteres de controle (C0, DEL, C1) e sem ser só espaços. O servidor aplica esse limite
  de 255. **[E]**
* Dois níveis de rigor na decodificação **[E]**, recomendados:
  * **Estrita**, para os campos próprios e técnicos (nome do próprio nó, IPs em texto, servidor de
    origem): UTF-16 válido, sem NUL e sem controle; caso contrário, a mensagem é inválida.
  * **Leniente**, para nomes escolhidos por terceiros (nomes de rede e de peers): surrogate órfão ou
    caractere de controle viram U+FFFD. Um nome malformado de um membro não pode invalidar o snapshot
    inteiro nem derrubar a sessão.
* IPs em texto: IPv4 em decimal com pontos (`192.0.2.1`); IPv6 na forma compacta do RFC 5952, sem
  zona (`%iface`). **[P]**

### 2.5 Texto ASCIIZ (tipo 0x0e)

Bytes ASCII seguidos de um único `00`. Único uso conhecido: os hosts UES no LoginComplete
(seção 7.2). **[P]**

### 2.6 Como o opcode é carregado

| Direção | Tag do opcode | Tipo |
| --- | --- | --- |
| Cliente → servidor | `0x0100031F` | u32 |
| Servidor → cliente | `0x01000320` | u32 |

* Tags diferentes por direção: os espaços de opcode são **separados**. O op cliente 4 (heartbeat) não
  tem relação com nenhum op servidor 4. **[P]**
* O opcode aparece **exatamente uma vez**, no nível externo da mensagem. Emita-o sempre como **primeiro
  registro**. **[P]** Os parsers conhecidos o localizam pela tag, não pela posição.
* Mensagem sem o registro de opcode, ou com dois, é inválida.

### 2.7 Singletons, listas, campos e opcodes desconhecidos

* **Singletons.** Todo campo descrito como singular que aparecer duas vezes no mesmo contêiner torna a
  mensagem inválida. Exceção documentada: os eventos 0x1318 e 0x131D admitem até dois RIDs
  (seção 7.6). **[E]**, mas os clientes compatíveis rejeitam.
* **Listas.** Uma lista é a repetição da mesma tag no mesmo contêiner, e a ordem é preservada
  (ex.: 0x1315, 0x1317, 0x127D).
* **Tags desconhecidas.** Ignore-as, inclusive dentro de contêineres conhecidos. Não é preciso descer
  em contêineres desconhecidos. **[E]**, necessário para tolerar extensões do serviço oficial.
* **Opcodes desconhecidos.** Os dois lados os ignoram em silêncio, exceto nos pontos de sequência
  estrita (registro e início do attachment, seção 9). **[E]**
* **Mensagem que não parseia** no nível externo: o servidor a ignora e mantém a sessão; o cliente
  trata como erro de sessão e reconecta. **[E]**
* **Ordem dos campos.** Os parsers conhecidos acessam os campos por tag, mas **emita na ordem desta
  especificação**: não se sabe se o serviço oficial depende da ordem. **[?]**
* **Validar antes de mutar.** Uma entrada malformada numa mensagem de atualização deve deixar o estado
  local intacto: valide a entrada inteira antes de aplicar qualquer campo dela. **[E]**, recomendado.

---

## 3. Dicionário de tags

Nomes neutros, criados para esta especificação. "Onde" lista os contêineres ou opcodes em que a tag
aparece.

### 3.1 Comuns e de sessão

| Tag | Tipo | Nome | Onde |
| --- | --- | --- | --- |
| 0x0100031F | u32 | Opcode do cliente | Nível externo (C→S) |
| 0x01000320 | u32 | Opcode do servidor | Nível externo (S→C) |
| 0x010003E0 | u32 | Perfil de login A (valor fixo 11) **[?]** | Login |
| 0x0000122F | cont | Identificação do nó | Login |
| 0x0100023B | u32 | Perfil de login B (valor fixo 31) **[?]** | 0x122F |
| 0x0100025A | u32 | Perfil de login C (valor fixo 0) **[?]** | 0x122F |
| 0x03000304 | texto | Nome do nó | 0x122F, 0x1233, 0x1317, 0x131E |
| 0x00001286 | cont | Versão do cliente | Login |
| 0x010001EC | u32 | Componente ou produto (valor fixo 8) **[?]** | 0x1286 |
| 0x030001ED | texto | Versão do cliente (`2.1.4951.1`) | 0x1286 |
| 0x00001331 | cont | Perfil do sistema operacional | Login (propósito 4) |
| 0x01000337 … 0x010003DC | u32/flag | Campos do perfil de SO (seção 6.2) | 0x1331 |
| 0x01000343 | u32 | Latência medida, em ms | Login (propósitos 4 e 5) |
| 0x0200030B | u64 | RID do peer-alvo | Login (propósito 5) |
| 0x01000377 | u32 | Opção de conexão (valor fixo 0) **[?]** | Login (propósito 5) |
| 0x0100025B | u32 | ID do servidor | LoginComplete (21) |
| 0x00001340 | cont | Lista de hosts UES | LoginComplete (21) |
| 0x0E00036C | asciiz | Host UES (IPv4 em texto) | 0x1340 |
| 0x010001D2 | u32 | Código de erro ou motivo | 0x131A (37), op 16 |
| 0x00001238 | cont | Redirecionamento | op 12 |
| 0x00001234 | cont | Endereço de servidor | 0x1238 |
| 0x030001C9 | texto | Endereço do servidor (IPv4) | 0x1234, 0x1317, 0x131E |

### 3.2 Identidade e registro

| Tag | Tipo | Nome | Onde |
| --- | --- | --- | --- |
| 0x00001233 | cont | Identidade emitida | Registered (8) |
| 0x020001E1 | u64 | RID | Vários |
| 0x01000305 | u32 | VIP | 0x1233, 0x1316, 0x1317, 0x131E |
| 0x09000305 | bytes(16) | Endereço companion (IPv6) | 0x1233, 0x1316 |
| 0x0A0001C8 | blob | Credencial do nó | 0x1233 |
| 0x0A0001C7 | blob | Credencial legada (opcional) **[?]** | 0x1233 |
| 0x030001E2 | texto | Servidor de origem (IPv4) | 0x1233 |

### 3.3 Redes e membros

| Tag | Tipo | Nome | Onde |
| --- | --- | --- | --- |
| 0x00001316 | cont | Snapshot de redes | op 38, 0x131A |
| 0x00001315 | cont | Entrada de rede | 0x1316, 0x131A (criação) |
| 0x0D000309 | GUID | NID | Vários |
| 0x03000306 | texto | Nome de rede (ou consulta de busca) | 0x1315, 0x1323, 0x1333, 0x131C, 0x1314, 0x1332 |
| 0x0100030A | u32 | Papel | 0x1315, 0x1318, 0x131E |
| 0x00001317 | cont | Peer (dados de um membro) | 0x1316 |
| 0x010003A0 | u32 | Estado de presença | 0x1317, 0x131E, 0x1366 |
| 0x00001318 | cont | Associação membro×rede / evento de papel | 0x1316, 0x131F |
| 0x0000131F | cont | Lista de mudanças | op 41, op 42 |
| 0x0000131E | cont | Upsert de membro / linha de aprovação | 0x131F |
| 0x00001323 | cont | Upsert de rede | 0x131F |
| 0x0000131D | cont | Membro removido | 0x131F |
| 0x0000132E | cont | Rede excluída | 0x131F |
| 0x00001366 | cont | Mudança de presença | 0x131F |
| 0x00001332 | cont | Consulta de redes públicas | op 43 |
| 0x00001334 | cont | Resultado da consulta | op 45 |
| 0x00001333 | cont | Rede pública listada | 0x1334 |
| 0x01000341 | u32 | Contagem de membros informada | 0x1333 |
| 0x02000340 | u64 | ID da requisição | 0x1332, 0x1334, 0x131C, 0x131A, 0x1319 |
| 0x0200030F | u64 | Cursor de paginação | 0x1332, 0x1334 |
| 0x0000131C | cont | Pedido ou passo de entrada em rede | op 39, op 40 |
| 0x0B00033F | flag | Pedido público (1) ou privado com senha (0) | 0x131C |
| 0x0A00030E | blob | Mensagem SH embutida | 0x131C |
| 0x010003BE | u32 | Sequência da entrada | 0x131C |
| 0x02000303 | u64 | Status da entrada (0 = prosseguir) | 0x131C (op 40) |
| 0x0100034A | u32 | Contexto (eco da sequência de gestão) | 0x1319, 0x131A, 0x131C (op 40, deve ser 0) |
| 0x0000131A | cont | Resposta de operação de rede | op 37 |
| 0x0100030C | u32 | Ação de rede | 0x1319, 0x131A |
| 0x00001319 | cont | Pedido de gestão | op 52 |
| 0x00001314 | cont | Descritor de criação | 0x1319 (ação 1) |
| 0x0B000308 | flag | Tipo de rede na criação (0 = privada com senha) | 0x1314 |
| 0x0A000307 | blob | Verificador da senha da rede | 0x1314 |

### 3.4 Broker de peers

| Tag | Tipo | Nome | Onde |
| --- | --- | --- | --- |
| 0x020001C1 | u64 | CID | ops 2, 3, 22, 28, 6, 7, 11, 23, 29 |
| 0x00001235 | cont | Oferta de conexão | op 11 |
| 0x0A0001CD | blob | Segredo compartilhado da conexão | 0x1235 |
| 0x00001230 | cont | Listeners TCP anunciados | op 2 |
| 0x00001236 | cont | Candidatos TCP encaminhados | op 6 |
| 0x0000127D | cont | Candidato (endpoint) | 0x1230, 0x1236, 0x127B, 0x127C |
| 0x030001C2 | texto | IP do candidato | 0x127D |
| 0x010001C3 | u32 | Porta do candidato | 0x127D |
| 0x0B000360 | flag | Marca do servidor no candidato **[?]** | 0x127D (op 6) |
| 0x0000127B | cont | Candidatos UDP locais | op 28 |
| 0x0000127C | cont | Candidatos UDP locais encaminhados | op 29 |
| 0x0100020A | u32 | Nonce UDP (1..65535) | 0x127B, 0x127C, 0x1231, 0x1237 |
| 0x00001231 | cont | Endpoint UDP mapeado anunciado | op 3 |
| 0x00001237 | cont | Endpoint UDP mapeado encaminhado | op 7 |
| 0x030001C4 | texto | IP mapeado | 0x1231, 0x1237 |
| 0x010001C5 | u32 | Porta mapeada | 0x1231, 0x1237 |
| 0x0B0001DC | flag | Flag de mapeamento A (enviar 0) **[?]** | 0x1231 |
| 0x0B0001DB | flag | Flag de mapeamento B (enviar 0) **[?]** | 0x1231 |
| 0x0000123F | cont | Oferta de relay | op 23 |
| 0x030001CB | texto | Host do relay (IPv4) | 0x123F |
| 0x010001CC | u32 | Porta do relay | 0x123F |
| 0x090001CA | bytes(256) | Ticket de relay | 0x123F, hello do relay |
| 0x010001DF | u32 | Tipo ou estado do hello de relay | Hello do relay (apêndice B) |
| 0x0100032B | u32 | Parâmetro do hello de relay (valor fixo 2) **[?]** | Hello do relay |

---

## 4. Catálogo de opcodes

### 4.1 Cliente → servidor (tag 0x0100031F)

| Op | Nome neutro | Propósitos | Resposta | Seção |
| --- | --- | --- | --- | --- |
| 2 | Pedido/anúncio de candidatos TCP | 4 (aceitante), 5 (iniciador) | op 6 ao outro lado | 8.4 |
| 3 | Anúncio de endpoint UDP mapeado | 4, 5 | op 7 ao outro lado | 8.4 |
| 4 | Heartbeat | 4 (5 tolerado) | op 17 (só no propósito 4) | 7.4 |
| 20 | Login | 3, 4, 5 | op 21 (+ demais) | 6 |
| 22 | Pedido de relay | 4, 5 | op 23 | 8.4 |
| 28 | Anúncio de candidatos UDP locais | 4, 5 | op 29 ao outro lado | 8.4 |
| 39 | Entrar em rede / passo SH da entrada | 4 | op 40 e/ou 37 (+ 42) | 7.9 |
| 43 | Buscar redes públicas | 4 | op 45 | 7.8 |
| 52 | Gestão de rede (criar, sair, expulsar, excluir, admin) | 4 | op 37 | 7.10, 7.11 |

### 4.2 Servidor → cliente (tag 0x01000320)

| Op | Nome | Propósitos | Seção |
| --- | --- | --- | --- |
| 6 | Candidatos TCP do outro lado | 4, 5 | 8.5 |
| 7 | Endpoint mapeado do outro lado | 4, 5 | 8.5 |
| 8 | **Registered**: identidade emitida | 3 | 6.4 |
| 9 | Mensagem de texto do servidor (formato desconhecido) | 4 (talvez 3) | 7.13 |
| 11 | **NewConnection**: oferta de conexão com segredo | 4 (aceitante), 5 (iniciador) | 8.3 |
| 12 | **Redirect**: use outro servidor | 3, 4 | 7.12 |
| 16 | Sessão encerrada/substituída | 3, 4, 5 | 7.5 |
| 17 | Resposta de heartbeat | 4 | 7.4 |
| 21 | **LoginComplete** | 3, 4, 5 | 7.2 |
| 23 | Oferta de relay (ticket) | 4, 5 | 8.5 |
| 29 | Candidatos UDP locais do outro lado | 4, 5 | 8.5 |
| 37 | Resposta de operação de rede | 4 | 7.9–7.11 |
| 38 | **Networks**: snapshot de redes e membros | 4 | 7.3 |
| 40 | Passo da entrada em rede (status + blob SH) | 4 | 7.9 |
| 41 | **NetworksChanges**: atualizações incrementais | 4 | 7.6 |
| 42 | **JoinApproved**: aprovação de entrada | 4 | 7.7 |
| 44 | Recusa (conexão peer) | 5 (talvez 4) | 8.3, 7.14 |
| 45 | **PublicNetworks**: resultado da busca | 4 | 7.8 |

Os nomes em negrito vêm de classes do binário oficial (ver 12.4) ou já são de uso corrente. A
correspondência entre nome e opcode é **[I]**.

---

## 5. Correlação: ID de requisição, sequência e contexto

| Campo | Tag | Tipo | Regra |
| --- | --- | --- | --- |
| ID da requisição | 0x02000340 | u64 ≠ 0 | Ecoado pelo servidor em 37, 40 (opcional) e 45. O cliente ignora respostas com ID diferente do pendente. **[P]** |
| Sequência | 0x010003BE | u32 ≠ 0 | Só na entrada em rede (39/40). Correlaciona as continuações SH, que não levam ID. **[P]** |
| Contexto | 0x0100034A | u32 ≠ 0 | Na gestão (52), o cliente envia a sua sequência neste campo e o servidor a ecoa em 37. Em 40, se presente, vale 0. **[P]** |

* Os clientes nativos alocam IDs pequenos e monotônicos por sessão. **[I]** Duas alocações
  compatíveis: um único contador para ID e sequência (1, 2, 3…, com volta de 2³²−1 para 1), ou o ID a
  partir de 101 e a sequência a partir de 1, separados. **[E]**
* O servidor trata ID e sequência como opacos: só ecoa e correlaciona. Ele guarda o estado de uma
  entrada privada **por sessão e por sequência**, então a sequência precisa ser única entre as entradas
  simultâneas da mesma sessão. **[E]**

---

## 6. Login (op cliente 20), comum aos três propósitos

### 6.1 O que o cliente prova e o que envia

* **Prova**, antes do Login, durante o SH: a posse da credencial associada ao RID anunciado no SH
  hello. A sessão fica vinculada a esse RID e ao propósito do RSession. **[P]**
  * Propósito 3: o RID é um **seletor de bootstrap** aleatório em [1, 1000], e a credencial é a senha
    fixa de bootstrap (ver documento de criptografia). **[P]**
  * Propósitos 4 e 5: o RID e a credencial persistidos (seção 11). **[P]**
* **Envia**, no Login: o nome do nó, um perfil fixo de cliente/versão, o perfil de SO (só no
  propósito 4), a latência medida (propósitos 4 e 5) e, no propósito 5, o RID do peer-alvo. O Login
  **não** leva credencial.

### 6.2 Layout

A ordem dos campos é a da tabela. **[P]**

| # | Tag | Tipo | Valor | Propósito |
| --- | --- | --- | --- | --- |
| 1 | 0x0100031F | u32 | 20 | todos |
| 2 | 0x010003E0 | u32 | 11 | todos |
| 3 | 0x0000122F | cont | { 0x0100023B = 31, 0x0100025A = 0, 0x03000304 = nome do nó } | todos |
| 4 | 0x00001286 | cont | { 0x010001EC = 8, 0x030001ED = `"2.1.4951.1"` } | todos |
| 5 | 0x00001331 | cont | perfil de SO (tabela abaixo) | **só 4** |
| 6 | 0x01000343 | u32 | latência em ms; **omitir se 0** | 4 e 5 (nunca 3) |
| 7 | 0x0200030B | u64 | RID do peer-alvo | **só 5** |
| 8 | 0x01000377 | u32 | 0 | **só 5** |

O propósito 3 omite os campos 5 e 6, e o propósito 5 omite o campo 5. Isso é coerente com o cliente
oficial. **[P]**

Perfil de SO (0x1331). São dez campos u32, nesta ordem, com os valores de uma instalação oficial
conhecida (Windows 10 build 19045, x64). Envie-os literalmente. **[P]** O servidor valida os valores?
**[?]**

| Tag | Valor | Interpretação provável **[I]** |
| --- | --- | --- |
| 0x01000337 | 10 | Versão principal do SO |
| 0x01000338 | 0 | Versão secundária do SO |
| 0x01000339 | 19045 | Build do SO |
| 0x0100033A | 0 | Service pack |
| 0x0B00033B | 0 | flag |
| 0x0B00039F | 1 | flag |
| 0x010003C8 | 0 | ? |
| 0x010003C9 | 34404 (0x8664) | Arquitetura da máquina (AMD64) |
| 0x0B00033C | 1 | flag (64 bits?) |
| 0x010003DC | 1 | ? |

Latência (0x01000343): durante o SH, meça os três intervalos "envio de uma mensagem SH do cliente →
recebimento da resposta do servidor" em nanossegundos. Arredonde cada um para milissegundos inteiros,
ao mais próximo, com empate para o par (12,5 ms → 12; 13,5 ms → 14). O valor é o **mínimo** dos três,
saturado no máximo de um u32. Não persista e não reaproveite entre tentativas. **[P]**

### 6.3 Validação no servidor **[E]**

* Opcode 20; contêiner 0x122F presente; nome do nó válido (1 a 255 unidades, sem controle, não
  vazio). Caso contrário, fecha a conexão sem resposta.
* Propósito 5 exige 0x0200030B.
* No propósito 4, se o nome difere do armazenado, o servidor renomeia o nó e anuncia o novo nome aos
  co-membros (seção 10.2). **[I]** para o serviço oficial.

### 6.4 Registro (propósito 3): Registered (op 8)

Sequência **[P]**:

1. Cliente: handshake com propósito 3, seletor aleatório ∈ [1, 1000], senha de bootstrap.
2. Cliente: Login, propósito 3.
3. Servidor: **LoginComplete (21) primeiro**, depois **Registered (8)**. A ordem 21 → 8 foi observada
   no serviço real. **[P]** Alternativa: em vez de 21, **Redirect (12)** (seção 7.12).
4. Cliente: grava a identidade (seção 11) e fecha a conexão. O servidor espera até cerca de 15 s pelo
   fechamento e então fecha. **[E]**

Layout do Registered:

| # | Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- | --- |
| 1 | 0x01000320 | u32 | 8 | |
| 2 | 0x00001233 | cont | Identidade emitida | |
| 2.1 | 0x020001E1 | u64 | RID | > 0. Servidor próprio: 53 bits aleatórios com o bit 40 ligado, sempre > 1000 e distinto dos seletores **[E]** |
| 2.2 | 0x01000305 | u32 | VIP | ≠ 0, ≠ 255.255.255.255, dentro de 26.0.0.0/8 **[P]**. Servidor próprio: 26.x.y.z com z ∉ {0, 255}, único **[E]** |
| 2.3 | 0x03000304 | texto | Nome do nó (eco) | Decodificação estrita |
| 2.4 | 0x09000305 | bytes(16) | Endereço companion | 16 bytes, não todos zero **[P]**. Servidor próprio: `fd fd` ‖ 10 × `00` ‖ VIP (4 bytes BE), ou seja, fdfd::/16 com o VIP nos 32 bits finais **[E]**; o formato exato do oficial é **[?]** |
| 2.5 | 0x0A0001C8 | blob | Credencial | 6 a 4 096 bytes **[P]**. Servidor próprio: 32 bytes aleatórios **[E]** |
| 2.6 | 0x030001E2 | texto | Servidor de origem | Literal IPv4 **[P]**. Servidor próprio: o IP público configurado ou o IP local em que o cliente conectou **[E]** |
| 2.7 | 0x0A0001C7 | blob | Credencial legada | Opcional, ≤ 4 096 bytes, uso desconhecido **[?]**. Guarde, se vier |

O servidor guarda só um sal e o verificador SH da credencial, nunca a credencial. **[E]** O cálculo
está no documento de criptografia; a identidade SH é o RID emitido.

Regras do cliente no registro **[E]**, fortemente recomendadas:

* **Nunca** reenvie automaticamente o Login de registro depois que ele pode ter chegado ao servidor.
  Se a resposta se perder, o servidor pode já ter criado o dispositivo. Grave um marcador de
  "registro pendente" **antes** de enviar o Login de propósito 3 e apague-o só ao gravar a identidade.
  Se o marcador existir na inicialização, não registre de novo sem ação do usuário.
* Falhas de transporte **antes** do envio do Login de registro (conexão, handshake) podem ser
  repetidas: até 3 tentativas por host, com esperas de 1 s e 2 s, num orçamento total de 90 s.
* Mensagens aceitas: a primeira resposta deve ser 21 ou 12. Depois de 21, espera-se 8. Ignore op 9.
  Qualquer outro opcode é erro.
* Redirect no registro: feche, reconecte ao novo host e refaça handshake e Login de propósito 3.
  Reutilizar o mesmo seletor é aceitável. No máximo 3 ou 4 hosts distintos, sem revisitar nenhum.
* Rate-limit do servidor próprio: op 16 com motivo 2 seguido de fechamento **[E]** (ver 7.5).

---

## 7. Sessão de attachment (propósito 4)

### 7.1 Abertura

1. Cliente: handshake com propósito 4 (RID e credencial persistidos) no **servidor de origem**
   (0x030001E2), porta 17301.
2. Cliente: Login, propósito 4.
3. Servidor: **LoginComplete (21)** como primeira mensagem **[P]**, depois zero ou mais **op 9 [I]**,
   depois **Networks (38)** com o VIP próprio **[P]**.
4. Cliente: a primeira mensagem tem de ser 21 (ou 12). Depois, aplique cada 38 recebido e tolere 9.
   A sessão fica **online** quando chega um 38 cujo 0x1316 traz o VIP próprio no nível direto.
   Orçamento: cerca de 20 s ou 8 a 64 mensagens; estourando, erro e reconexão. **[E]**

Ações do servidor próprio ao aceitar um attachment **[E]**:

1. Renomeia o nó, se o nome mudou.
2. Envia 21.
3. Se já existe uma sessão de attachment com o mesmo RID: envia **op 16 com motivo 1** à sessão
   antiga, fecha-a após esvaziar a fila (cerca de 200 ms) e cancela as conexões intermediadas em que
   ela era a aceitante.
4. Envia 38.
5. Marca o nó como online e anuncia aos co-membros online (41/0x131E com estado 1).
6. Ao fim da sessão, se ela ainda for a atual do RID: anuncia offline (41/0x1366 com estado 0).

### 7.2 LoginComplete (op 21)

O mesmo formato vale para os propósitos 3, 4 e 5.

| # | Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- | --- |
| 1 | 0x01000320 | u32 | 21 | |
| 2 | 0x0100025B | u32 | ID do servidor | ≠ 0. O iniciador o usa no preâmbulo de rendezvous TCP direto (apêndice C) **[P]**. Ausente → não tente TCP direto |
| 3 | 0x00001340 | cont | Hosts UES (opcional) | { 0x0E00036C* }. Cada valor tem de 2 a 16 bytes incluindo o NUL, é um IPv4 válido e não é 0.0.0.0, multicast, broadcast nem loopback. No máximo 32; remova duplicatas **[P]** (limites **[E]**) |

* A descoberta do endpoint mapeado (apêndice A) exige **dois hosts UES distintos**. Com menos, não
  envie op 3. **[P]**
* O servidor próprio só inclui 0x1340 quando tem dois ou mais hosts UES configurados. **[E]**
* O cliente guarda o ID do servidor e os hosts UES de cada sessão. São valores por sessão; não os
  persista.

### 7.3 Networks (op 38): snapshot

| Nível | Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 38 | |
| 0 | 0x00001316 | cont | Snapshot | Se ausente, a mensagem não muda nada |
| 1 | 0x01000305 | u32 | VIP próprio | Opcional em geral, presente no snapshot de login. ≠ 0, ≠ 255.255.255.255, em 26.0.0.0/8 **[I]** |
| 1 | 0x09000305 | bytes(16) | Endereço companion próprio | Obrigatório quando o VIP está presente; exatamente 16 bytes |
| 1 | 0x00001315 | cont* | Rede | Ver abaixo |
| 1 | 0x00001317 | cont* | Peer | Ver abaixo |
| 1 | 0x00001318 | cont* | Associação membro×rede | Ver abaixo |

Entrada de rede (0x1315), na ordem do servidor próprio:

| Tag | Tipo | Campo |
| --- | --- | --- |
| 0x0D000309 | GUID | NID (16 bytes, não todo zero) |
| 0x03000306 | texto | Nome da rede (decodificação leniente) |
| 0x0100030A | u32 | Papel **do próprio nó** nessa rede (opcional) |

Peer (0x1317):

| Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- |
| 0x020001E1 | u64 | RID | |
| 0x03000304 | texto | Nome do nó | Leniente |
| 0x01000305 | u32 | VIP | |
| 0x030001C9 | texto | Servidor do peer (IPv4) | Opcional. É o servidor ao qual o iniciador abre o propósito 5 para alcançar esse peer **[P]**. Sem ele, o peer não é discável |
| 0x010003A0 | u32 | Estado de presença | Opcional. Se ausente, mantenha o estado já conhecido ou use 0 |

Associação (0x1318) no snapshot:

| Tag | Tipo | Campo |
| --- | --- | --- |
| 0x020001E1 | u64 | RID do membro |
| 0x0D000309 | GUID | NID |
| 0x0100030A | u32 | Papel do membro nessa rede (opcional) |

Ordem de emissão do servidor próprio **[E]**: VIP, endereço, todas as 0x1315, todas as 0x1317 (uma
por peer distinto), todas as 0x1318. O próprio nó fica **fora** de 0x1317 e 0x1318; o papel próprio
vai em 0x1315.

Processamento no cliente **[E]**, necessário para o resultado correto:

1. VIP presente: valide-o e adote VIP e endereço como atuais. Pode atualizar a identidade persistida.
2. Primeira passada: cada 0x1315 cria ou atualiza a rede e registra o papel próprio, se presente.
   Cada 0x1317 cria ou atualiza o peer (nome, VIP, servidor, estado), preservando o conjunto de redes
   já conhecido.
3. Segunda passada: cada 0x1318 grava `papel[NID][RID]` (se presente) e, se o peer é conhecido,
   adiciona o NID ao seu conjunto de redes.
4. Um 38 recebido no meio da sessão é **mesclado** ao estado, não o substitui. Os clientes compatíveis
   fazem assim. Se o serviço oficial manda 38 no meio da sessão é **[?]**.

Valores:

| Campo | Valores |
| --- | --- |
| Papel (0x0100030A) | 0 = pendente de aprovação **[P]**; 1 = membro **[I]**; 2 = administrador **[I]**; outros **[?]**, tratar como membro |
| Presença (0x010003A0) | 0 = offline; 1 = online; 5 = online, variante de significado desconhecido **[?]**. Só 1 e 5 são discáveis **[I]** |

Elegibilidade para discar um peer P (política do cliente) **[E]**, coerente com a do servidor: P ≠
próprio nó; P tem servidor (0x030001C9); estado ∈ {1, 5}; e existe um NID em que o papel próprio não
é 0 (ou é desconhecido), o papel de P não é 0 e a rede está entre as selecionadas pelo usuário.

### 7.4 Heartbeat (op cliente 4 → op servidor 17)

| Direção | Layout |
| --- | --- |
| C → S | `0x0100031F = 4`, sem outros campos |
| S → C | `0x01000320 = 17`, sem outros campos. Confirmado no serviço real **[P]** |

* Intervalo: **10 s** **[E]** (os clientes compatíveis usam 10 s; a tolerância do oficial é **[?]**).
  O primeiro heartbeat sai assim que a sessão fica online. Dê prioridade ao heartbeat sobre os outros
  envios.
* O cliente não precisa correlacionar os 17. Os clientes compatíveis não derrubam a sessão por falta
  de 17 e detectam a queda pelo TCP. Recomendado: considerar a sessão morta se nada chegar por 60 s.
  **[E]**
* O servidor próprio encerra o attachment depois de **120 s sem receber nada**. **[E]**
* Na sessão de propósito 5, o servidor próprio aceita op 4 em silêncio (sem 17) e encerra após 30 min
  ociosa. Os clientes compatíveis não mandam heartbeat nela. **[E]**

### 7.5 Sessão encerrada ou substituída (op 16)

| Tag | Tipo | Campo |
| --- | --- | --- |
| 0x01000320 | u32 | 16 |
| 0x010001D2 | u32 | Motivo (opcional) |

| Motivo | Significado | Fonte |
| --- | --- | --- |
| 1 | A mesma identidade fez login em outra conexão; esta foi substituída | **[I]** (servidor próprio e comportamento observado) |
| 2 | Registro recusado por limite de taxa | **[E]** (só servidor próprio) |
| outros | Desconhecidos | **[?]** |

Cliente: encerre a sessão (e, no propósito 5, a tentativa de conexão). Com **motivo 1, não reconecte
automaticamente**, ou duas instâncias se derrubam em ciclo; exija ação do usuário ou use espera longa.
Com outros motivos, reconecte com backoff. **[E]**

### 7.6 NetworksChanges (op 41)

Raiz: `0x01000320 = 41`, `0x0000131F` { entradas }. Tipos de entrada:

**(a) 0x131E: upsert de membro ou mudança de papel**

| Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- |
| 0x0D000309 | GUID | NID | Obrigatório |
| 0x0100030A | u32 | Papel do membro nessa rede | Opcional |
| 0x020001E1 | u64 | RID do membro | Obrigatório |
| 0x03000304 | texto | Nome | Obrigatório **se** o VIP estiver presente |
| 0x01000305 | u32 | VIP | Opcional. **Presente = upsert completo do peer** |
| 0x030001C9 | texto | Servidor do peer | Opcional |
| 0x010003A0 | u32 | Presença | Opcional |

Ordem de emissão do servidor próprio: NID, papel, RID, nome, VIP, servidor, estado.

* VIP **ausente**: só aplica o papel, se presente.
* VIP **presente**: valide todos os campos primeiro, depois aplique o papel. Peer já conhecido:
  atualize nome e VIP; servidor só se veio; estado só se veio; acrescente o NID. Peer novo: crie-o com
  o NID e com estado = o explícito, ou 1 se veio servidor, ou 0. Um membro novo anunciado com servidor
  conta como online. **[I]**

**(b) 0x1323: upsert de rede.** O corpo é igual ao de 0x1315 (NID, nome, papel próprio opcional).
Cria ou atualiza a rede. O servidor próprio não envia. A semântica exata é **[I]**.

**(c) 0x1318: evento de papel**

| Tag | Tipo | Campo |
| --- | --- | --- |
| 0x020001E1 | u64 | RID do **alvo** (1ª ocorrência) |
| 0x020001E1 | u64 | RID do **autor** (2ª ocorrência, opcional) |
| 0x0D000309 | GUID | NID |
| 0x0100030A | u32 | Novo papel (opcional) |

Mais de dois RIDs torna a entrada inválida. Aplicação: `papel[NID][alvo] = novo papel`.

**(d) 0x131D: membro removido.** RID do alvo; RID do autor, opcional (presente na expulsão, ausente na
saída voluntária); NID. Se o alvo é o **próprio nó**, remova a rede inteira do estado local (o nó foi
expulso). Senão, remova o papel do alvo e o NID do conjunto do peer, e descarte o peer se o conjunto
ficar vazio.

**(e) 0x132E: rede excluída.** Só o NID. Remova a rede, os papéis dela e o NID de todos os peers,
descartando os que ficarem sem redes.

**(f) 0x1366: mudança de presença.** RID (u64) e estado (u32). Se o peer é conhecido, atualize o
estado; senão, ignore.

Ordem de aplicação **[E]**: aplique na ordem de aparição. Um cliente compatível agrupa por tipo, na
ordem (a), (b), (c), (d), (e), (f); como o servidor próprio nunca mistura tipos que conflitem numa
mesma mensagem, as duas formas dão o mesmo resultado. Uma entrada malformada invalida a mensagem sem
aplicar mudança parcial.

Quando o servidor próprio envia 41 **[E]**. É o comportamento de que os clientes dependem:

| Evento | Destinatários | Conteúdo |
| --- | --- | --- |
| Membro fica online ou muda de nome | Cada co-membro online | Um 41 com um 0x131E (completo, estado 1, papel do membro) por rede compartilhada |
| Membro fica offline | Co-membros online | 0x1366 { RID, estado 0 } |
| Novo membro entra na rede | Membros online da rede, exceto quem entrou | 0x131E { NID, papel, peer completo } |
| Saída voluntária | Membros online restantes | 0x131D { RID de quem saiu, NID } |
| Expulsão | Membros online, exceto o autor, **incluindo o expulso** (enviado antes da remoção) | 0x131D { alvo, autor, NID } |
| Conceder ou revogar admin | Membros online, exceto o autor (inclui o alvo) | 0x1318 { alvo, autor, NID, novo papel } |
| Exclusão da rede | Membros online, exceto o autor | 0x132E { NID } |

### 7.7 JoinApproved (op 42)

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 42 |
| 0 | 0x0000131F | cont | Lista |
| 1 | 0x0000131E | cont* | { 0x0D000309 NID, 0x020001E1 RID, 0x0100030A papel } |

* Enviado ao nó que entrou, **depois do 37**, quando a entrada é aprovada. Uma entrada aprovada só
  está concluída e utilizável depois do 42 com o NID da rede; o 37 sozinho não libera uma rede
  privada (observado no serviço real). **[P]**
* Conteúdo no servidor próprio: uma linha por membro **não pendente** da rede aprovada, incluindo o
  próprio nó **[E]**. As linhas não incluem necessariamente o RID próprio no serviço oficial, então use
  o **NID** como sinal de aprovação **[P]**. Aplique também as linhas como atualizações de papel (como
  um 0x131E sem VIP).
* A ordem entre 37 e 42 pode variar: guarde os NIDs aprovados que chegarem antes do 37.
* Papel 0 (pendente): o servidor não envia 42 no ato. Quando um admin aprova depois, o nó recebe a
  mudança de papel (0x1318 com papel ≥ 1). Se o oficial também envia 42 nesse momento é **[?]**.

### 7.8 Busca de redes públicas (op 43 → op 45)

Requisição:

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x0100031F | u32 | 43 |
| 0 | 0x00001332 | cont | Consulta |
| 1 | 0x02000340 | u64 | ID da requisição (≠ 0) |
| 1 | 0x0200030F | u64 | Cursor (0 = primeira página) |
| 1 | 0x03000306 | texto | Texto buscado (vazio = `00 01`, lista tudo) |

Resposta:

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 45 |
| 0 | 0x00001334 | cont | Resultado |
| 1 | 0x02000340 | u64 | ID (eco) |
| 1 | 0x0200030F | u64 | Próximo cursor (**0 = não há mais páginas**) |
| 1 | 0x00001333 | cont* | { 0x03000306 nome (leniente), 0x01000341 contagem de membros u32 } |

* O cursor é **opaco** para o cliente: para a página seguinte, reenvie o valor recebido com o mesmo
  texto. **[P]** Ignore um 45 cujo ID não seja o pendente (resposta atrasada).
* Timeout da busca: 20 s. Expirar a busca **não** exige reconectar. **[E]**
* **Capacidade:** não se conhece campo de capacidade máxima no 45 **[?]**. A contagem 0x01000341 é a
  ocupação informada. Uma rede cheia aparece como erro 20 na entrada (servidor próprio, **[E]**).
* Servidor próprio **[E]**: o cursor é um deslocamento, com teto de 2³¹; páginas de 100; casa
  substring sem diferenciar maiúsculas; ordena por nome; a contagem inclui membros pendentes; em erro
  interno, lista vazia com cursor 0. Próximo cursor = cursor + itens da página, quando há mais.

### 7.9 Entrada em rede (op 39 → [op 40 …] → op 37 [+ op 42])

#### 7.9.1 Primeiro pedido (op 39)

| Nível | Tag | Tipo | Campo | Notas |
| --- | --- | --- | --- | --- |
| 0 | 0x0100031F | u32 | 39 | |
| 0 | 0x0000131C | cont | Pedido | |
| 1 | 0x03000306 | texto | Nome exato da rede | 1 a 255 unidades |
| 1 | 0x0B00033F | flag | 1 = pública (sem senha); 0 = privada (com senha) | |
| 1 | 0x0A00030E | blob | SH hello (estado 1) | **Só na privada** |
| 1 | 0x02000340 | u64 | ID da requisição | |
| 1 | 0x010003BE | u32 | Sequência (≠ 0) | |

#### 7.9.2 Continuação SH (op 39, só privada)

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x0100031F | u32 | 39 |
| 0 | 0x0000131C | cont | Passo |
| 1 | 0x0A00030E | blob | Próxima mensagem SH do cliente |
| 1 | 0x010003BE | u32 | Sequência (a mesma do primeiro pedido) |

A continuação **não** leva nome, flag nem ID. O servidor a reconhece pela ausência do nome e a
correlaciona pela sequência. **[P]**

#### 7.9.3 Passo do servidor (op 40)

| Nível | Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 40 | |
| 0 | 0x0000131C | cont | Passo | |
| 1 | 0x02000303 | u64 | Status | 0 = prosseguir; ≠ 0 = entrada recusada |
| 1 | 0x02000340 | u64 | ID | **Pode faltar** no serviço oficial **[P]**. Se presente e diferente, ignore a mensagem |
| 1 | 0x010003BE | u32 | Sequência | Idem |
| 1 | 0x0A00030E | blob | Mensagem SH do servidor | Ausente quando o status ≠ 0 |
| 1 | 0x0100034A | u32 | Contexto | Se presente, tem de ser 0; senão, erro |

Interpretação no cliente, em ordem:

1. Status ≠ 0 → a entrada foi recusada. As causas possíveis são nome inexistente, senha ausente ou
   tipo de rede incompatível. Os valores do servidor próprio estão na seção 12.3; os do oficial são
   **[?]**, então trate qualquer ≠ 0 como recusa.
2. Status 0, mas o pedido foi público (sem estado SH local) → falha: a rede exige senha.
3. Blob igual a `10 00 00 04 00 00 00 00` (registro SH de índice com estado 0) → **senha errada**.
   **[P]**
4. Senão, alimente a máquina SH do cliente (mesmo formato de mensagens do documento de criptografia):

| Estado do cliente | Blob esperado do servidor | Resposta do cliente (continuação 39) |
| --- | --- | --- |
| Hello enviado | Índice 2 (primo, gerador, sal) | Índice 3 (valor público A) |
| A enviado | Índice 4 (valor público B) | Índice 5 (prova M1) |
| M1 enviado | Índice 6 (prova do servidor M2) | Nenhuma: verifique M2 e marque "servidor provado" |

Parâmetros SH específicos de rede **[P]**:

* **Identidade da rede** (u64): CRC-64 sobre os bytes **UTF-16LE** do nome exato. Polinômio
  0x42F0E1EBA9EA3693; valor inicial 0xFFFFFFFFFFFFFFFF; processamento MSB-first, sem reflexão de
  entrada nem de saída; XOR final 0xFFFFFFFFFFFFFFFF (parâmetros do CRC-64/WE). Valor de verificação
  sobre os bytes ASCII `123456789`: 0x62EC59E3F1A4F00A. Exemplo: o nome `Oficina` resulta em
  0x3AD4EFCCEDF91C16.
* O SH hello leva a identidade da rede como **8 bytes LE**, no lugar do RID, no registro de
  identidade (`16 1C F9 ED CC EF D4 3A` para `Oficina`).
* Os bytes de identidade usados nos hashes seguem a mesma transformação do bootstrap (documento de
  criptografia): u64 em LE, com os dois bytes de cada palavra de 16 bits trocados.
  `Oficina` → `1C 16 ED F9 EF CC 3A D4`.
* **Senha**: bytes **UTF-8** da senha seguidos de um `00`. Restrições de UI: 6 a 256 unidades UTF-16,
  sem caracteres de controle **[E]**. O SH exige mais de 5 bytes.
* Grupo (N, g = 5) igual ao do bootstrap. O sal tem 32 bytes e vem do verificador gravado na criação.

#### 7.9.4 Resposta final (op 37, ação 2)

| Nível | Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 37 | |
| 0 | 0x0000131A | cont | Resposta | |
| 1 | 0x0100030C | u32 | Ação = 2 | Ação diferente da esperada → erro |
| 1 | 0x02000340 | u64 | ID | Diferente → ignore a mensagem |
| 1 | 0x010001D2 | u32 | Erro (opcional) | Presente → falha (seção 12.2) |
| 1 | 0x00001316 | cont | Snapshot da rede | Presente no sucesso: { 0x1315 da rede com o papel próprio, 0x1317*, 0x1318* } |

* A resposta da entrada **não** leva contexto (0x0100034A); não o exija. **[P]**
* Rede privada: só aceite o 37 de sucesso **depois** de verificar a prova do servidor (índice 6);
  antes disso, é erro. **[P]**
* O 0x1316 tem de conter a rede pedida (mesmo nome) **exatamente uma vez**. Mescle-o ao estado
  (seção 7.3).
* Papel próprio = 0 → a operação termina como **pendente de aprovação**.
* Papel próprio ≥ 1 → espere o **42** com esse NID, que pode já ter chegado. Então a entrada termina
  com sucesso. **[P]**

#### 7.9.5 Cenários de rede privada

| Cenário | Mensagens (servidor próprio; o oficial difere só nos códigos **[?]**) |
| --- | --- |
| Senha correta | C 39(nome, flag 0, hello) → S 40(status 0, índice 2) → C 39(índice 3) → S 40(índice 4) → C 39(índice 5) → S 40(índice 6) → S 37(snapshot) → S 42 (se papel ≠ 0) |
| Senha errada | … → C 39(índice 5) → S 40(status 0, blob de falha `10000004 00000000`). Nenhum 37 |
| Sem senha (pedido público para rede privada) | C 39(nome, flag 1) → S 40(status ≠ 0; servidor próprio: 2) |
| Pedido privado sem hello | S 40(status 4, servidor próprio) |
| Pedido privado para rede pública | S 40(status 3, servidor próprio) |
| Rede privada inexistente | S 40(status 1, servidor próprio) |
| Rede pública inexistente | S 37(ação 2, erro 2) ou criação automática (configurável, servidor próprio) |

#### 7.9.6 Timeouts e concorrência **[E]**

* Timeout da operação: de 20 a 35 s. Expirar uma operação **mutante** (entrar, criar, sair, excluir,
  administrar) deixa o resultado incerto no servidor: **feche a sessão e reconecte** para recarregar o
  snapshot. Não deduza sucesso.
* Como os 40 do oficial podem vir sem ID nem sequência, mantenha **no máximo uma entrada privada em
  andamento**. Se um 40 servir a mais de uma operação pendente, reconecte.
* Entradas públicas podem se sobrepor (um cliente compatível as espaça em pelo menos 50 ms, com até
  128 simultâneas). As outras operações de rede são serializadas.

### 7.10 Criação de rede (op 52, ação 1)

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x0100031F | u32 | 52 |
| 0 | 0x00001319 | cont | Pedido de gestão |
| 1 | 0x0100030C | u32 | Ação = 1 |
| 1 | 0x02000340 | u64 | ID da requisição |
| 1 | 0x0100034A | u32 | Contexto = sequência (≠ 0) |
| 1 | 0x00001314 | cont | Descritor |
| 2 | 0x0B000308 | flag | Tipo: 0 = privada com senha |
| 2 | 0x03000306 | texto | Nome |
| 2 | 0x0A000307 | blob | Verificador |

Verificador (0x0A000307) **[P]**:

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 4 | u32 **LE** = 32 (tamanho do sal) |
| 4 | 32 | Sal aleatório |
| 36 | ≤ 192 | `v`, big-endian sem zeros à esquerda |

Com `I` = bytes de identidade da rede (7.9.3) e `P` = senha UTF-8 ‖ `00`:
`x = SHA1(sal ‖ SHA1(I ‖ ":" ‖ P))` como inteiro BE, e `v = g^x mod N`, com g = 5 e N o primo do
grupo. O servidor valida que o tamanho fica entre 37 e 228 bytes, que o prefixo é 32 e que 0 < v < N.
**[E]**

Resposta 37: 0x131A { ação 1, ID, contexto (eco), [erro] | 0x1315 { NID, nome, papel } }. O cliente
confere o contexto e o nome e mescla a rede ao estado. A criação não gera 42 nem 41.

Servidor próprio **[E]**: nome inválido → erro 7; nome já existe → 6; tipo ≠ 0 (pública) só se
habilitado na configuração, senão 5, e o criador recebe papel 1; privada → criador com papel 2.
Clientes podem criar redes públicas no oficial? **[?]**

### 7.11 Gestão de rede (op 52, ações 3, 4, 7, 8, 9)

Pedido:

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x0100031F | u32 | 52 |
| 0 | 0x00001319 | cont | Pedido |
| 1 | 0x0100030C | u32 | Ação |
| 1 | 0x02000340 | u64 | ID |
| 1 | 0x0100034A | u32 | Contexto (= sequência) |
| 1 | 0x0D000309 | GUID | NID |
| 1 | 0x020001E1 | u64 | RID do alvo (**só nas ações 4, 8 e 9**) |

Ações (0x0100030C):

| Ação | Operação | Alvo |
| --- | --- | --- |
| 1 | Criar | — |
| 2 | Entrar (só aparece em respostas 37) | — |
| 3 | Sair | — |
| 4 | Expulsar membro | RID |
| 7 | Excluir rede | — |
| 8 | Conceder admin | RID |
| 9 | Revogar admin | RID |
| 5, 6, outras | Desconhecidas **[?]** | |

Resposta 37: 0x131A { 0x0100030C ação, 0x02000340 ID, 0x0100034A contexto, [0x0D000309 NID],
[0x020001E1 RID do alvo], [0x010001D2 erro] }.

* No sucesso, sair e excluir trazem o NID; 4, 8 e 9 trazem NID e RID. Nas respostas de erro, o
  servidor próprio inclui NID e RID sempre que os conhece. **[E]**
* Verificação no cliente, em ordem: ID igual (senão ignore); ação igual (senão erro); contexto igual
  (senão erro); erro presente → falha; NID igual; RID igual nas ações 4, 8 e 9.
* Atualização local no sucesso: sair ou excluir → remova a rede; expulsar → remova o membro da rede;
  conceder → papel 2; revogar → papel 1.
* **O servidor próprio ignora em silêncio** um pedido 52 sem ação, ID ou contexto: não há resposta e o
  cliente expira. **[E]** Mande sempre os três.

Regras do servidor próprio **[E]**, avaliadas na ordem:

1. Ação 1 → criação (7.10).
2. NID ausente ou com tamanho ≠ 16 → erro 7 (sem NID na resposta).
3. Rede inexistente → 2. Solicitante não é membro → 3.
4. **Sair (3):** se a rede é privada, o solicitante é o único admin e há outros membros → **19**.
   Senão, remove o solicitante. Se a rede privada ficou vazia, exclui a rede; senão, notifica (7.6).
   Em rede pública, sempre pode sair, e a rede nunca é excluída por esvaziar.
5. **Excluir (7):** rede pública ou solicitante sem papel 2 → **5**. Senão, exclui e notifica com
   0x132E.
6. **Expulsar, conceder, revogar (4, 8, 9):** sem RID do alvo → 7; rede pública ou solicitante sem
   papel 2 → **5**; alvo não é membro → 3. Expulsar a si mesmo → 7. Revogar o **único** admin → **19**.
   Conceder → papel 2; revogar → papel 1.
7. Ação desconhecida → 7.

**Aprovar membro pendente:** no servidor próprio, revogar admin (9) de um membro com papel 0 o leva ao
papel 1, ou seja, o aprova; conceder (8) o leva a 2 **[E]**. O mecanismo de aprovação do oficial é
**[?]**: o binário oficial tem `ROLClient_ManageNetwork2` e `CRosProtocol_SRP_ManageNetwork`, o que
sugere ações adicionais.

### 7.12 Redirect (op 12)

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 12 |
| 0 | 0x00001238 | cont | Redirecionamento |
| 1 | 0x00001234 | cont | Endereço |
| 2 | 0x030001C9 | texto | Host IPv4 literal do novo servidor |

* Podem existir outros campos. **[?]**
* Onde aparece: como primeira resposta ao Login de registro, no lugar do 21 **[I]**; possivelmente
  também no attachment **[I]**. O binário oficial tem `CRosPktRedirect`, `CMsgRedirect`,
  `CMsgRedirectedToHome` e `CRosPktCancelRedirect`, o que sugere um conceito de "redirecionar para o
  servidor de origem" e um cancelamento. **[I]**
* Tratamento no cliente **[E]**:
  * Só vale dentro do canal autenticado. Aceite apenas um IPv4 literal (sem DNS).
  * Feche a sessão, conecte em `host:17301` e refaça handshake e Login com a mesma identidade.
  * Proteja contra laços: não revisite hosts e faça no máximo 4 redirecionamentos por ciclo de
    conexão. Estourando, pare com erro, sem backoff infinito.
  * No attachment: depois de ficar online no host redirecionado, persista-o como novo servidor de
    origem.
  * Pode chegar a qualquer momento: verifique o opcode 12 antes de processar qualquer outra mensagem.
* O servidor próprio nunca envia, porque um servidor único não tem para onde redirecionar. **[E]**

### 7.13 Mensagem do servidor (op 9)

O formato é desconhecido. **[?]** Aparece entre o 21 e o 38 na abertura do attachment **[I]** e pode
aparecer depois. Cliente: ignore (pode registrar o tamanho para diagnóstico). Servidor: não precisa
enviar.

### 7.14 Recusa (op 44) no attachment

Pode chegar ao aceitante logo depois de ele enviar op 22 (pedido de relay do lado aceitante). A
resposta do oficial a esse pedido nunca foi medida. **[?]** Cliente **[E]**: registre e ignore; se
chegar até 5 s depois de um op 22 do aceitante, pare de enviar op 22 como aceitante pelo resto do
processo. O mesmo vale para um op 16 nessa janela.

---

## 8. Broker de peers (propósito 5) e lado aceitante

### 8.1 Visão geral

* O **iniciador** abre uma sessão de **propósito 5** no **servidor do peer** (0x030001C9 do roster),
  na porta 17301, com o próprio RID e credencial. Todas as mensagens do iniciador vão por essa sessão.
  **[P]**
* O **aceitante** recebe a oferta e troca as mensagens de broker **pela sua sessão de attachment**
  (propósito 4) já existente. **[P]**
* Toda mensagem de broker leva o **CID** (0x020001C1) logo depois do opcode. **[P]**

### 8.2 Login do iniciador

É o Login de propósito 5 (seção 6.2): sem 0x1331, com a latência se > 0, 0x0200030B = RID do alvo e
0x01000377 = 0.

### 8.3 Aceite, recusa e NewConnection

| Situação | Servidor envia |
| --- | --- |
| Alvo offline, alvo = próprio solicitante, ou os dois não compartilham uma rede em que **ambos** têm papel ≠ 0 | Ao iniciador: **op 44** { 0x020001E1 RID do alvo }, e fecha a sessão. Sem 21 antes **[E]** |
| Aceito | Ao iniciador: **21** (ID do servidor, hosts UES), depois **11**. Ao aceitante, na sessão de attachment: **11** |

NewConnection (op 11):

| Nível | Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 11 | |
| 0 | 0x020001C1 | u64 | CID | ≠ 0. Servidor próprio: aleatório, único entre as conexões ativas **[E]** |
| 0 | 0x00001235 | cont | Oferta | |
| 1 | 0x020001E1 | u64 | RID **do outro lado** | Ao iniciador: o alvo. Ao aceitante: o iniciador |
| 1 | 0x0A0001CD | blob | Segredo compartilhado | De 6 a 1 024 bytes, **igual nos dois lados**. Servidor próprio: 32 bytes aleatórios **[E]** |

* O segredo é a senha SH do canal peer-a-peer (documento do plano de dados). O iniciador faz o papel
  de cliente SH com a identidade = **RID do aceitante**; o aceitante faz o papel de servidor SH com o
  próprio RID. **[P]**
* Iniciador: o RID em 0x1235 tem de ser o alvo pedido; um segundo 11 na mesma sessão é erro.
* Aceitante:
  * Aceite só se o RID é um peer elegível do roster (7.3); senão, ignore a oferta.
  * Remova duplicatas por CID e por RID.
  * Uma oferta pendente expira em 30 a 40 s, com no máximo 64 pendentes.
  * Guarde até 8 mensagens 6, 7, 23 e 29 com esse CID que chegarem antes de a aceitação começar.
  * Todos esses itens são **[E]**.
* Discagem simultânea (cada lado inicia contra o outro): o nó de **RID maior** cancela a própria
  tentativa e aceita a oferta recebida. **[E]**

### 8.4 Mensagens cliente → servidor

**Op 2: TCP**

| Forma | Quem usa | Layout |
| --- | --- | --- |
| Pedido simples | Iniciador | `0x0100031F = 2`, `0x020001C1 CID`. Significa "quero os candidatos TCP do outro lado"; o iniciador não anuncia listeners **[P]** |
| Anúncio | Aceitante | Acima ‖ `0x00001230` { `0x0000127D` { 0x030001C2 IP (texto), 0x010001C3 porta u32 } × 1..32 } |

**Op 28: candidatos UDP locais**

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x0100031F | u32 | 28 |
| 0 | 0x020001C1 | u64 | CID |
| 0 | 0x0000127B | cont | Candidatos |
| 1 | 0x0000127D | cont* | { IP, porta } × 1..32 |
| 1 | 0x0100020A | u32 | Nonce (1..65535). **Só o aceitante envia.** O iniciador omite o campo; nunca envie 0 **[P]** |

**Op 3: endpoint UDP mapeado** (obtido via UES, apêndice A)

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x0100031F | u32 | 3 |
| 0 | 0x020001C1 | u64 | CID |
| 0 | 0x00001231 | cont | Endpoint |
| 1 | 0x030001C4 | texto | IPv4 mapeado |
| 1 | 0x010001C5 | u32 | Porta mapeada |
| 1 | 0x0B0001DC | flag | 0 **[?]** |
| 1 | 0x0B0001DB | flag | 0 **[?]** |
| 1 | 0x0100020A | u32 | Nonce. **Só o aceitante**, com o mesmo nonce do op 28 |

**Op 22: pedido de relay.** `0x0100031F = 22`, `0x020001C1 CID`.

Quem envia o quê e quando:

| Mensagem | Iniciador (sessão 5) | Aceitante (sessão 4) |
| --- | --- | --- |
| op 2 | Pedido simples, logo após o 11 (exceto em modo só-relay) | Anúncio dos listeners TCP, ao iniciar a aceitação |
| op 28 | Candidatos locais, sem nonce, logo após o 11 | Candidatos locais **com nonce**, ao iniciar a aceitação |
| op 3 | Endpoint mapeado, sem nonce, quando o UES responder | Endpoint mapeado **com nonce**, quando o UES responder |
| op 22 | Logo após o 11 | Depois de 2 s de preferência por caminho direto (300 ms em modo só-relay) **[E]** |

Candidatos locais **[E]**: os endereços da interface que roteia até o servidor (o IP local do socket
de controle e os outros IPs dessa interface). Exclua não especificados, multicast, loopback e IPv6
link-local. No máximo 32, ordenados e sem duplicatas, todos com a porta do socket que será usado.

### 8.5 Mensagens servidor → cliente

**Op 6: candidatos TCP do outro lado**

| Nível | Tag | Tipo | Campo |
| --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 6 |
| 0 | 0x020001C1 | u64 | CID |
| 0 | 0x00001236 | cont | Candidatos (pode estar vazio ou ausente) |
| 1 | 0x0000127D | cont* | { 0x030001C2 IP, 0x010001C3 porta, [0x0B000360 flag] } |

* É enviado a um lado que já mandou op 2, assim que o **outro** lado anunciou listeners, uma vez por
  anúncio. Que o iniciador recebe op 6 depois de pedir é **[P]**; o momento exato é **[E]**.
* **Endereço observado injetado:** o servidor acrescenta o endereço público do anunciante, isto é, o
  IP de origem da conexão de controle dele. **[I]** O servidor próprio usa a **porta do primeiro
  listener anunciado** e só injeta IPv4 global unicast não privado, que ainda não esteja na lista,
  quando a lista tem de 1 a 31 entradas. **[E]**
* 0x0B000360: marca posta pelo servidor oficial em algumas entradas, de semântica desconhecida
  **[?]**. Não a trate como prova de alcance em LAN.

**Op 29: candidatos UDP do outro lado.** `0x01000320 = 29`, `0x020001C1 CID`, `0x0000127C` { cópia
**exata** do corpo do 0x127B do outro lado, incluindo o nonce }. **[I]** É encaminhado na hora. O
iniciador lê o nonce do aceitante daqui.

* Observado no servidor oficial: o 29 pode chegar **só com o opcode e o CID**, sem o 0x127C (nem
  outro contêiner no lugar). **[P]** O cliente trata a falta do 0x127C como lista vazia e nonce
  ausente, sem invalidar a mensagem: não há caminho UDP local a tentar com esse 29.

**Op 7: endpoint mapeado do outro lado.** `0x01000320 = 7`, `0x020001C1 CID`, `0x00001237`
{ 0x030001C4 IP, 0x010001C5 porta, [0x0100020A nonce] }.

* O nonce é **sempre o do aceitante**, nas duas direções, e vai incluído quando o servidor já o
  conhece. **[I]**
* O iniciador exige nonce entre 1 e 65535 no op 7. O aceitante usa o próprio nonce e não depende do
  campo.

**Op 23: oferta de relay**

| Nível | Tag | Tipo | Campo | Regras |
| --- | --- | --- | --- | --- |
| 0 | 0x01000320 | u32 | 23 | |
| 0 | 0x020001C1 | u64 | CID | Tem de ser o CID pendente |
| 0 | 0x0000123F | cont | Oferta | |
| 1 | 0x030001CB | texto | Host do relay (IPv4) | |
| 1 | 0x010001CC | u32 | Porta | De 1 a 65535. Servidor próprio: 17302 **[E]** |
| 1 | 0x090001CA | bytes | Ticket | **Exatamente 256 bytes**, um por lado, de uso único |

* É enviado em resposta ao op 22 de cada lado. **O serviço oficial não manda o ticket ao aceitante
  por iniciativa própria**: o aceitante precisa pedir o seu com op 22. **[I]**
* O servidor próprio também manda o ticket do aceitante quando o **iniciador** pede, se ainda não o
  enviou, para aceitar clientes que nunca pedem. **[E]**
* Uso do ticket: apêndice B.

**Op 44 / op 16** na sessão de propósito 5: aborte a tentativa.

### 8.6 Validação de candidatos no cliente **[E]**, recomendada

* O CID tem de ser o pendente (6, 7, 23 e 29). No lado aceitante, encaminhe só as mensagens com CID
  de uma oferta conhecida.
* IP: um IPv6 mapeado em IPv4 é validado como IPv4. Rejeite não especificado, multicast, broadcast,
  0.0.0.0/8, IPv6 link-local e loopback; loopback só vale se o servidor de controle for ele mesmo
  loopback (teste local).
* Porta de 1 a 65535; no máximo 32 entradas; descarte duplicatas.
* Um candidato inválido é descartado individualmente; ele não invalida a mensagem.

### 8.7 Cronologia do iniciador **[E]** (valores dos clientes compatíveis)

1. Conectar no servidor do peer (timeout de conexão de 6 a 8 s) e fazer o handshake de propósito 5.
2. Login com propósito 5.
3. Receber 21 (guardar o ID do servidor e os hosts UES) e 11 (guardar o CID e o segredo). Aceite
   qualquer ordem entre os dois.
4. Ao receber o 11: enviar op 2 (pedido), op 28 (locais), iniciar o UES e enviar op 3 quando houver
   resultado, e enviar op 22.
5. Coletar 6, 29, 7 e 23. A janela de descoberta é de 30 s; ao chegar o 23, ela passa a ser no
   máximo 12 s a partir dali.
6. Tentar os caminhos diretos assim que houver material: TCP precisa de candidatos e do ID do
   servidor; UDP precisa de candidatos e nonce. O relay é o fallback:
   * A conexão ao relay e o hello do ticket (apêndice B) podem começar assim que o 23 chega. Só o
     handshake peer-a-peer sobre o relay espera.
   * Esse handshake começa em `T = max(chegada do 23, início da última tentativa direta) + 4 s`,
     limitado a `chegada do 23 + 8 s`.
   * Começa imediatamente se todas as tentativas diretas terminaram sem sucesso.
   * Se alguma tentativa direta já recebeu sinal válido do peer (punch UDP ou rendezvous TCP), espera
     até `chegada do 23 + 16 s`.
7. Abortar ao receber 44 ou 16, ou se nada der certo dentro do orçamento (cerca de 30 a 45 s).
8. Mantenha a sessão de propósito 5 **aberta** enquanto o canal peer-a-peer existir e feche-a junto.
   Os clientes compatíveis fazem assim; se o oficial exige isso é **[?]**.

### 8.8 Cronologia do aceitante **[E]**

1. Recebe o 11 no attachment e valida (8.3).
2. Inicia a aceitação, que dura no máximo 40 s:
   * Abre um listener TCP (dual-stack) e envia op 2 com os endereços.
   * Abre um socket UDP e envia op 28 com os candidatos e um nonce aleatório de 1 a 65535.
   * Inicia o UES e envia op 3 com o nonce.
   * Depois de 2 s sem sucesso, envia op 22.
3. Ao chegar 29 ou 7: inicia o caminho UDP correspondente. Ao chegar o 23: prepara o relay. Aceita
   conexões TCP de rendezvous no listener: no máximo 8 sockets e 4 validações em paralelo.
4. Abandona a oferta se nada (nenhuma mensagem nem conexão) chegar em 15 s.

### 8.9 Regras do broker no servidor próprio **[E]**

* Mantém uma conexão por CID, com o lado 0 = sessão de propósito 5 do iniciador e o lado 1 = sessão
  de attachment do aceitante.
* Mensagens 2, 3, 22 e 28 do iniciador com CID estrangeiro são ignoradas. As do aceitante só valem se
  ele é o aceitante daquele CID.
* Op 2: marca o lado como "pediu TCP". Se trouxe 0x1230, guarda até 32 entradas e acrescenta o
  endereço observado. Para cada direção: se o destino pediu, a origem anunciou e ainda não encaminhou,
  envia op 6.
* Op 28: guarda o nonce (se ≠ 0) e encaminha op 29 ao outro lado.
* Op 3: exige IP e porta e guarda o nonce (se ≠ 0). Encaminha op 7 ao outro lado com o nonce do
  aceitante, se conhecido.
* Op 22: gera o par de tickets na primeira vez e envia op 23 ao solicitante (e ao aceitante, se quem
  pediu foi o iniciador).
* Fim do attachment do aceitante → encerra a sessão de propósito 5 do iniciador. Fim da sessão do
  iniciador → descarta o CID.

---

## 9. Sequências e máquina de estados do cliente

### 9.1 Inicialização

| Condição | Ação |
| --- | --- |
| Há identidade persistida | Attachment (9.2) |
| Não há identidade, nem marcador de registro pendente | Registro (6.4), depois attachment |
| Marcador de registro pendente existe | Não registrar; pedir intervenção (recuperar ou importar a identidade) **[E]** |

### 9.2 Máquina de estados do attachment

| Estado | Entrada | Evento → próximo estado |
| --- | --- | --- |
| DESCONECTADO | — | início → CONECTANDO |
| CONECTANDO | TCP para o servidor de origem:17301 | ok → AUTENTICANDO; falha → ESPERA |
| AUTENTICANDO | Marcador, RSession(4), SH, rekey | ok → envia Login → AGUARDA_21; falha → ESPERA |
| AGUARDA_21 | — | 21 → AGUARDA_38; 12 → REDIRECIONANDO; outro → ESPERA |
| AGUARDA_38 | Aplica 38, ignora 9 | 38 com VIP próprio → ONLINE; 12 → REDIRECIONANDO; outro opcode ou orçamento estourado → ESPERA |
| ONLINE | Heartbeat a cada 10 s; despacha comandos; processa mensagens | 16 → ESPERA (motivo 1: PARADO); 12 → REDIRECIONANDO; erro de TCP ou de cripto ou mensagem inválida → ESPERA; timeout de operação mutante → ESPERA |
| REDIRECIONANDO | Valida o host (laço, limite) | ok → CONECTANDO (novo host); laço → PARADO |
| ESPERA | Backoff | expirou → CONECTANDO |
| PARADO | Erro exibido; só sai por ação do usuário | — |

Ao sair de ONLINE: falhe as operações pendentes, cancele as ofertas pendentes, descarte os anúncios
de broker na fila e encerre as tentativas de peer em andamento.

Laço principal em ONLINE **[E]**:

1. Se venceu o prazo do heartbeat: enviar op 4 e reagendar para daqui a 10 s.
2. Enviar a fila de anúncios do aceitante (2, 28, 3, 22).
3. Se não há operação de rede pendente (ou só entradas públicas): despachar o próximo comando
   (43, 39 ou 52).
4. Verificar o timeout das operações pendentes.
5. Ler e processar uma mensagem:
   * 38 → snapshot; 41 e 42 → mudanças; 16 → encerrar; 12 → redirecionar.
   * 11, 6, 7, 23, 29 → broker (aceitante); 44 → 7.14.
   * Em seguida, entregar a mensagem à operação pendente correspondente: 40, 37, 42 ou 45.
6. Na reconexão: refazer a entrada nas redes que o usuário selecionou e que não vieram no snapshot.
   **[E]**

### 9.3 Timeouts

| Item | Cliente (compatível) **[E]** | Servidor próprio **[E]** |
| --- | --- | --- |
| Conexão TCP | 6 a 8 s | — |
| Handshake completo | 20 a 45 s | 30 s |
| Escrita de quadro | 5 s | 30 s |
| Espera do 21 e do 38 após o Login | ~20 s | — |
| Heartbeat | envio a cada 10 s | attachment fechado após 120 s ocioso |
| Operação de rede (39, 52) | 20 a 35 s → reconectar | — |
| Estado de entrada privada | — | 60 s por sequência |
| Busca (43) | 20 s → só falha | — |
| Registro (total) | 90 s; 3 tentativas de transporte (1 s e 2 s) antes do Login | espera 15 s pelo fechamento após o 8 |
| Broker, iniciador | descoberta 30 s; total 30 a 45 s | sessão 5 fechada após 30 min ociosa |
| Broker, aceitante | 40 s; abandono em 15 s; oferta pendente 30 a 40 s | — |
| Ticket de relay | — | vale 2 min; pareamento 75 s; hello em 15 s |
| Fila de envio | — | 4 096 mensagens por sessão; estourou → desconecta |

### 9.4 Reconexão **[E]**

* Backoff exponencial: 1, 2, 4, 8, 16 e 30 s, com teto de 30 s. Zere após ficar online por pelo menos
  60 s. Alternativa observada: base de 2 s dobrando até 300 s, com no máximo 3 tentativas
  automáticas.
* Não reconecte automaticamente após op 16 com motivo 1, nem após laço de redirecionamento.
* A falha de uma tentativa de peer não afeta o attachment. Repita o peer com espera de 30 a 40 s
  (aleatorizada).

---

## 10. Comportamento esperado do servidor (resumo para implementação)

Os itens marcados **[E]** descrevem um servidor compatível com os clientes, mas não necessariamente
idêntico ao oficial.

### 10.1 Registro **[E]**

1. Seletor fora de [1, 1000] no propósito 3 → recusa no handshake.
2. Limite por IP de origem (padrão: 30 por hora). Excedeu → op 16 (motivo 2) e fecha.
3. Envia 21; cria RID, VIP, endereço companion e credencial; grava sal e verificador; envia 8.

### 10.2 Attachment **[E]**

* RID desconhecido ou SH com prova errada → fecha a conexão sem mensagem.
* Ordem: 21 → (16 para a sessão antiga) → 38 → anúncio 41 aos co-membros.
* Op 4 → 17. Op 43 → 45. Op 39 → 7.9. Op 52 → 7.10 e 7.11. Ops 2, 3, 22 e 28 → broker como
  aceitante. Outros opcodes são ignorados.
* O snapshot 38 lista as redes do nó, depois os peers de todas as redes compartilhadas (sem o próprio
  nó), depois as associações. Peer: RID, nome, VIP, servidor (o endereço deste servidor visto pelo
  destinatário) e estado (1 se tem attachment pronto, senão 0).

### 10.3 Entrada em rede **[E]**

1. Busca a rede pelo nome exato.
2. Inexistente: pedido público → 37 com erro 2, ou cria a rede pública se configurado; pedido privado
   → 40 com status 1.
3. Pedido público para rede privada → 40 com status 2. Pedido privado para rede pública → 40 com
   status 3. Pedido privado sem hello ou com hello inválido → 40 com status 4.
4. Privada: executa o SH de servidor com a identidade de rede (CRC-64 do nome), o sal e o verificador
   da rede. Cada passo vai num 40 com status 0. Falha → 40 com o blob de falha e descarta o estado.
5. Ao concluir (pública, ou depois do índice 6 na privada):
   * Membro novo: se a capacidade > 0 e foi atingida → 37 com erro 20.
   * Papel inicial: pública → 1; privada sem membros → 2; privada com aprovação exigida → 0; senão 1.
   * Envia 37 { ação 2, ID, 0x1316 { 0x1315 (com o papel), peers, associações } }.
   * Se o papel ≠ 0 → envia 42.
   * Se é membro novo → 41/0x131E aos outros membros online.
   * Membro que já existia: devolve o papel atual e não notifica ninguém.

### 10.4 Gestão: 7.10 e 7.11 **[E]**

### 10.5 Broker: 8.3 e 8.9 **[E]**

---

## 11. Dados de identidade que o cliente persiste

| Campo | Tamanho e formato | Origem | Notas |
| --- | --- | --- | --- |
| RID | u64 (> 0) | 0x020001E1 do Registered | Identidade SH nos propósitos 4 e 5 |
| Credencial | 6 a 4 096 bytes (32 no servidor próprio) | 0x0A0001C8 | **Segredo**: arquivo com permissão 0600, escrita atômica |
| VIP | 4 bytes (IPv4 em 26.0.0.0/8) | 0x01000305 do 8; atualizado pelo 38 | Também usado no MAC local do plano de dados |
| Endereço companion | 16 bytes | 0x09000305 do 8; atualizado pelo 38 | |
| Nome do nó | Texto, 1 a 255 unidades UTF-16 | Escolhido pelo usuário (eco no 8) | Enviado em todo Login; mudar o nome = renomear |
| Servidor de origem | IPv4 (4 bytes ou texto) | 0x030001E2; atualizado após um redirect | Host do attachment |
| Credencial legada | 0 a 4 096 bytes, opcional | 0x0A0001C7 | Guardar se vier; uso **[?]** |

Também persistidos, mas **não** fazem parte da identidade:

* Configuração do servidor: o host inicial, a porta (17301) e o módulo RSA público do servidor
  (documento de criptografia). Uma identidade vale só para o servidor que a emitiu: trocar de servidor
  exige novo registro. **[P]**
* O marcador de registro pendente (6.4). **[E]**
* As preferências do usuário (redes selecionadas, modo só-relay). Nunca persista senhas de rede.
  **[E]**

**Não** persista: a latência, o ID do servidor, os hosts UES, o snapshot de redes, CIDs, segredos de
conexão nem tickets.

---

## 12. Tabelas-resumo

### 12.1 Opcodes

| Op | Dir. | Prop. | Nome | Campos de nível 0 (além do opcode) |
| --- | --- | --- | --- | --- |
| 2 | C→S | 4, 5 | TCP (pedido/anúncio) | CID, [0x1230] |
| 3 | C→S | 4, 5 | Endpoint mapeado | CID, 0x1231 |
| 4 | C→S | 4 | Heartbeat | — |
| 20 | C→S | 3, 4, 5 | Login | 0x010003E0, 0x122F, 0x1286, [0x1331], [0x01000343], [0x0200030B, 0x01000377] |
| 22 | C→S | 4, 5 | Pedido de relay | CID |
| 28 | C→S | 4, 5 | Candidatos UDP locais | CID, 0x127B |
| 39 | C→S | 4 | Entrar / passo SH | 0x131C |
| 43 | C→S | 4 | Busca pública | 0x1332 |
| 52 | C→S | 4 | Gestão de rede | 0x1319 |
| 6 | S→C | 4, 5 | Candidatos TCP | CID, [0x1236] |
| 7 | S→C | 4, 5 | Endpoint mapeado | CID, 0x1237 |
| 8 | S→C | 3 | Registered | 0x1233 |
| 9 | S→C | 4 | Mensagem de texto | **[?]** |
| 11 | S→C | 4, 5 | NewConnection | CID, 0x1235 |
| 12 | S→C | 3, 4 | Redirect | 0x1238 |
| 16 | S→C | 3, 4, 5 | Encerrada/substituída | [0x010001D2] |
| 17 | S→C | 4 | Resposta de heartbeat | — |
| 21 | S→C | 3, 4, 5 | LoginComplete | 0x0100025B, [0x1340] |
| 23 | S→C | 4, 5 | Oferta de relay | CID, 0x123F |
| 29 | S→C | 4, 5 | Candidatos UDP | CID, [0x127C] |
| 37 | S→C | 4 | Resposta de rede | 0x131A |
| 38 | S→C | 4 | Networks | 0x1316 |
| 40 | S→C | 4 | Passo da entrada | 0x131C |
| 41 | S→C | 4 | NetworksChanges | 0x131F |
| 42 | S→C | 4 | JoinApproved | 0x131F |
| 44 | S→C | 5 (4) | Recusa | 0x020001E1 (alvo) |
| 45 | S→C | 4 | PublicNetworks | 0x1334 |

### 12.2 Códigos de erro em 37 (0x010001D2)

| Código | Significado | Origem |
| --- | --- | --- |
| 1 | Erro genérico ou interno | **[E]** |
| 2 | Não encontrado (rede inexistente; pública inexistente na entrada) | **[E]** |
| 3 | Solicitante (ou alvo) não é membro | **[E]** |
| 5 | Sem permissão: não é admin, rede pública, criação pública desabilitada | **[I]** (provável valor do protocolo) |
| 6 | Nome de rede já existe | **[E]** |
| 7 | Pedido inválido (campo ausente ou malformado, ação desconhecida, expulsar a si mesmo) | **[E]** |
| 19 | Último admin: ele não pode sair (nem ser rebaixado) enquanto houver outros membros. Para sair, é preciso antes promover outro membro a admin, ou então excluir a rede | **[I]** (os clientes já dão tratamento específico a este código) |
| 20 | Rede cheia (capacidade) | **[E]** |

Para qualquer código, conhecido ou não, o cliente informa a recusa e mostra o número ao usuário.

### 12.3 Status da entrada em 40 (0x02000303, u64)

| Valor | Significado no servidor próprio **[E]** |
| --- | --- |
| 0 | Prosseguir (há blob SH ou blob de falha) |
| 1 | Rede inexistente ou nome inválido (pedido privado) |
| 2 | A rede é privada: o pedido público precisa de senha |
| 3 | A rede é pública: o pedido privado não se aplica |
| 4 | Hello ausente ou malformado |

Os valores ≠ 0 do oficial são **[?]**: o cliente trata qualquer valor ≠ 0 como recusa.

### 12.4 Nomes de classes no binário oficial (RvROLClient.dll)

Correspondências **[I]**: são hipóteses de nome, e só as dos opcodes já citados têm boa evidência.

| Classe no binário | Provável mensagem |
| --- | --- |
| `CLoginPacket` | Login (20) |
| `CRosPktLoginComplete` | 21 |
| `CRosPktRegistered`, `CMsgChannelRegistered` | 8 / registro |
| `CRosPktNetworks` | 38 |
| `CRosPktNetworksChanges` | 41 |
| `CRosPktJoinApproved` | 42 |
| `CEnumPublicNetworksPacket`, `CRosPktPublicNetworks` | 43, 45 |
| `CJoinNetworkPacket`, `CRosPktJoinNetwork` | 39, 40/37 |
| `CManageNetworkPacket`, `CRosProtocol_SRP_ManageNetwork` | 52 / SH da rede |
| `CHeartbeatPacket`, `CRosPktHeartbeat` | 4, 17 |
| `CRosPktRedirect`, `CMsgRedirect`, `CMsgRedirectedToHome`, `CRosPktCancelRedirect` | 12 e variantes de opcode desconhecido |
| `CRequestTrsPacket` (TRS = relay TCP; o binário tem `CTRSConnector`, `TcpRelay`) | 22 / 23 |
| `CTcpInfoPacket`, `CTcpNatInfoPacket` | 2 / 6 |
| `CEnetInfoPacket`, `CDirectEnetInfoPacket` | 28/29, 3/7 |
| `CConnectResultPacket`, `CCancelJoinPacket`, `CConflictedIpAddressPacket`, `CSessionSummaryPacket`, `CRServerInfoPacket`, `CIsAlivePacket`, `CNatPenStatusPacket`, `CStartEnetPacket`, `CGetNodeRegionSupportPacket`, `CChatCommandPacket`, `CChatGetNodesPacket`, `CMsgBadServerPacket` | Opcodes desconhecidos **[?]**. Não são necessários para a interoperação básica |

---

## 13. Exemplos em hex

Todos os exemplos foram gerados agora, com entradas inventadas: nó `Bancada-07`, rede `Oficina`,
senha `segredo123`, IPs de documentação. Quebras de linha só por legibilidade. Mostra-se o
**plaintext** (antes da cifra e do quadro de comprimento).

### 13.1 Heartbeat e resposta

```
C→S op 4 : 00000004 0100031f 00000004
S→C op 17: 00000004 01000320 00000011
```

### 13.2 Login, propósito 4 (nome `Bancada-07`, latência 42 ms), 276 bytes, anotado

```
00000004 0100031f 00000014                 opcode cliente = 20
00000004 010003e0 0000000b                 perfil A = 11
00000036 0000122f                          contêiner identificação (54 bytes)
  00000004 0100023b 0000001f               perfil B = 31
  00000004 0100025a 00000000               perfil C = 0
  00000016 03000304 0042 0061 006e 0063 0061 0064 0061 002d 0030 0037 0001   "Bancada-07" + 0001
0000002a 00001286                          contêiner versão (42 bytes)
  00000004 010001ec 00000008
  00000016 030001ed 0032 002e 0031 002e 0034 0039 0035 0031 002e 0031 0001   "2.1.4951.1"
00000078 00001331                          perfil de SO (120 bytes = 10 × 12)
  00000004 01000337 0000000a   00000004 01000338 00000000   00000004 01000339 00004a65
  00000004 0100033a 00000000   00000004 0b00033b 00000000   00000004 0b00039f 00000001
  00000004 010003c8 00000000   00000004 010003c9 00008664   00000004 0b00033c 00000001
  00000004 010003dc 00000001
00000004 01000343 0000002a                 latência = 42
```

O Login de propósito 3 com o mesmo nome tem 136 bytes: são os primeiros 136 bytes acima (até o fim do
contêiner 0x1286), sem 0x1331 e sem latência.

### 13.3 Login, propósito 5 (latência 17, alvo 0x00000123456789AB), 176 bytes

```
[os mesmos 136 bytes iniciais do propósito 3]
00000004 01000343 00000011
00000008 0200030b 00000123456789ab
00000004 01000377 00000000
```

### 13.4 Busca pública (texto `tchau`, ID 7, cursor 0) e resposta

```
C→S: 00000004 0100031f 0000002b
     00000034 00001332
       00000008 02000340 0000000000000007
       00000008 0200030f 0000000000000000
       0000000c 03000306 0074 0063 0068 0061 0075 0001
C→S (texto vazio, ID 8, cursor 100):
     00000004 0100031f 0000002b 0000002a 00001332
       00000008 02000340 0000000000000008  00000008 0200030f 0000000000000064
       00000002 03000306 0001
S→C: 00000004 01000320 0000002d
     00000054 00001334
       00000008 02000340 0000000000000007
       00000008 0200030f 0000000000000000          (fim: não há mais páginas)
       0000002c 00001333
         00000018 03000306 0074 0063 0068 0061 0075 0020 006d 0075 006e 0064 006f 0001  "tchau mundo"
         00000004 01000341 00000025                (37 membros)
```

### 13.5 Entrada pública (`Sala Azul`, ID 9, sequência 9) → 37 → 42

```
C→S 39: 00000004 0100031f 00000027
        00000044 0000131c
          00000014 03000306 0053 0061 006c 0061 0020 0041 007a 0075 006c 0001
          00000004 0b00033f 00000001
          00000008 02000340 0000000000000009
          00000004 010003be 00000009
S→C 37: 00000004 01000320 00000025
        0000006c 0000131a
          00000004 0100030c 00000002
          00000008 02000340 0000000000000009
          00000048 00001316
            00000040 00001315
              00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
              00000014 03000306 0053 0061 006c 0061 0020 0041 007a 0075 006c 0001
              00000004 0100030a 00000001
S→C 42: 00000004 01000320 0000002a
        0000003c 0000131f
          00000034 0000131e
            00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
            00000008 020001e1 0000010000abcdef
            00000004 0100030a 00000002
```

### 13.6 Entrada privada (`Oficina`, ID 10, sequência 10)

```
C→S 39 (1º): 00000004 0100031f 00000027
             0000005c 0000131c
               00000010 03000306 004f 0066 0069 0063 0069 006e 0061 0001
               00000004 0b00033f 00000000
               00000014 0a00030e 10000004 00000001 20000008 161cf9edccefd43a
                         (SH hello: índice 1; identidade = CRC-64("Oficina") 0x3ad4efccedf91c16 em LE)
               00000008 02000340 000000000000000a
               00000004 010003be 0000000a
C→S 39 (continuação, forma; blob fictício):
             00000004 0100031f 00000027
             00000024 0000131c
               00000010 0a00030e 10000004 00000003 60000004 abababab
               00000004 010003be 0000000a
S→C 40 (senha errada):
             00000004 01000320 00000028
             0000003c 0000131c
               00000008 02000303 0000000000000000
               00000008 02000340 000000000000000a
               00000004 010003be 0000000a
               00000008 0a00030e 10000004 00000000
```

### 13.7 Criação (`Oficina`, senha `segredo123`, sal 0x40..0x5f), 340 bytes, início

```
00000004 0100031f 00000034
00000140 00001319
  00000004 0100030c 00000001
  00000008 02000340 000000000000000b
  00000004 0100034a 0000000b
  00000110 00001314
    00000004 0b000308 00000000
    00000010 03000306 004f 0066 0069 0063 0069 006e 0061 0001
    000000e4 0a000307 20000000                       (u32 LE 32)
                      404142…5f                      (sal, 32 bytes)
                      29452a2c59a9f08b…              (v, 192 bytes)
```

### 13.8 Sair, expulsar e erro 19

```
Sair (ID 12):     00000004 0100031f 00000034  00000040 00001319
                    00000004 0100030c 00000003  00000008 02000340 000000000000000c
                    00000004 0100034a 0000000c  00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
Expulsar (ID 13): 00000004 0100031f 00000034  00000050 00001319
                    00000004 0100030c 00000004  00000008 02000340 000000000000000d
                    00000004 0100034a 0000000d  00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
                    00000008 020001e1 0000010000abcdef
Recusa da saída:  00000004 01000320 00000025  0000004c 0000131a
                    00000004 0100030c 00000003  00000008 02000340 000000000000000c
                    00000004 0100034a 0000000c  00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
                    00000004 010001d2 00000013   (erro 19)
```

### 13.9 LoginComplete e Registered

```
21: 00000004 01000320 00000015
    00000004 0100025b 00000c1d                         (ID do servidor 0xc1d)
    00000028 00001340
      0000000c 0e00036c 3230332e302e3131332e3500       "203.0.113.5\0"
      0000000c 0e00036c 3230332e302e3131332e3600       "203.0.113.6\0"
8:  00000004 01000320 00000008
    0000009a 00001233
      00000008 020001e1 0000014a2b3c4d5e               RID
      00000004 01000305 1a2b3c4d                       VIP 26.43.60.77
      00000016 03000304 0042 0061 006e 0063 0061 0064 0061 002d 0030 0037 0001
      00000010 09000305 fdfd0000000000000000 00001a2b3c4d   (formato do servidor próprio)
      00000020 0a0001c8 a0a1a2…bf                      credencial (32 bytes)
      00000018 030001e2 0032 0030 0033 002e 0030 002e 0031 0031 0033 002e 0034 0001   "203.0.113.4"
```

### 13.10 Redirect, 16, 44

```
12: 00000004 01000320 0000000c
    00000028 00001238
      00000020 00001234
        00000018 030001c9 0032 0030 0033 002e 0030 002e 0031 0031 0033 002e 0039 0001   "203.0.113.9"
16: 00000004 01000320 00000010  00000004 010001d2 00000001            (motivo 1)
44: 00000004 01000320 0000002c  00000008 020001e1 0000010000abcdef    (alvo)
```

### 13.11 Snapshot 38 (290 bytes)

```
00000004 01000320 00000026
0000010e 00001316
  00000004 01000305 1a2b3c4d                                  VIP próprio
  00000010 09000305 fdfd000000000000000000001a2b3c4d          endereço próprio
  0000003c 00001315
    00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
    00000010 03000306 004f 0066 0069 0063 0069 006e 0061 0001  "Oficina"
    00000004 0100030a 00000002                                papel próprio = admin
  00000062 00001317
    00000008 020001e1 0000010000abcdef
    00000012 03000304 004e 006f 0074 0065 0062 006f 006f 006b 0001   "Notebook"
    00000004 01000305 1a0a0b0c                                26.10.11.12
    00000018 030001c9 0032 0030 0033 002e 0030 002e 0031 0031 0033 002e 0034 0001   "203.0.113.4"
    00000004 010003a0 00000001                                online
  00000034 00001318
    00000008 020001e1 0000010000abcdef
    00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
    00000004 0100030a 00000001                                membro
```

### 13.12 NetworksChanges 41

```
Upsert (renomeado): 00000004 01000320 00000029
  00000090 0000131f
    00000088 0000131e
      00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
      00000004 0100030a 00000001
      00000008 020001e1 0000010000abcdef
      00000014 03000304 004e 006f 0074 0065 0062 006f 006f 006b 0032 0001   "Notebook2"
      00000004 01000305 1a0a0b0c
      00000018 030001c9 0032 0030 0033 002e 0030 002e 0031 0031 0033 002e 0034 0001
      00000004 010003a0 00000001
Offline: 00000004 01000320 00000029  00000024 0000131f
           0000001c 00001366  00000008 020001e1 0000010000abcdef  00000004 010003a0 00000000
Expulso (alvo, autor): 00000004 01000320 00000029  00000040 0000131f
           00000038 0000131d  00000008 020001e1 0000010000abcdef  00000008 020001e1 0000014a2b3c4d5e
                              00000010 0d000309 5f3a9c10e2b74d0a8c6e11f0a2b3c4d5
```

### 13.13 Broker (CID 0x1122334455667788)

```
C→S 2 (iniciador): 00000004 0100031f 00000002  00000008 020001c1 1122334455667788
C→S 2 (aceitante, 192.168.15.20:40123):
  00000004 0100031f 00000002  00000008 020001c1 1122334455667788
  00000038 00001230
    00000030 0000127d
      0000001c 030001c2 0031 0039 0032 002e 0031 0036 0038 002e 0031 0035 002e 0032 0030 0001
      00000004 010001c3 00009cbb
C→S 28 (aceitante, porta 51000, nonce 0x2b67):
  00000004 0100031f 0000001c  00000008 020001c1 1122334455667788
  00000044 0000127b
    00000030 0000127d  0000001c 030001c2 <"192.168.15.20" + 0001>  00000004 010001c3 0000c738
    00000004 0100020a 00002b67
C→S 3 (aceitante, 198.51.100.77:61001):
  00000004 0100031f 00000003  00000008 020001c1 1122334455667788
  00000054 00001231
    0000001c 030001c4 0031 0039 0038 002e 0035 0031 002e 0031 0030 0030 002e 0037 0037 0001
    00000004 010001c5 0000ee49
    00000004 0b0001dc 00000000
    00000004 0b0001db 00000000
    00000004 0100020a 00002b67
C→S 22: 00000004 0100031f 00000016  00000008 020001c1 1122334455667788
S→C 11: 00000004 01000320 0000000b  00000008 020001c1 1122334455667788
  00000038 00001235
    00000008 020001e1 0000010000abcdef
    00000020 0a0001cd 101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
S→C 6 (local + observado injetado):
  00000004 01000320 00000006  00000008 020001c1 1122334455667788
  00000070 00001236
    00000030 0000127d  0000001c 030001c2 <"192.168.15.20" + 0001>  00000004 010001c3 00009cbb
    00000030 0000127d  0000001c 030001c2 <"198.51.100.77" + 0001>  00000004 010001c3 00009cbb
S→C 23 (344 bytes):
  00000004 01000320 00000017  00000008 020001c1 1122334455667788
  00000134 0000123f
    00000018 030001cb 0032 0030 0033 002e 0030 002e 0031 0031 0033 002e 0034 0001   "203.0.113.4"
    00000004 010001cc 00004396                                                     17302
    00000100 090001ca 5a5a…5a                                                      ticket (256 bytes)
```

---

## Apêndice A: descoberta do endpoint mapeado (UES), necessária para o op 3

Isto não trafega no canal de controle; vai aqui porque o op 3 depende dela.

* Os hosts vêm do LoginComplete (0x1340). São necessários **dois hosts distintos**. **[P]**
* O cliente escolhe dois servidores: os hosts ordenados e sem duplicatas, começando por um índice
  aleatório. Cada um com uma porta UDP aleatória em **17301–17399** (17301 + (r mod 99)). **[P]** (a
  aleatoriedade é **[E]**)
* As consultas saem do **mesmo socket UDP** que será usado depois no caminho UDP mapeado.

Consulta (20 bytes): `00 01 00 00 ‖ transação (16 bytes aleatórios)`, uma transação por servidor.

Resposta:

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 2 | Tipo = 0x0101 |
| 2 | 2 | Comprimento dos atributos = tamanho total − 20 |
| 4 | 16 | Transação (igual à da consulta) |
| 20 | … | Atributos: `tipo u16 ‖ comprimento u16 ‖ valor` |

O atributo de tipo 1 tem comprimento 8: `00 01` (família IPv4) ‖ porta u16 ‖ IPv4 (4 bytes). Os demais
atributos são ignorados. A resposta só vale se vier do servidor consultado, com a transação correta.

Exemplo (transação 00112233…ff, mapeado 198.51.100.77:61001):

```
consulta: 0001 0000 00112233445566778899aabbccddeeff
resposta: 0101 000c 00112233445566778899aabbccddeeff 0001 0008 0001 ee49 c633644d
```

Reenvios **[E]**: aos 0, 0,4, 0,9 e 1,5 s, com prazo de 2,5 s. Se os dois responderem, use a resposta
do primeiro, concordando ou não. Se só um responder até o prazo, use essa. Sem resposta, não envie
op 3. O servidor próprio responde em todas as portas 17301–17399 de cada host UES.

## Apêndice B: uso do ticket de relay (op 23)

1. Conecte via TCP em `host:porta` do op 23.
2. Envie um quadro (u32 BE de comprimento ‖ plaintext, **sem cifra**) com o TLV
   `{ 0x010001DF = 1, 0x0100032B = 2, 0x090001CA = ticket (256 bytes) }`, nessa ordem. **[P]**
   Exemplo de início: `00000004 010001df 00000001 00000004 0100032b 00000002 00000100 090001ca …`
3. Aguarde um quadro `{ 0x010001DF = 2 }` (`00000004 010001df 00000002`), que significa que o par se
   formou. O servidor próprio responde `{ 0x010001DF = 3 }` para ticket inválido ou expirado **[E]**.
   O cliente compatível espera até cerca de 25 s.
4. A partir daí, a conexão é um tubo de bytes até o outro lado, sobre o qual roda o handshake
   peer-a-peer (documento do plano de dados).

O ticket é de uso único. Servidor próprio **[E]**: o ticket vale 2 min; o primeiro a chegar espera o
par por até 75 s; o hello tem de chegar em 15 s.

## Apêndice C: preâmbulo do rendezvous TCP direto (usa o ID do servidor do op 21)

Isto é do plano de dados; está resumido aqui porque consome campos de controle.

* O iniciador conecta num candidato do op 6 e envia 24 bytes:
  `00 14 00 01 ‖ RID do iniciador (u64) ‖ CID (u64) ‖ ID do servidor (u32, do 21 da sessão de
  propósito 5)`.
* O aceitante valida: o prefixo, o RID igual ao do iniciador da oferta, o CID igual e o ID do servidor
  ≠ 0. Então responde com 4 bytes: o checksum (u32 BE) dos **20 bytes após o prefixo**.
* Checksum: registrador `R = 0xFFFFFFFF`. Para cada byte `b`:
  `R = T[R >> 24] XOR ((R << 8) | b) mod 2³²`, onde `T[i]` é a tabela CRC-32 MSB-first padrão
  (polinômio 0x04C11DB7, `T[i]` = `i << 24` reduzido 8 vezes). Resultado: `NOT R`. Valor de
  verificação sobre ASCII `123456789`: 0xB995A485.
* Exemplo: RID 0x0000014A2B3C4D5E, CID 0x1122334455667788, ID do servidor 0x00000C1D:

```
preâmbulo: 00140001 0000014a2b3c4d5e 1122334455667788 00000c1d
resposta : f9772e67
```

* Se o aceitante deve verificar que o ID do servidor é o do seu próprio servidor é **[?]**. Ele só
  exige ≠ 0.

---

## 14. Lacunas e incertezas

1. **Op 9** (mensagem de texto do servidor): formato desconhecido.
2. **Op 12** (Redirect): só o campo do host é conhecido. Não se sabe em que situações exatas o oficial
   redireciona no attachment, nem quais são os opcodes e layouts das variantes sugeridas pelas classes
   `CMsgRedirectedToHome` e `CRosPktCancelRedirect`.
3. **Campos fixos do Login** (0x010003E0 = 11, 0x0100023B = 31, 0x0100025A = 0, 0x010001EC = 8,
   versão `2.1.4951.1`, perfil de SO, 0x01000377 = 0): os valores são conhecidos, a semântica não.
   Também não se sabe se o oficial recusa outros valores.
4. **Presença 5**: significado desconhecido; tratada como online.
5. **Papéis > 2** e as ações de gestão 5, 6 e outras: desconhecidos. O mecanismo oficial de
   **aprovação de pendentes** é desconhecido (o servidor próprio aprova por revogar admin).
6. **Códigos de erro**: só 5 e 19 têm indício de serem os do protocolo. 1, 2, 3, 6, 7 e 20 e os
   status 1 a 4 do op 40 são escolhas do servidor próprio.
7. **0x0B000360** em candidatos TCP e **0x0B0001DC / 0x0B0001DB** no op 3: semântica desconhecida.
8. **0x0A0001C7** (credencial legada): uso desconhecido.
9. **Formato do endereço companion** no serviço oficial: só o tamanho (16 bytes) é exigido.
   `fdfd::` com o VIP no fim é escolha do servidor próprio.
10. **Tolerâncias do oficial**: intervalo máximo entre heartbeats, ociosidade das sessões de
    propósito 5, se a sessão de propósito 5 precisa ficar aberta durante o canal peer-a-peer, e a
    resposta do oficial a um op 22 do aceitante (pode ser op 44).
11. **Op 38 no meio da sessão** e **op 42 após uma aprovação tardia**: não se sabe se o oficial envia.
12. **Capacidade** de redes públicas: nenhum campo conhecido no 45.
13. **Ordem dos campos**: os parsers conhecidos acessam por tag; não se sabe se o oficial é sensível à
    ordem. Emita na ordem desta spec.
14. A correspondência entre **nomes de classe do binário oficial e opcodes** (12.4) é hipótese.
