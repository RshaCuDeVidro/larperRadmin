# 05 — Servidor de coordenação, relay e UES

Esta parte descreve o que um **servidor** compatível com o protocolo do Radmin VPN precisa fazer: o que aceita, o que responde, em que ordem e para quem, com que validações, erros, políticas e timeouts. As outras partes da spec cobrem, do ponto de vista do protocolo:

- a criptografia (RSession/RSA, CChannel AES-256-CBC com trailer MD4, SH);
- o layout das mensagens de controle (TLV, texto UTF-16BE, opcodes);
- o canal entre peers;
- UDP, ENET e UES do lado cliente.

Aqui as mensagens são citadas pelo opcode. Os campos aparecem com a tag em hex e um nome neutro, só para dizer **qual valor o servidor coloca ou lê**. O layout exato de cada mensagem fica nas outras partes. O detalhe completo aparece só para o que existe apenas do lado servidor.

## 0. Convenções

| Marca | Significado |
| --- | --- |
| **[P]** | Exigido pelo protocolo. Sem isso, clientes (inclusive o oficial da Famatech) não interoperam. |
| **[C]** | Validação feita por clientes compatíveis conhecidos. Desrespeitar faz o cliente rejeitar a mensagem ou a sessão. |
| **[I]** | Não exigido pelo protocolo (escolha de implementação). Pode ser mudado, desde que as regras [P]/[C] continuem valendo. |
| **[?]** | Incerto ou não verificado contra o servidor oficial. |

- "op N do cliente" é o valor da tag `0x0100031f`; "op N do servidor" é o valor da tag `0x01000320`. Toda mensagem de controle começa com uma dessas tags.
- TLV: `tamanho u32 BE` + `tag u32 BE` + valor. Inteiros em big-endian. Texto (tipo `0x03`): UTF-16BE seguido do terminador `00 01`.
- Todo registro TCP (controle e relay) vai num quadro com prefixo de 4 bytes BE de tamanho. Depois do bootstrap, os registros de controle são cifrados pelo CChannel.
- "RID": identificador u64 de uma identidade (dispositivo). "VIP": endereço IPv4 virtual em 26.0.0.0/8. "NID": identificador de 16 bytes de uma rede. "CID": identificador u64 de uma conexão intermediada entre dois peers.

### 0.1 Glossário de tags usadas pelo servidor

| Tag | Tipo | Nome neutro (usado nesta spec) |
| --- | --- | --- |
| `0x0100031f` / `0x01000320` | u32 | opcode do cliente / opcode do servidor |
| `0x010001d2` | u32 | código de erro ou motivo |
| `0x0100025b` | u32 | ID do servidor |
| `0x1340` | contêiner | lista de hosts UES |
| `0x0e00036c` | ASCII + NUL | um host UES (IPv4 em texto) |
| `0x122f` | contêiner | identidade do Login |
| `0x03000304` | texto | nome do dispositivo |
| `0x01000343` | u32 | latência medida no login (opcional) |
| `0x0200030b` | u64 | RID do peer alvo (Login de propósito 5) |
| `0x1233` | contêiner | dados de registro (op 8) |
| `0x020001e1` | u64 | RID |
| `0x01000305` | u32 | VIP |
| `0x09000305` | 16 bytes | endereço companheiro IPv6 |
| `0x0a0001c8` | bytes | credencial emitida |
| `0x030001e2` | texto | endereço do home server |
| `0x1316` | contêiner | snapshot de redes |
| `0x1315` | contêiner | entrada de rede |
| `0x0d000309` | 16 bytes | NID |
| `0x03000306` | texto | nome da rede (ou consulta de busca) |
| `0x0100030a` | u32 | papel |
| `0x1317` | contêiner | entrada de peer |
| `0x030001c9` | texto | endereço do servidor coordenador do peer |
| `0x010003a0` | u32 | estado de presença |
| `0x1318` | contêiner | papel de membro (snapshot) ou evento de mudança de papel |
| `0x131f` | contêiner | lote de mudanças (op 41/42) |
| `0x131e` | contêiner | upsert de membro |
| `0x1366` | contêiner | mudança de presença |
| `0x131d` | contêiner | membro removido |
| `0x132e` | contêiner | rede excluída |
| `0x1323` | contêiner | upsert de rede (clientes reconhecem; o servidor descrito aqui não emite) |
| `0x1332` / `0x1334` / `0x1333` | contêiner | pedido de busca / resultado de busca / item de resultado |
| `0x02000340` | u64 | ID do pedido (correlação) |
| `0x0200030f` | u64 | cursor de paginação |
| `0x01000341` | u32 | contagem de membros |
| `0x131c` | contêiner | entrada em rede (op 39/40) |
| `0x0b00033f` | u32 | tipo pedido na entrada (1 = pública, 0 = privada) |
| `0x010003be` | u32 | sequência da entrada |
| `0x0a00030e` | bytes | blob SH |
| `0x02000303` | u64 | status da entrada (op 40) |
| `0x1319` / `0x131a` | contêiner | pedido de gestão (op 52) / resposta de rede (op 37) |
| `0x0100030c` | u32 | ação |
| `0x0100034a` | u32 | contexto (eco da correlação do cliente) |
| `0x1314` | contêiner | descritor de criação |
| `0x0b000308` | u32 | tipo de rede na criação (0 = privada) |
| `0x0a000307` | bytes | blob verificador da rede |
| `0x020001c1` | u64 | CID |
| `0x1235` | contêiner | oferta de conexão (op 11) |
| `0x0a0001cd` | bytes | segredo compartilhado da conexão |
| `0x1230` → `0x1236` | contêiner | candidatos TCP (cliente→servidor → servidor→cliente) |
| `0x127d` | contêiner | um endpoint candidato |
| `0x030001c2` / `0x010001c3` | texto / u32 | IP / porta do endpoint candidato |
| `0x127b` → `0x127c` | contêiner | candidatos UDP locais (cliente → servidor → cliente) |
| `0x0100020a` | u32 | nonce de rendezvous UDP |
| `0x1231` → `0x1237` | contêiner | endpoint UDP mapeado (via UES) |
| `0x030001c4` / `0x010001c5` | texto / u32 | IP / porta do endpoint mapeado |
| `0x123f` | contêiner | oferta de relay (op 23) |
| `0x030001cb` / `0x010001cc` | texto / u32 | host / porta do relay |
| `0x090001ca` | 256 bytes | ticket de relay |
| `0x010001df` | u32 | tipo de mensagem do relay (1 = hello, 2 = pareado, 3 = rejeitado) |
| `0x0100032b` | u32 | campo do hello do relay (clientes mandam 2; o servidor ignora) |

## 1. Visão geral

Um único processo oferece três serviços:

| Serviço | Transporte | Função |
| --- | --- | --- |
| Controle | TCP 17301 | Bootstrap criptográfico e três tipos de sessão: registro (propósito 3), anexação (propósito 4) e conexão com peer (propósito 5). |
| Relay | TCP 17302 | Pareia dois sockets pelos tickets e emenda os bytes (splice). |
| UES | UDP 17301–17399 em ≥ 2 IPs | Devolve ao cliente o endereço público (IP:porta) visto pelo servidor. |

Estado **persistente**: chave RSA, ID do servidor, identidades, redes, filiações (§16).
Estado **em memória**: sessões de anexação online, conexões intermediadas, tickets de relay pendentes, autenticações de entrada privada em curso e contadores do limite de registro. Nada disso precisa sobreviver a um reinício.

Recomendação [I]: serializar **todas** as mutações de filiação, presença e conexões intermediadas, junto com o envio das notificações correspondentes, sob uma única exclusão mútua. Assim a ordem das notificações acompanha a ordem das mudanças, e um snapshot nunca contradiz uma notificação já enviada.

## 2. Listeners, portas e endereço anunciado

### 2.1 Portas

| Porta | Proto | Exigência |
| --- | --- | --- |
| 17301 | TCP | [P] Clientes conhecidos (e o oficial) discam o servidor de controle **e o coordenador do peer** nessa porta. Alguns clientes permitem configurar a porta do home server, mas o coordenador do peer é sempre discado em 17301, porque o endereço anunciado (`0x030001c9`) não carrega porta. Na prática, o controle tem que ficar em 17301. |
| 17302 | TCP | [I] A porta do relay é anunciada em cada op 23 (`0x010001cc`), então pode ser qualquer uma. 17302 é o valor convencional. O servidor pode anunciar uma porta diferente da que escuta (port-forward). |
| 17301–17399 | UDP | [P] Faixa fixa em todos os clientes: cada consulta UES vai para `17301 + (aleatório mod 99)`. Os 99 sockets precisam existir **em cada** host UES anunciado. |

Ajustes de socket TCP [I]: TCP_NODELAY ligado e keepalive com período de 30 s, nos listeners de controle e de relay.

### 2.2 Endereço do servidor anunciado ao cliente

O servidor anuncia um IPv4 literal (texto, nunca nome DNS) [C]:

1. o IP público configurado, se houver; senão
2. o IP local do socket TCP aceito (o endereço que o cliente discou).

Sem IP público configurado e com endereço local que não seja IPv4 (ou seja não especificado), a conexão é recusada ainda no bootstrap [I].

Onde esse endereço aparece:

| Onde | Tag | Uso pelo cliente |
| --- | --- | --- |
| op 8 (Registered) | `0x030001e2` | Home server. O cliente o guarda e faz os logins de propósito 4 nesse IP. [C] precisa ser IPv4 literal. |
| Entradas de peer (op 38, 37 e 41) | `0x030001c9` | Coordenador do peer. O cliente abre a sessão de propósito 5 nesse IP, porta 17301. Peer sem esse campo **não é elegível** para conexão [C]. |
| op 23 (oferta de relay) | `0x030001cb` | Host do relay. [C] IPv4 literal. |

Como existe um único servidor, todo peer tem o mesmo coordenador: o próprio servidor, no endereço anunciado **para quem recebe a mensagem**. Com IP público configurado é sempre o mesmo valor; sem ele, é o endereço que o destinatário discou.

O servidor oficial é multi-servidor (cada identidade tem um home server, e peers podem ter coordenadores diferentes). Um servidor único não precisa reproduzir isso.

### 2.3 Hosts UES anunciados

- Lista configurável de IPv4 roteáveis. Recusar na configuração [C]: loopback, 0.0.0.0, multicast e 255.255.255.255. Clientes descartam esses valores.
- O op 21 só leva a lista (`0x1340`) quando há **pelo menos 2** hosts configurados [I]. Clientes exigem 2 hosts distintos para usar UES [C], porque comparam as duas observações para detectar NAT dependente de destino. Com 0 ou 1 host, omitir `0x1340` desliga o UES mapeado nos clientes, e o resto continua funcionando.
- Os dois hosts podem ser dois IPs públicos da mesma máquina.
- Limites do lado cliente [C]: no máximo 32 hosts; cada texto com 2..16 bytes incluindo o NUL final.

## 3. Aceitação da conexão de controle (bootstrap)

Detalhes criptográficos: ver a spec de criptografia. Esta seção descreve a **sequência e as validações do servidor**.

### 3.1 Sequência

| # | Direção | Conteúdo | Validação do servidor |
| --- | --- | --- | --- |
| 1 | C→S | quadro de 4 bytes `03 00 00 00` | Tamanho do quadro 1..4 e conteúdo exato. Senão, fecha. |
| 2 | C→S | quadro RSession (ciphertext RSA PKCS#1 v1.5) | Tamanho do quadro ≤ 4096 e **igual à largura do módulo em bytes**. Decifragem OK. Plaintext de exatamente 76 bytes: u32 LE = 3, u32 LE = 0x4b, u32 LE = propósito ∈ {3, 4, 5}, segredo de 64 bytes. Senão, fecha. |
| 3 | S→C | quadro `03 00 00 00` | Enviado só depois de o passo 2 dar certo. |
| — | — | — | A partir daqui, CChannel com chave = 32 primeiros bytes do segredo e IVs zerados. |
| 4 | C→S | SH estado 1 (identidade) | Extrai o RID da identidade (8 bytes LE). Quadros dos passos 4–8 com até 65536 bytes. |
| 5 | S→C | SH estado 2 (N, g, salt) | Ver §3.2 para salt e verificador. |
| 6 | C→S | SH estado 3 (A) | A em [1, N). |
| 7 | S→C | SH estado 4 (B) | — |
| 8 | C→S | SH estado 5 (M1) | Compara M1 em tempo constante. Errado: fecha sem responder [I]. |
| 9 | S→C | SH estado 6 (M2) | Depois, rekey do CChannel para os 32 primeiros bytes da chave SH. As cadeias de IV continuam. |
| 10 | C→S | Login (op 20), já com a chave nova | §4. |

- O bootstrap inteiro, do passo 1 ao 10, tem prazo único de **30 s** [I]. Estourou, fecha.
- Toda falha nos passos 1–10 fecha o TCP **sem mensagem** [I]. Isso vale para lixo, quadro de tamanho 0 ou acima do limite, marcador errado, RSA inválido, propósito desconhecido, SH malformado, RID desconhecido, prova errada e Login inválido. O cliente reporta erro de autenticação ou de transporte.
- [?] Não se sabe se o servidor oficial manda algum blob de falha SH no bootstrap. Fechar a conexão é suficiente para os clientes conhecidos.
- [?] Também não se sabe se o oficial valida o campo de latência. O servidor descrito aqui só o lê e não usa.

### 3.2 Salt e verificador por propósito

| Propósito | RID aceito no SH | Salt / verificador usados pelo servidor |
| --- | --- | --- |
| 3 (registro) | **1..1000** ("seletor de bootstrap" escolhido ao acaso pelo cliente) [P]. Fora disso, fecha. | Salt **novo e aleatório** a cada conexão (16 bytes [I]). Verificador calculado na hora com a senha de bootstrap fixa do protocolo, os 9 bytes ASCII `rpassword` [P]. |
| 4 e 5 | RID de uma identidade registrada. Desconhecido, fecha. | Salt e verificador guardados no registro (§6.4). |

## 4. Login (op 20) e despacho por propósito

Depois do bootstrap, o primeiro registro tem que ser o op 20 do cliente. O servidor lê:

| Campo | Regra |
| --- | --- |
| `0x122f` → `0x03000304` (nome) | Obrigatório. Validação de nome (§4.1). Falhou, fecha. |
| `0x01000343` (latência) | Opcional, ignorado [I]. |
| `0x0200030b` (RID alvo) | **Obrigatório no propósito 5**. Ausente ou duplicado, fecha. |
| Demais campos (versão, perfil de SO, `0x01000377` etc.) | Ignorados [I]. |

Se o registro não for op 20 ou não decodificar, fecha.

Despacho:

| Propósito | Sessão | Seção |
| --- | --- | --- |
| 3 | Registro | §6 |
| 4 | Anexação (longa duração) | §7 |
| 5 | Conexão com um peer (broker) | §12 |

### 4.1 Validação de nomes (dispositivo e rede) [I]

Os clientes já impõem regras parecidas.

- Não vazio, com pelo menos um caractere que não seja espaço nem tab.
- Sem caracteres de controle: U+0000–U+001F, U+007F e U+0080–U+009F.
- No máximo **255 unidades UTF-16**. Caracteres fora do BMP contam 2. Clientes limitam nomes de rede a 1–255 unidades [C].
- O texto precisa ter o terminador `00 01` e tamanho par. Clientes rejeitam texto vazio vindo do servidor, então o servidor nunca deve mandar nome vazio [C].

Nomes de dispositivo **não** são únicos [I].

### 4.2 Filas de saída e fechamento [I]

- Cada sessão tem fila de saída limitada (4096 registros). Fila cheia: a sessão é derrubada, para que um cliente lento não segure os outros.
- Prazo de escrita: 30 s por registro.
- "Enviar e fechar": o servidor esvazia a fila, espera cerca de 200 ms para o cliente ler o último registro e só então fecha. É assim nos ops 16 e 44.

## 5. LoginComplete (op 21)

É sempre a primeira mensagem do servidor depois do Login nas sessões aceitas, nos três propósitos [P]. As exceções são as recusas imediatas: op 16 no registro limitado (§6.1) e op 44 no broker (§12.1).

| Campo | Valor |
| --- | --- |
| `0x0100025b` | ID do servidor (u32, ≠ 0) [C]. |
| `0x1340` | Só com ≥ 2 hosts UES: um `0x0e00036c` por host, IPv4 em ASCII com NUL final. |

O ID do servidor:

- é gerado uma vez (u32 aleatório e diferente de zero) e persistido [I quanto à geração, C quanto a ser ≠ 0];
- entra no preâmbulo de rendezvous TCP direto entre peers (ver a spec do canal entre peers). O iniciador só tenta TCP direto se recebeu o ID no op 21 da sua sessão de propósito 5, e o aceitante rejeita preâmbulo com ID zero [C];
- tem que ser o mesmo valor em todas as sessões. Os clientes não comparam com um valor esperado, mas um ID estável evita surpresas.

Mensagens que clientes aceitam e que o servidor descrito aqui **não** emite:

- **op 12 (redirect)**: `0x1238` → `0x1234` → `0x030001c9` (IPv4 literal). Faz o cliente refazer registro ou login em outro servidor. Com um servidor só, não há para onde redirecionar.
- **op 9 (mensagem de texto do servidor)**: formato desconhecido [?]. Clientes o toleram entre o op 21 e o op 38.

## 6. Registro (propósito 3)

### 6.1 Limite por IP de origem [I]

- Janela **deslizante de 1 hora** por IP de origem (o IP remoto do TCP). Padrão: **30 registros**; 0 significa ilimitado.
- Conta cada tentativa **aceita** pelo limitador, no momento em que é aceita (antes do op 21), mesmo que depois falhe. Tentativas recusadas não contam.
- Quando estoura, o servidor envia **op 16** com `0x010001d2 = 2`, faz "enviar e fechar" e não manda op 21. Os clientes tratam isso como falha de registro.
- [I] Fontes cujo último acerto saiu da janela podem ser esquecidas, para limitar memória.

### 6.2 Sequência

| # | S→C | Conteúdo |
| --- | --- | --- |
| 1 | op 21 | §5 |
| 2 | op 8 | `0x1233` { RID `0x020001e1`, VIP `0x01000305`, nome `0x03000304`, endereço companheiro `0x09000305`, credencial `0x0a0001c8`, home server `0x030001e2` } |

- [C] Entre o op 21 e o op 8 não pode haver outra mensagem. Clientes esperam exatamente "op 21 (ou op 12), depois op 8".
- Depois do op 8, o servidor lê e descarta o que chegar por até **15 s** e então fecha [I]. O cliente fecha sozinho depois de gravar a identidade.
- Se a criação da identidade falhar (erro de armazenamento), o servidor fecha sem op 8 [I]. O cliente fica sem saber se foi registrado. Clientes conhecidos **não** repetem o registro automaticamente nesse caso.

### 6.3 Alocação de RID e VIP

| Item | Regra |
| --- | --- |
| RID | [C] u64 ≠ 0. [I] Sorteado e **> 1000**, para nunca coincidir com seletores de bootstrap. Política sugerida: 64 bits aleatórios, mantidos os 53 bits baixos e com o bit 40 forçado a 1, o que dá um valor em [2^40, 2^53). Acima de 1000 e exato em ponto flutuante de dupla precisão. Único. |
| VIP | [P] Em **26.0.0.0/8**. [I] Os 24 bits de host são sorteados. Recusa se o **último octeto for 0 ou 255**, o que já exclui 26.0.0.0 (rede) e 26.255.255.255 (broadcast, que clientes tratam como broadcast). Único entre todas as identidades. [C] Nunca 0.0.0.0 nem 255.255.255.255. |
| Colisão | RID ou VIP já existente: sorteia de novo, até 64 tentativas [I]. Esgotou, o registro falha (§6.2). |
| Faixas reservadas | [?] Não se conhece política de faixas reservadas do servidor oficial dentro de 26.0.0.0/8. O servidor descrito aqui só exclui o último octeto 0/255. |
| Endereço companheiro | `fd fd` + 10 bytes zero + VIP (4 bytes BE), ou seja `fdfd::` com o VIP nos 32 bits finais. Ex.: VIP 26.77.130.9 = `0x1a4d8209` → `fdfd::1a4d:8209`. [C] 16 bytes e não todo zero. [P?] O prefixo `fdfd::` corresponde ao que o cliente oficial exibe. |

### 6.4 Credencial, senha e verificador

- **Credencial**: 32 bytes aleatórios, enviados uma única vez no op 8 (`0x0a0001c8`) [I]. [C] Clientes aceitam de 6 a 4096 bytes. A credencial é a "senha" binária da identidade no SH dos propósitos 4 e 5.
- **Salt**: 16 bytes aleatórios por identidade [I].
- **Verificador**: o verificador SH calculado sobre (identidade derivada do RID, credencial, salt). Fórmula na spec de criptografia.
- O servidor **guarda só o salt e o verificador**, nunca a credencial [I, recomendado]. Credencial perdida significa identidade perdida. O cliente registra outra.

### 6.5 Nome e home server

- O nome registrado é o nome do Login (§4.1), devolvido no op 8.
- O home server é o endereço anunciado (§2.2). Identidades valem só neste servidor: um cliente que antes usava o servidor oficial precisa registrar uma identidade nova aqui.

## 7. Sessão de anexação (propósito 4)

### 7.1 Abertura

Ordem das ações:

1. Se o nome do Login difere do guardado, atualiza o nome persistido (renomeação no login).
2. Atualiza o last-seen da identidade.
3. Envia **op 21**.
4. **Substituição de sessão**: se o RID já tem sessão de anexação online, a antiga:
   - sai do conjunto online e deixa de receber notificações;
   - recebe **op 16** com `0x010001d2 = 1` e passa por "enviar e fechar";
   - tem desfeitas as conexões intermediadas em que era o lado aceitante (§12.5);
   - **não** gera anúncio de offline, porque o RID continua online pela sessão nova.
5. Monta e envia o **snapshot op 38** (§7.2).
6. Marca a sessão como online/pronta. Só a partir daqui ela recebe notificações op 41/42 e ofertas op 11. [C] Entre o op 21 e o op 38 só são tolerados ops 9 e 38; clientes conhecidos abortam em qualquer outro.
7. **Anuncia a chegada** aos peers online (§7.3).

Sessões de propósito 5 não contam como presença, e um RID pode ter várias ao mesmo tempo. Só pode haver **uma** sessão de anexação por RID.

### 7.2 Snapshot op 38

Conteúdo de `0x1316`, nesta ordem [I quanto à ordem, salvo nota]:

1. `0x01000305` = VIP próprio e `0x09000305` = endereço companheiro. [C] Obrigatórios: o cliente só considera o login concluído quando recebe o op 38 com esse par (VIP ≠ 0 e ≠ broadcast, endereço de 16 bytes).
2. Uma `0x1315` por rede da qual o RID é membro, em ordem de entrada: { NID, nome da rede, **papel do próprio RID** }.
3. Para cada **outro** RID que divide alguma rede com ele (pendentes incluídos), uma única `0x1317`: { RID, nome, VIP, `0x030001c9` = endereço do servidor como visto pelo destinatário, `0x010003a0` = 1 se o peer tem sessão de anexação pronta, senão 0 }.
4. Uma `0x1318` por par (rede, outro membro): { RID, NID, papel }.

Todas as `0x1317` vêm antes de todas as `0x1318`. Clientes conhecidos aguentam outra ordem, mas esta é a natural.

O próprio RID não aparece em `0x1317` nem em `0x1318`. O papel dele vem em cada `0x1315`.

### 7.3 Presença

| Evento | Quem recebe | Mensagem |
| --- | --- | --- |
| Sessão fica pronta (login, renomeação, substituição) | Cada RID **online** que divide ≥ 1 rede com o recém-chegado, exceto ele mesmo. Uma mensagem por destinatário. | op 41: `0x131f` com uma `0x131e` **por rede compartilhada com aquele destinatário**: { NID, papel do recém-chegado nessa rede, RID, nome (atual), VIP, `0x030001c9`, `0x010003a0` = 1 }. |
| Sessão online termina (fechamento, timeout ou erro), e ainda era a sessão registrada do RID | Cada RID online que divide ≥ 1 rede, uma vez só | op 41: `0x131f` { `0x1366` { RID, `0x010003a0` = 0 } } |
| Sessão substituída | ninguém | — |

Valores de presença: 0 = offline, 1 = online. [C] Clientes consideram online também o valor **5** [?, significado desconhecido; o servidor descrito aqui não usa].

Renomeação: só acontece no login. Ela se espalha pelo upsert `0x131e` da chegada, que já leva o nome novo. Não há mensagem própria de renomeação.

Last-seen: atualizado na abertura e no fim da sessão de anexação [I]. Serve só para administração.

### 7.4 Laço da sessão

| op do cliente | Ação |
| --- | --- |
| 4 (heartbeat) | Responde **op 17** sem campos, só o opcode. |
| 43 | Busca (§9). |
| 39 | Entrada em rede (§10). |
| 52 | Gestão (§11). |
| 2, 3, 22, 28 | Registros do lado **aceitante** de uma conexão intermediada (§12.3). |
| outros | Ignorados. |

- **Idle**: nenhum registro recebido em **120 s** fecha a sessão [I]. Clientes mandam heartbeat a cada 10 s.
- Registro que não decodifica como TLV: ignorado, e a sessão continua [I].
- Falha de autenticação do CChannel (trailer ou padding inválido): fecha [I]. A cadeia CBC já estaria perdida.
- No fim da sessão: anúncio de offline (§7.3), se ainda era a sessão registrada; desfaz as conexões intermediadas em que ela era o aceitante (§12.5); atualiza o last-seen.

## 8. Modelo de redes e papéis

### 8.1 Entidade rede

| Campo | Regra |
| --- | --- |
| NID | 16 bytes aleatórios, gerados na criação [I]. [C] Clientes exigem 16 bytes. |
| Nome | Único no servidor. A comparação para unicidade e entrada é **exata** (diferencia maiúsculas) [I]. A busca não diferencia (§9). Clientes derivam a identidade SH da rede privada do nome **exato** em UTF-16LE [P]. |
| Pública / privada | Pública: entra quem quiser, sem senha. Privada: entra com senha (SH) e talvez aprovação. |
| Salt + verificador | Só redes privadas. Vêm do criador (§11.2): salt de 32 bytes e verificador SH. O servidor **nunca vê a senha** [P]. |
| Exige aprovação | Booleano, padrão desligado. Só vale para redes privadas [I]. Clientes não têm como ligar. Só a administração liga. |
| Capacidade | 0 = ilimitada (padrão). Vale para redes públicas e privadas [I]. [?] O produto oficial limita redes (o número usual citado é 150 membros), mas isso não foi verificado. |
| Criada em | Timestamp [I]. |

### 8.2 Papéis (`0x0100030a`)

| Valor | Papel | Efeito |
| --- | --- | --- |
| 0 | Pendente | Membro aguardando aprovação. Aparece nos rosters, mas clientes não o tratam como peer elegível naquela rede. O broker não intermedeia por essa rede (§12.1). Não recebe op 42 ao entrar. |
| 1 | Membro | Membro normal. |
| 2 | Admin | Membro com poderes de gestão em rede privada. |

Os valores 0/1/2 são os que os clientes interpretam: 0 = pendente; 1 e 2 = aprovado; 2 = admin, que é o que os clientes gravam depois de "conceder" [C].

Redes públicas não têm admin: quem cria pelo cliente (quando permitido) ou entra recebe papel 1, e ações de admin numa rede pública retornam erro 5 [I].

### 8.3 Criação de redes públicas [I]

Três caminhos, todos configuráveis no servidor:

1. **Administração**: comando "criar rede pública" ou lista de redes públicas garantidas na inicialização (criadas se não existirem).
2. **Auto-criação na entrada** (opção, padrão desligado): uma entrada pública (op 39 com tipo 1) num nome inexistente cria a rede pública e prossegue com a entrada.
3. **Criação pelo cliente** (opção, padrão desligado): op 52 ação 1 com tipo ≠ 0 cria rede pública, e o criador recebe papel 1. Desligada, a resposta é erro 5.

Redes públicas **não** são apagadas quando ficam vazias. Redes privadas são apagadas quando o último membro sai (§11.3).

## 9. Busca (op 43 → op 45)

Pedido: `0x1332` { ID do pedido `0x02000340` (obrigatório; ausente, o pedido é ignorado sem resposta), cursor `0x0200030f` (opcional, padrão 0), consulta `0x03000306` (opcional; ausente ou indecodificável vale consulta vazia) }.

Clientes mandam a consulta vazia como texto só com o terminador (`00 01`), e isso tem que ser aceito [C].

Semântica [I, salvo nota]:

- Só **redes públicas**. Redes privadas nunca aparecem, nem buscando o nome exato [I, coerente com o produto oficial, em que rede privada só se acessa pelo nome exato e senha].
- Casamento: a consulta é **substring** do nome, **sem diferenciar maiúsculas** (no mínimo para ASCII). Consulta vazia casa com todas.
- Ordem: por nome, crescente, em ordem binária estável.
- Paginação: página de **100** itens. O cursor é o deslocamento (offset) do primeiro item. Cursores acima de 2^31 são truncados para 2^31.
- Contagem: total de filiações da rede, online ou não.

Resposta op 45: `0x1334` { ID do pedido (eco), `0x0200030f` = **próximo cursor**, depois uma `0x1333` { nome, `0x01000341` = contagem } por item }.

- O próximo cursor é `cursor + itens devolvidos` se houver mais itens, ou **0** se esta for a última página [C: clientes tratam 0 como "fim"].
- Erro interno: responde com lista vazia e cursor 0.

## 10. Entrada em rede (op 39 → 40 / 37 / 42)

### 10.1 Pedido novo × continuação

O op 39 traz `0x131c`. O servidor separa os casos:

- **Com** nome (`0x03000306`): é um pedido novo. ID do pedido `0x02000340` obrigatório (ausente, ignora). Sequência `0x010003be` opcional (0 se ausente). Tipo `0x0b00033f`: 1 = pública; qualquer outro valor = privada (clientes mandam 0). Blob SH `0x0a00030e` opcional.
- **Sem** nome: é a **continuação** de uma entrada privada. Só traz a sequência e o blob SH (§10.4).

### 10.2 Decisão para pedido novo

As respostas op 40 levam `0x131c` { status `0x02000303` (u64), ID do pedido, sequência, [blob SH] }. As respostas op 37 de erro levam `0x131a` { ação = 2, ID do pedido, erro `0x010001d2` }. A resposta de entrada **não** leva contexto.

| Situação | Resposta |
| --- | --- |
| Nome inválido (§4.1) | op 40 status **1** |
| Rede inexistente, pedido público, auto-criação ligada | Cria a rede pública e segue como entrada pública. |
| Rede inexistente, pedido público, auto-criação desligada | op 37 erro **2** |
| Rede inexistente, pedido privado | op 40 status **1** |
| Pedido público para rede **privada** | op 40 status **2** (precisa de senha) |
| Pedido privado para rede **pública** | op 40 status **3** |
| Pública | Conclui a entrada (§10.5). |
| Privada sem blob SH | op 40 status **4** |
| Privada com blob SH malformado | op 40 status **4** |
| Privada com blob OK | Inicia a SH (§10.3). |
| Erro interno | op 37 erro **1** |

[C] Clientes tratam **qualquer status ≠ 0** como recusa e só exibem o valor. Os números 1–4 são [I]/[?].

### 10.3 O servidor como verificador SH (rede privada)

O servidor faz o papel de **servidor SH** com:

- identidade: a "identidade da rede", um CRC-64 do nome exato em UTF-16LE (definição na spec de criptografia), usada no lugar do RID;
- salt e verificador: os guardados na criação.

Troca, toda dentro de op 39 (cliente) e op 40 (servidor), com status 0:

| Passo | Cliente (op 39) | Servidor (op 40, status 0) |
| --- | --- | --- |
| 1 | pedido novo com blob SH estado 1 (identidade da rede) | blob SH estado 2 (N, g, salt). A identidade do blob tem que bater com a identidade da rede; se não bater, é blob malformado (status 4). |
| 2 | continuação com blob estado 3 (A) | blob estado 4 (B) |
| 3 | continuação com blob estado 5 (M1) | blob estado 6 (M2), seguido da conclusão da entrada (§10.5) |

- O servidor guarda o estado SH **por sessão**, indexado pela **sequência** do pedido, com validade de **60 s** a partir do passo 1 [I]. Estados vencidos são descartados.
- Continuação com sequência desconhecida ou vencida: ignorada, sem resposta.
- **Falha** nos passos 2 ou 3 (A inválido, M1 errado, que é senha errada, ou blob malformado): op 40 com **status 0** e o **blob de falha SH**, o registro de índice com estado 0 (`10 00 00 04 00 00 00 00`). O estado é descartado [C: clientes reconhecem exatamente esse blob como "senha errada"].
- Todas as respostas op 40 da troca repetem o ID do pedido e a sequência do passo 1. [C] Clientes também aceitam op 40 sem essas correlações, mas incluí-las evita ambiguidade.
- [C] O cliente só aceita a conclusão (op 37) depois de verificar o M2. Por isso o op 40 com M2 vem **antes** do op 37.

### 10.4 Continuação

Só a sequência identifica a continuação. O nome não é reenviado. A rede é a gravada no estado SH. Se a rede sumiu entre o passo 1 e a conclusão, a resposta é op 37 erro 2.

### 10.5 Conclusão da entrada (pública ou privada)

1. Se o RID **já é membro**: mantém o papel atual, sem checar capacidade e sem notificar ninguém. Segue para o passo 4.
2. Se não é: **capacidade** > 0 e contagem atual ≥ capacidade gera op 37 erro **20**.
3. Papel do novo membro:
   - rede pública: **1**;
   - rede privada sem nenhum membro: **2** (rede órfã adota o primeiro membro) [I];
   - rede privada com aprovação exigida: **0**;
   - caso contrário: **1**.

   Grava a filiação.
4. Envia **op 37**: `0x131a` { ação = 2, ID do pedido, `0x1316` { `0x1315` { NID, nome, **papel do próprio RID** }, depois o roster da rede **sem o próprio RID** (as `0x1317` dos outros membros e depois as `0x1318` deles, como em §7.2) } }.
   [C] A `0x1315` tem que trazer o nome **exatamente** como pedido e o papel do próprio RID: é por ele que o cliente sabe se ficou pendente (0) ou aprovado (1/2).
5. Se o papel ≠ 0: envia **op 42 (JoinApproved)**: `0x131f` com uma `0x131e` { NID, RID, papel } por membro **não pendente** da rede, ele mesmo incluído.
   [C] Clientes conhecidos só dão a entrada aprovada por concluída quando recebem um op 42 que contenha o NID dessa rede. O op 37 e o op 42 podem chegar em qualquer ordem, mas o 37 vem antes por convenção.
6. Se era membro novo: notifica cada membro **online** da rede, exceto o próprio, com op 41: `0x131f` { `0x131e` { NID, papel do novo membro, RID, nome, VIP, `0x030001c9`, `0x010003a0` = 1 } }. Pendentes também são anunciados, com papel 0.

## 11. Gestão de redes (op 52 → op 37)

### 11.1 Pedido e resposta

Pedido: `0x1319` { ação `0x0100030c`, ID do pedido `0x02000340`, contexto `0x0100034a`, campos da ação }. Falta qualquer um dos três primeiros: o pedido é ignorado sem resposta [I].

Resposta (sempre op 37, só para quem pediu): `0x131a` { ação (eco), ID do pedido (eco), contexto (eco), campos extras, [`0x010001d2` = erro, por último] }.

[C] Clientes conferem ação, ID do pedido e contexto nas ações ≠ entrada. Conferem também o NID (sair, excluir, ações sobre membro) e o RID alvo (ações sobre membro), exceto quando há erro: nesse caso basta o código.

Extras por ação:

| Ação | Extras no sucesso | Extras no erro |
| --- | --- | --- |
| 1 criar | `0x1315` { NID, nome, papel do criador } | nenhum |
| 3 sair, 7 excluir | NID | NID (quando já validado; ver ordem abaixo) |
| 4 expulsar, 8 conceder admin, 9 revogar admin | NID, RID alvo | NID e RID alvo (quando já lidos) |

### 11.2 Criar (ação 1)

| Verificação, em ordem | Erro |
| --- | --- |
| `0x1314` ausente ou malformado | 7 |
| Nome ausente ou inválido (§4.1) | 7 |
| Já existe rede com esse nome (comparação exata) | 6 |
| Tipo `0x0b000308` (padrão 0) = 0, ou seja privada: blob `0x0a000307` ausente | 7 |
| Blob inválido: formato `u32 LE = 32` + salt (32 bytes) + verificador (1..largura de N bytes); tamanho total entre 37 e 36 + largura de N; verificador como inteiro em [1, N) | 7 |
| Tipo ≠ 0 (pública) com criação pública pelo cliente desligada | 5 |
| Erro interno | 1 |

No sucesso: cria a rede (privada: salt e verificador do blob, aprovação desligada, capacidade ilimitada; pública: sem verificador). Grava o criador como membro (privada: papel **2**; pública: papel **1**). Responde com a `0x1315`.

Ninguém é notificado: não há outros membros.

[C] O nome na `0x1315` tem que ser o mesmo pedido.

### 11.3 Ações sobre uma rede existente

Verificações comuns, nesta ordem, para as ações 3, 4, 7, 8, 9 e para qualquer ação desconhecida:

| Verificação | Erro | Extras |
| --- | --- | --- |
| NID `0x0d000309` ausente ou ≠ 16 bytes | 7 | nenhum |
| Rede não existe | 2 | NID |
| Quem pede não é membro (pendente **conta** como membro) | 3 | NID |
| Erro interno | 1 | NID |

Depois disso, por ação ("admins" = número de membros com papel 2 na rede; "membros" inclui pendentes):

#### Sair (3)

| Regra | Resultado |
| --- | --- |
| Rede privada, quem pede é admin, admins = 1 **e** membros > 1 | erro **19** (último admin) |
| Senão | Remove a filiação. Se a rede é privada e ele era o único membro, **apaga a rede**, sem notificação. Se não, op 41 { `0x131d` { RID de quem saiu, NID } } para cada membro **restante** online. Responde com o NID. |

Redes públicas: qualquer um sai, e a rede fica, mesmo vazia. Pendente pode sair de rede privada.

[C] Um cliente conhecido trata o erro 19 de forma especial na saída: orienta o usuário a passar o papel de admin a outro membro ou a excluir a rede.

#### Excluir (7)

| Regra | Resultado |
| --- | --- |
| Rede pública **ou** quem pede não é admin | erro **5** |
| Senão | Apaga a rede, com todas as filiações e o verificador. Envia op 41 { `0x132e` { NID } } para cada ex-membro online **exceto quem pediu**. Responde com o NID. |

#### Expulsar (4), conceder admin (8), revogar admin (9)

| Verificação, em ordem | Erro | Extras |
| --- | --- | --- |
| RID alvo `0x020001e1` ausente | 7 | NID |
| Rede pública **ou** quem pede não é admin | **5** | NID, alvo |
| Alvo não é membro | 3 | NID, alvo |
| (4) alvo = quem pede | 7 | NID, alvo |
| (9) alvo tem papel 2 **e** admins = 1 (vale para revogar a si mesmo) | **19** | NID, alvo |

Efeitos no sucesso:

| Ação | Efeito | Notificação (op 41, `0x131f`) | Destinatários |
| --- | --- | --- | --- |
| 4 expulsar | Remove a filiação do alvo. A notificação sai **antes** da remoção, para o próprio expulso também recebê-la. | `0x131d` { RID alvo, RID de quem agiu, NID } | todos os membros online da rede (alvo incluído), **exceto quem agiu** |
| 8 conceder | Papel do alvo vira **2**, qualquer que fosse antes, pendente inclusive. | `0x1318` { RID alvo, RID de quem agiu, NID, papel = 2 } | todos os membros online da rede, exceto quem agiu |
| 9 revogar | Papel do alvo vira **1**. **Revogar admin de um pendente é aprovar**: 0 vira 1. | `0x1318` { RID alvo, RID de quem agiu, NID, papel = 1 } | idem |

Depois responde com NID e RID alvo.

Detalhes:

- Admin pode expulsar outro admin [I]. Quem age continua admin, então a rede nunca fica sem admin assim.
- Conceder ou revogar para o mesmo papel é idempotente, e mesmo assim notifica [I].
- Quem agiu **não** recebe o op 41. Clientes atualizam o próprio estado pela resposta op 37: expulsar remove o membro; conceder grava 2; revogar grava 1 [C].
- Nos eventos `0x131d` e `0x1318`, o **primeiro** RID é o membro afetado e o segundo, opcional, é quem agiu [C: clientes aceitam 1 ou 2 RIDs e usam o primeiro].
- Aprovação: não há ação própria de "aprovar" no conjunto de ações usado pelos clientes conhecidos. A convenção é revogar admin de um pendente. [?] O cliente oficial pode ter outra ação de aprovação, desconhecida. Um servidor novo pode aceitar as duas formas, se ela for descoberta.
- [?] Opcional: enviar também **op 42** ao alvo aprovado (com os membros não pendentes) ajudaria clientes que esperam "JoinApproved". Clientes conhecidos se viram só com o `0x1318`, e um op 42 extra é inofensivo para eles.
- Mudanças de filiação **não** derrubam conexões intermediadas nem canais entre peers já abertos. Os clientes reavaliam a elegibilidade pelos eventos.

#### Ação desconhecida

Erro **7** com NID, mas só **depois** das verificações comuns. Ação desconhecida com NID inválido resulta em 7 sem extras; com rede inexistente, em 2.

### 11.4 Tabela de códigos de erro (`0x010001d2` no op 37)

| Código | Uso | Status |
| --- | --- | --- |
| 1 | Erro interno (armazenamento) | [I]/[?] |
| 2 | Rede não encontrada | [I]/[?] |
| 3 | Não é membro (quem pede ou o alvo) | [I]/[?] |
| 5 | Permissão: ação de admin por não admin, ou ação de admin em rede pública; criação pública desligada | [?], provavelmente alinhado com o oficial |
| 6 | Nome de rede já existe | [I]/[?] |
| 7 | Pedido inválido (campo ausente ou malformado, expulsar a si mesmo, ação desconhecida) | [I]/[?] |
| 19 | Regra do último admin | [C]: um cliente conhecido o reconhece especificamente |
| 20 | Rede cheia (capacidade) | [I]/[?] |

[C] Clientes tratam **qualquer** erro como falha e só exibem o código, exceto o 19.

### 11.5 Resumo: broadcasts por mudança

| Mudança | Mensagem | Quem recebe | Quem não recebe |
| --- | --- | --- | --- |
| Sessão de anexação fica pronta | op 41 `0x131e` (uma por rede compartilhada, estado 1) | peers online que dividem rede | o próprio |
| Sessão de anexação termina | op 41 `0x1366` (estado 0) | peers online que dividem rede | — |
| Novo membro (entrada) | op 41 `0x131e` (com o papel dele) | membros online da rede | o próprio |
| Entrada aprovada (papel ≠ 0) | op 42 (membros não pendentes) | só quem entrou | — |
| Saída | op 41 `0x131d` { quem saiu, NID } | membros restantes online | quem saiu |
| Saída do último membro de rede privada | nada (a rede é apagada) | — | — |
| Exclusão da rede | op 41 `0x132e` { NID } | ex-membros online | quem excluiu |
| Expulsão | op 41 `0x131d` { alvo, autor, NID } | membros online, **alvo incluído** | autor |
| Conceder ou revogar admin (aprovação incluída) | op 41 `0x1318` { alvo, autor, NID, papel } | membros online, alvo incluído | autor |
| Criação de rede | nada | — | — |
| Mudança feita pela administração local | nada [I]: clientes online só veem depois de reconectar | — | — |

## 12. Broker de conexões (propósito 5)

### 12.1 Elegibilidade e recusa

Depois do Login de propósito 5 (com `0x0200030b` = RID alvo), o servidor verifica:

1. o alvo tem sessão de anexação **pronta**;
2. o alvo ≠ quem pede;
3. os dois são membros **não pendentes** (papel ≠ 0) de **pelo menos uma mesma rede**, pública ou privada.

O iniciador **não** precisa estar com sessão de anexação online [I]. Os clientes conhecidos sempre estão.

Se alguma falhar: envia **op 44** { `0x020001e1` = RID alvo } como **primeira** mensagem (sem op 21) e faz "enviar e fechar".

[?] O servidor oficial pode usar op 44 também na sessão de anexação, para recusar pedidos de relay do aceitante. Clientes conhecidos aguentam isso, mas o servidor descrito aqui não faz.

### 12.2 Aceitação: NewConnection (op 11) para os dois lados

1. Gera **CID**: u64 aleatório, ≠ 0 e único entre as conexões ativas [C: ≠ 0].
2. Gera o **segredo compartilhado**: 32 bytes aleatórios [I; C: entre 6 e 1024 bytes]. É a "senha" com que os dois peers fazem a SH mútua no canal entre eles.
3. Registra a conexão: lado 0 = sessão de propósito 5 do iniciador; lado 1 = sessão de anexação do aceitante.
4. Para o iniciador: **op 21** (com ID do servidor, §5) e depois **op 11** { CID `0x020001c1`, `0x1235` { RID = **alvo**, segredo `0x0a0001cd` } }.
5. Para o aceitante, na sessão de anexação: **op 11** { CID, `0x1235` { RID = **iniciador**, mesmo segredo } }.

[C] O iniciador confere que o RID do op 11 é o alvo que pediu e rejeita um segundo op 11 na mesma sessão.

### 12.3 Repasse de registros

Origem dos registros:

- **Iniciador**: chegam pela sessão de propósito 5. Precisam trazer `0x020001c1` = CID desta conexão, senão são ignorados. O op 4 nessa sessão é **ignorado, sem resposta** [I]. Outros ops também são ignorados.
- **Aceitante**: chegam pela sessão de anexação, com `0x020001c1`. A conexão tem que existir e o aceitante dela tem que ser **esta** sessão, senão ignora.

Notação: X = lado que mandou, Y = o outro lado. Toda mensagem repassada leva `0x020001c1` = CID.

| op de X | O servidor guarda | O servidor envia a Y |
| --- | --- | --- |
| **2** (pedido de candidatos TCP; com `0x1230`, também anúncio) | Marca X como "pediu". Se há `0x1230`, os candidatos de X passam a ser a **lista filtrada** (abaixo), marcada como "não enviada". Um anúncio novo substitui o anterior. | Para cada direção (X→Y e Y→X): se o destino já "pediu", a origem tem lista e ela ainda não foi enviada, manda **op 6** { CID, `0x1236` { entradas `0x127d` } } ao destino e marca como enviada. |
| **28** (candidatos UDP locais, `0x127b`) | Se o corpo traz nonce `0x0100020a` ≠ 0, grava como nonce de X. Sem `0x127b`, ignora. | **op 29** { CID, `0x127c` = corpo de `0x127b` **byte a byte** }. Sem condição de "pediu". |
| **3** (endpoint mapeado via UES, `0x1231`) | Nonce ≠ 0 no corpo vira nonce de X. Exige IP `0x030001c4` e porta `0x010001c5`, senão ignora. | **op 7** { CID, `0x1237` { IP, porta, `0x0100020a` = **nonce do aceitante** (se já conhecido e ≠ 0) } }. Os outros campos de `0x1231` são descartados. |
| **22** (pedido de relay) | Na primeira vez, emite o par de tickets da conexão (§13.1). | **op 23** para **X** { CID, `0x123f` { host `0x030001cb` = endereço anunciado a X (§2.2), porta `0x010001cc` = porta anunciada do relay, ticket `0x090001ca` = ticket do lado X } }. Se X é o **iniciador** e o aceitante ainda não recebeu ticket, manda op 23 também ao aceitante, com o ticket dele. |

#### Lista filtrada de candidatos TCP

O servidor acrescenta o endereço público observado do anunciante:

1. Guarda as entradas `0x127d` do anúncio **como vieram**, na ordem, **até 32**. Entradas que não decodificam como TLV são puladas.
2. Anota os IPs em texto (`0x030001c2`) já presentes e a porta (`0x010001c3`) da **primeira** entrada que tiver porta.
3. Acrescenta a entrada { `0x030001c2` = IP público observado, `0x010001c3` = primeira porta } quando:
   - a lista tem de 1 a 31 entradas;
   - existe primeira porta;
   - o IP de origem do TCP **da sessão de controle do anunciante** é IPv4 unicast global e **não** é privado RFC 1918 (fora loopback, link-local, multicast e 0.0.0.0);
   - esse IP ainda não está na lista.

   Para o aceitante, a sessão de controle é a de anexação; para o iniciador, a de propósito 5.
4. Anúncio sem nenhuma entrada válida gera lista vazia, e o op 6 é enviado com `0x1236` vazio.

Motivo [I]: o par com port-forward ou NAT que preserva porta fica alcançável no IP público, na mesma porta que anunciou.

Limites do lado cliente [C]:

- mais de **32** entradas `0x127d` num op 6 faz um cliente conhecido rejeitar a mensagem inteira, então o servidor nunca passa de 32;
- outro cliente conhecido usa só as **4 primeiras**, então o endereço acrescentado no fim pode ser ignorado por ele.

#### Nonce UDP

- [C] O **iniciador** exige `0x0100020a` com valor 1..65535 no op 7. Sem isso, descarta o candidato mapeado. O aceitante não exige.
- Quem gera o nonce é o **aceitante**, que o manda no próprio op 28 e/ou op 3. O iniciador manda op 28 sem nonce.
- Por isso o servidor usa o nonce do aceitante nos op 7 das **duas** direções. Se o op 3 do iniciador chegar antes de qualquer nonce do aceitante, o op 7 vai sem nonce [I]. O aceitante não precisa dele.

#### Relay pedido por quem

- Clientes conhecidos: o iniciador manda op 22 logo depois do op 11. Por isso o servidor também entrega o ticket do aceitante nesse momento.
- O aceitante pode pedir sozinho (op 22 na sessão de anexação), por exemplo depois de ~2 s sem sucesso direto. Recebe só o próprio ticket.
- Pedidos repetidos reenviam os **mesmos** tickets da conexão [I]. Um ticket já usado ou vencido não funciona mais no relay.

### 12.4 Quem fala com quem

- O broker só intermedeia pares que dividem uma rede onde **ambos** são não pendentes (§12.1).
- Depois de aceita, a conexão não é reavaliada: expulsar ou mudar papel no meio do caminho não a desfaz [I].
- Os candidatos e tickets só vão para os dois lados da conexão, identificados pelo CID e pela sessão.

### 12.5 Ciclo de vida

| Evento | Efeito |
| --- | --- |
| A sessão de propósito 5 do iniciador fecha (cliente fecha, erro, idle de **30 min**) | A conexão é esquecida. O aceitante **não** é avisado e abandona a oferta por timeout próprio (cerca de 15–40 s nos clientes conhecidos). |
| A sessão de anexação do aceitante fecha ou é substituída | Todas as conexões em que ela era o aceitante são esquecidas, e a sessão de propósito 5 do iniciador é **fechada** sem mensagem. |
| Desligamento do servidor | Fecha tudo. |

Tickets de relay já emitidos continuam válidos até vencer, mesmo que a conexão seja esquecida [I].

Limites [I]: não há limite de conexões simultâneas por RID nem global. Recomenda-se impor um.

## 13. Relay (TCP)

### 13.1 Emissão de tickets

- Por conexão intermediada, um **par** de tickets: um para o lado 0, outro para o lado 1. Cada ticket tem **256 bytes aleatórios** [C: clientes exigem exatamente 256].
- Validade: **2 min** a partir da emissão [I]. Tickets vencidos são limpos oportunamente.
- Cada ticket serve **uma vez**.

### 13.2 Protocolo no socket de relay

Nada aqui é cifrado pelo servidor: o hello e as respostas são TLV em claro, em quadros de 4 bytes BE. Depois do pareamento, os peers fazem a própria SH e o CChannel por cima do fluxo emendado (ver a spec do canal entre peers).

| # | Direção | Conteúdo | Regra |
| --- | --- | --- | --- |
| 1 | C→R | quadro { `0x010001df` = 1, `0x0100032b` = 2, `0x090001ca` = ticket } | Tem que chegar em até **15 s**, em quadro de 1..65536 bytes. O servidor só exige `0x010001df` = 1 e o ticket. |
| 2a | R→C | quadro { `0x010001df` = **3** } e fecha | Ticket ausente, desconhecido, já usado ou vencido, ou hello malformado. |
| 2b | — | espera | Ticket válido e o parceiro ainda não chegou: aguarda até **75 s** [I]. Venceu, fecha sem mensagem. |
| 3 | R→ambos | quadro { `0x010001df` = **2** } | Quando o segundo lado chega com o outro ticket do par: primeiro para quem esperava, depois para quem chegou. |
| 4 | ↔ | splice | A partir daí os bytes passam crus nos dois sentidos, sem olhar quadros. Quando um sentido termina (EOF ou erro), fecha os dois sockets. |

- [C] O cliente só considera o relay pronto quando recebe `0x010001df = 2`. Clientes conhecidos esperam o pareamento por cerca de 25 s ou mais e começam a SH logo depois.
- Sem limite de banda e sem idle timeout durante o splice [I], só o keepalive TCP. Recomenda-se impor limites.
- O pareamento usa o par, não o lado: os dois tickets de uma conexão casam um com o outro. Como cada ticket serve uma vez, o mesmo lado não consegue entrar duas vezes.

## 14. UES (UDP)

### 14.1 Sockets

Para **cada** host UES configurado, um socket UDP ligado a **esse IP específico** em **cada** porta de 17301 a 17399.

[C] A resposta precisa sair do mesmo IP:porta para onde o cliente mandou a consulta, porque o cliente casa a resposta pelo endereço de origem. Um socket em 0.0.0.0 não garante isso numa máquina com vários IPs.

### 14.2 Formato

| | Bytes | Conteúdo |
| --- | --- | --- |
| Consulta (C→S) | exatamente 20 | `00 01` `00 00` + ID de transação (16 bytes) |
| Resposta (S→C) | 32 | `01 01` `00 0c` + ID de transação (eco, 16 bytes) + `00 01` `00 08` `00` `01` + porta de origem observada (2 bytes BE) + IPv4 de origem observado (4 bytes) |

É uma *Binding Response* no estilo STUN clássico: tipo 0x0101, tamanho dos atributos 12, um atributo MAPPED-ADDRESS (tipo 1, tamanho 8, família 1 = IPv4), **sem** magic cookie e **sem** XOR.

Regras do servidor [I]:

- descarta datagramas que não tenham exatamente 20 bytes, que não comecem por `00 01 00 00` ou cuja origem não seja IPv4;
- responde uma vez por consulta e não guarda estado.

Validação no cliente [C]:

- tipo 0x0101;
- ID de transação igual;
- campo de tamanho = total − 20;
- exatamente um MAPPED-ADDRESS de tamanho 8 e família 1;
- porta ≠ 0;
- IP que não seja 0.0.0.0, multicast nem broadcast.

Os clientes reenviam a consulta (por exemplo em 0, 400, 900 e 1500 ms) e desistem por volta de 2,5 s.

## 15. Timeouts e limites (consolidado)

| Item | Valor | Status |
| --- | --- | --- |
| Bootstrap completo (marcador → Login) | 30 s | [I] |
| Quadro do marcador / do RSession / do SH e do Login / pós-login | ≤ 4 / ≤ 4096 / ≤ 65536 / ≤ 4 MiB bytes | [I]; 4 MiB é o máximo dos clientes [C] |
| Idle da sessão de anexação | 120 s (clientes mandam heartbeat a cada 10 s) | [I] |
| Idle da sessão de propósito 5 | 30 min | [I] |
| Espera depois do op 8 | 15 s | [I] |
| Prazo de escrita por registro | 30 s | [I] |
| Fila de saída por sessão | 4096 registros; estourou, derruba | [I] |
| Espera antes de fechar em "enviar e fechar" | ~200 ms | [I] |
| Estado de entrada privada pendente | 60 s, por sequência e por sessão | [I] |
| Limite de registros | 30 por IP por hora (deslizante); 0 = ilimitado | [I] |
| Página de busca | 100 itens; cursor ≤ 2^31 | [I] |
| Candidatos TCP repassados | ≤ 32 entradas | [C] |
| Ticket de relay | 256 bytes; validade 2 min; uso único | 256 [C]; resto [I] |
| Hello do relay | 15 s | [I] |
| Espera pelo parceiro no relay | 75 s | [I] |
| Keepalive TCP | 30 s | [I] |
| Segredo da conexão | 32 bytes (clientes: 6..1024) | [I]/[C] |
| Credencial | 32 bytes (clientes: 6..4096) | [I]/[C] |
| Nomes | 1..255 unidades UTF-16, sem controle | [I]/[C] |

Timeouts **do cliente** que o servidor precisa respeitar, segundo clientes conhecidos [C]:

- operação de rede: 20–35 s até o op 37 (depois disso o cliente reconecta);
- registro completo: 60–90 s;
- espera pelo op 11 e pelos candidatos na sessão de propósito 5: cerca de 30 s;
- oferta de entrada no aceitante: 15–40 s.

## 16. Persistência

### 16.1 O que guardar

| Entidade | Campos | Invariantes |
| --- | --- | --- |
| Configuração do servidor | chave RSA privada; ID do servidor (u32) | gerados uma vez e nunca trocados sem querer: trocar a chave invalida o módulo distribuído aos clientes |
| Identidade | RID; nome; VIP; endereço companheiro (16 bytes); salt; verificador; criada em; visto por último | RID único; VIP único; o endereço companheiro deriva do VIP; a credencial **não** é guardada |
| Rede | NID (16 bytes); nome; pública?; salt e verificador (só privadas); exige aprovação?; capacidade; criada em | NID único; nome único (comparação exata); rede privada sempre tem salt de 32 bytes e verificador em [1, N) |
| Filiação | NID; RID; papel (0/1/2); entrou em | par (NID, RID) único; apagar rede apaga as filiações dela; apagar identidade apaga as filiações dela; rosters em ordem de entrada e depois de RID |

Não persistir: sessões, presença, conexões intermediadas, tickets, estados SH de entrada e contadores do limitador.

### 16.2 Chave RSA e módulo

- Gerada na primeira execução: **2048 bits** [I], **e = 65537** [P]. [C] Clientes aceitam módulos de 87 a 1024 bytes de largura, ímpares e com e fixo em 65537.
- Formato de armazenamento: livre [I], por exemplo PKCS#1 DER.
- O servidor exporta o **módulo público** como bytes big-endian crus, sem cabeçalho [C: é o formato de "arquivo de módulo" que clientes conhecidos carregam]. Um zero à esquerda é tolerado. Junto com o IPv4 do servidor, é o que o cliente precisa para usar um servidor próprio.
- O cliente oficial traz embutido o módulo do servidor oficial. Apontá-lo para um servidor próprio exige trocar o módulo, o que está fora do escopo do protocolo [?].
- O arquivo de estado contém a chave privada e os verificadores. Criar com permissão só para o dono (0600, diretório 0700) e apertar permissões frouxas ao abrir [I, recomendado].

### 16.3 ID do servidor

u32 aleatório ≠ 0, gerado na primeira execução e persistido (4 bytes) [I quanto ao sorteio; C quanto a ≠ 0].

## 17. Capacidades administrativas (lista)

Um servidor próprio precisa oferecer, por exemplo em linha de comando sobre o armazenamento:

**Execução e configuração**

- Endereços de escuta do controle e do relay.
- Porta anunciada do relay.
- IP público anunciado.
- Hosts UES (repetível).
- Redes públicas garantidas na inicialização.
- Liga/desliga a auto-criação de rede pública na entrada.
- Liga/desliga a criação de rede pública pelo cliente.
- Limite de registros por IP por hora.
- Tamanho da chave RSA na primeira geração.
- Caminho do arquivo de estado.
- Caminho de exportação do módulo.
- Log verboso.

**Chave**

- Exportar o módulo público (arquivo de bytes crus).

**Redes**

- Listar redes (nome, NID, tipo, número de membros, aprovação, capacidade).
- Criar rede pública, com capacidade opcional.
- Excluir rede.
- Alterar "exige aprovação" e capacidade.
- Listar membros de uma rede (RID, nome, VIP, papel).
- Definir o papel de um RID numa rede (pendente/membro/admin). Se ele não é membro, vira membro com esse papel.
- Remover um membro.

**Identidades**

- Listar identidades (RID, nome, VIP, criada em, visto por último).
- Excluir identidade, junto com as filiações dela.

Comportamento [I]: o servidor em execução lê aprovação, capacidade e redes novas na hora. Mudanças de filiação feitas pela administração **não** geram notificações, e clientes online só as veem quando reconectam. Uma implementação nova pode notificar, emitindo os mesmos eventos de §11.5.

## 18. Exigido × escolha de implementação

### 18.1 O mínimo para clientes funcionarem [P]/[C]

1. Controle em TCP 17301; bootstrap exato (§3); senha de bootstrap `rpassword` com seletores 1..1000.
2. op 21 primeiro, com ID ≠ 0; no propósito 3, op 8 logo depois; no propósito 4, op 38 com VIP e endereço companheiro antes de qualquer op 41/42/11.
3. Endereços anunciados como IPv4 literal; `0x030001c9` presente nas entradas de peer.
4. VIP em 26.0.0.0/8 (≠ .0 e .255 no fim); endereço companheiro de 16 bytes.
5. Papéis 0/1/2 com a semântica de §8.2.
6. Entrada: op 37 com `0x1315` (nome exato e papel próprio); op 42 com o NID se aprovado; SH privada dentro de 39/40 com o blob de falha `10000004 00000000` para senha errada.
7. Respostas de gestão ecoando ação, ID do pedido, contexto, NID e alvo.
8. Broker: op 11 com CID ≠ 0 e segredo de 6..1024 bytes; op 6 com ≤ 32 candidatos; op 7 com o nonce do aceitante para o iniciador; op 23 com ticket de 256 bytes.
9. Relay respondendo `0x010001df = 2` aos dois lados e emendando bytes crus.
10. UES em 17301–17399 em ≥ 2 IPs, resposta de 32 bytes saindo do IP:porta consultado.

### 18.2 Livres [I]

- Geração de RID, NID, CID, segredos e tickets (desde que sejam aleatórios e únicos).
- Política de faixa de VIP dentro de 26/8.
- Limites, timeouts e tamanhos de fila.
- Ordem interna de campos não verificada.
- Códigos de status de entrada (1–4) e de erro (exceto 19).
- Motivos do op 16 (1 = substituída, 2 = limite de registro).
- Auto-criação e criação pública pelo cliente.
- Aprovação, capacidade e formato de armazenamento.

## 19. Lacunas e incertezas

| Tema | Situação |
| --- | --- |
| Códigos de erro e de motivo do servidor oficial | Só o 19 é reconhecido especificamente por cliente conhecido. Os outros números (1, 2, 3, 5, 6, 7, 20; status 1–4; motivos 1 e 2 do op 16) não foram verificados contra o oficial. |
| Estado de presença 5 | Clientes o tratam como online. Significado desconhecido. |
| op 9 (texto do servidor) | Formato desconhecido. Não emitido. |
| op 12 (redirect) | Formato parcialmente conhecido (§5). Não emitido. |
| `0x1323` (upsert de rede em op 41) | Clientes reconhecem (por exemplo para renomear rede). Não emitido. |
| Aprovação de pendente | Feita pela convenção "revogar admin". A ação do cliente oficial, se houver outra, é desconhecida. |
| Ticket de relay para o aceitante | O servidor descrito aqui entrega quando o iniciador pede. O oficial aparentemente **não** entrega e pode recusar (op 44) o pedido do aceitante. Os dois comportamentos são aceitos pelos clientes conhecidos. |
| Falha de SH no bootstrap | Aqui só fecha. Não se sabe se o oficial manda blob de falha. |
| Faixas reservadas do VIP, capacidade padrão (150?) | Não verificadas no oficial. |
| Busca sem diferenciar maiúsculas fora de ASCII | Comportamento do oficial desconhecido. Aqui o mínimo garantido é ASCII. |
| Servidor oficial multi-servidor | Home server e coordenador por identidade não são reproduzidos. Com servidor único, todos apontam para o próprio servidor. |

## 20. Exemplos em hex

Todos gerados para esta spec, com valores fictícios. Os blocos são agrupados por TLV, sem o quadro de 4 bytes nem a cifragem do CChannel, exceto onde indicado.

**Heartbeat: resposta op 17**

```
00000004 01000320 00000011
```

**op 16 com motivo 1 (sessão substituída)**

```
00000004 01000320 00000010
00000004 010001d2 00000001
```

**op 21 com ID do servidor 0x5eed1234 e hosts UES 203.0.113.7 e 203.0.113.8**

```
00000004 01000320 00000015                    op 21
00000004 0100025b 5eed1234                    ID do servidor
00000028 00001340                             lista UES (40 bytes)
  0000000c 0e00036c 3230332e302e3131332e3700  "203.0.113.7\0"
  0000000c 0e00036c 3230332e302e3131332e3800  "203.0.113.8\0"
```

**op 44: recusa de broker para o RID 0x00000123456789ab**

```
00000004 01000320 0000002c
00000008 020001e1 00000123456789ab
```

**op 41: RID 0x00000123456789ab ficou offline**

```
00000004 01000320 00000029
00000024 0000131f
  0000001c 00001366
    00000008 020001e1 00000123456789ab
    00000004 010003a0 00000000
```

**op 40: entrada pública numa rede privada (status 2), pedido 5, sequência 9**

```
00000004 01000320 00000028
0000002c 0000131c
  00000008 02000303 0000000000000002
  00000008 02000340 0000000000000005
  00000004 010003be 00000009
```

**Blob de falha SH (valor de `0x0a00030e` num op 40 com status 0)**

```
10000004 00000000
```

**op 37: sair recusado pela regra do último admin (pedido 12, contexto 12, NID 0f1e…f0)**

```
00000004 01000320 00000025
0000004c 0000131a
  00000004 0100030c 00000003                  ação 3
  00000008 02000340 000000000000000c          ID do pedido
  00000004 0100034a 0000000c                  contexto
  00000010 0d000309 0f1e2d3c4b5a69788796a5b4c3d2e1f0
  00000004 010001d2 00000013                  erro 19
```

**op 45: uma rede pública "Lan Ze" com 3 membros, última página (pedido 7)**

```
00000004 01000320 0000002d
0000004a 00001334
  00000008 02000340 0000000000000007
  00000008 0200030f 0000000000000000          próximo cursor = 0 (fim)
  00000022 00001333
    0000000e 03000306 004c 0061 006e 0020 005a 0065 0001   "Lan Ze"
    00000004 01000341 00000003
```

**op 11 para o aceitante: CID 0x1122334455667788, iniciador 0x00000123456789ab (segredo de 32 bytes omitido)**

```
00000004 01000320 0000000b
00000008 020001c1 1122334455667788
00000038 00001235
  00000008 020001e1 00000123456789ab
  00000020 0a0001cd <32 bytes aleatórios>
```

**Relay: começo do hello do cliente (quadro completo, ticket omitido), pareado e rejeitado (quadros completos)**

```
hello:     00000120  00000004 010001df 00000001  00000004 0100032b 00000002  00000100 090001ca <256 bytes>
pareado:   0000000c  00000004 010001df 00000002
rejeitado: 0000000c  00000004 010001df 00000003
```

**UES: consulta e resposta para um cliente visto como 198.51.100.23:40123**

```
consulta (20): 0001 0000 6a1f03c4d29b8e7710a5f4c3b2e1d0c9
resposta (32): 0101 000c 6a1f03c4d29b8e7710a5f4c3b2e1d0c9 0001 0008 00 01 9cbb c6336417
```

**Endereço companheiro**

| VIP | u32 | 16 bytes | Texto |
| --- | --- | --- | --- |
| 26.77.130.9 | `1a4d8209` | `fdfd0000000000000000 00001a4d8209` | `fdfd::1a4d:8209` |
| 26.201.17.254 | `1ac911fe` | `fdfd0000000000000000 00001ac911fe` | `fdfd::1ac9:11fe` |
