# 01 — Criptografia e sessão

Especificação de fatos do protocolo do Radmin VPN para: enquadramento TCP, bootstrap RSA
("RSession"), canal cifrado ("CChannel" / `CCryptoChannel`), troca de chave e autenticação
"SH" (SRP-6a), rekey, identidade e verificador de rede privada, registro (propósito 3) e os
vetores de teste. O fluxo do handshake entre peers, as mensagens TLV de controle (Login,
LoginComplete etc.) e a gestão de redes ficam em outras partes da spec. Aqui estão apenas as
primitivas que esses fluxos reutilizam.

## 0. Convenções

### 0.1 Legenda de confiabilidade

| Marca | Significado |
|---|---|
| **[BIN]** | Conferido diretamente no binário oficial da Famatech (arquivo e endereço citados). |
| **[PROTO]** | Exigido pelo protocolo ou pelo servidor oficial para interoperar. Não foi conferido instrução por instrução no binário. |
| **[IMPL]** | Não exigido pelo protocolo (escolha de implementação). O valor dado é uma sugestão. |
| **[?]** | Incerteza explícita. Ver §14. |

Sem marca, a afirmação é uma consequência direta das outras (aritmética, tamanhos derivados).

### 0.2 Notação

| Símbolo | Significado |
|---|---|
| `‖` | concatenação de bytes |
| `u32be`, `u64be` | inteiro sem sinal, big-endian, 4 e 8 bytes |
| `u32le`, `u64le` | inteiro sem sinal, little-endian |
| `H(x)` | SHA-1 de `x` (20 bytes) |
| `MD4(x)` | MD4 (RFC 1320) de `x` (16 bytes) |
| `int(b)` | bytes `b` lidos como inteiro sem sinal big-endian |
| `MIN(n)` | serialização big-endian mínima de `n`, sem zeros à esquerda (zero vira a string vazia) |
| `PAD(n)` | `MIN(n)` com zeros à esquerda até 192 bytes (largura do primo SH) |
| `x[a:b]` | bytes de `a` (inclusive) a `b` (exclusive) |
| `0xCC × n` | `n` bytes de valor `0xCC` |
| C, S | cliente e servidor de coordenação |

Todos os valores em hex estão em ordem de transmissão, salvo indicação.

### 0.3 Componentes do binário oficial citados

| Arquivo | O que contém |
|---|---|
| `shelper.dll` | Biblioteca de cripto (PDB `Z:\MyUtil\Release\Shelper.pdb`). Exporta `SHelper_CChannel_*`, `SHelper_RSession_*`, `SHelper_RSAHelper_*`, `SHelper_CreateClient/CreateServer/GetNextBuffer/GetKey`, `SHelper_GenerateUserParams`, `SHelper_GetMaxPacketSize`, `SHelper_GetNetworkProtocolVersion`. OpenSSL está ligado estaticamente (há strings `SRP-6a client (tjw)` e `SRP-6a server (tjw)`). |
| `RvControlSvc.exe` | Serviço do cliente. Contém a chave RSA pública do servidor e a senha de bootstrap. Classes `CRegister@task@ControlSvc`, `CRegistrationData@rol`. |
| `RvROLClient.dll` | Cliente do protocolo. Classes `CCryptoChannel@RolClient`, `CLoginPacket@RolClient`. |

`shelper.dll` é PE32 com base `0x10000000`. `RvControlSvc.exe` é PE32 com base `0x400000`.

---

## 1. Visão geral de uma sessão de controle

Uma sessão de controle é uma conexão TCP do cliente ao servidor de coordenação. A porta
padrão do serviço oficial é **17301/TCP** [PROTO]. A sequência completa é esta:

| # | Direção | Frame (corpo) | Proteção |
|---|---|---|---|
| 1 | C→S | `03 00 00 00` | em claro |
| 2 | C→S | bloco RSA (192 bytes com a chave oficial) | RSA |
| 3 | S→C | `03 00 00 00` (eco) | em claro |
| 4 | C→S | SH-1 | CChannel, chave K0 |
| 5 | S→C | SH-2 | K0 |
| 6 | C→S | SH-3 | K0 |
| 7 | S→C | SH-4 | K0 |
| 8 | C→S | SH-5 | K0 |
| 9 | S→C | SH-6 | K0 (o servidor troca para K1 logo depois de cifrar este registro) |
| 10 | C→S | Login (op 20, ver spec de controle) | K1 (o cliente troca para K1 depois de verificar SH-6) |
| 11… | ambos | demais mensagens TLV | K1 |

- K0 = segredo de sessão `[0:32]` (o segredo vai no bloco RSA, §3).
- K1 = chave SH `K[0:32]` (§8.4).
- Os IVs CBC começam zerados no passo 4 e continuam encadeados através da troca de chave (§5 e §7).

---

## 2. Enquadramento no TCP

### 2.1 Formato

Cada mensagem é um frame:

| Offset | Tamanho | Tipo | Campo |
|---|---|---|---|
| 0 | 4 | u32be | `L` = tamanho do corpo em bytes |
| 4 | `L` | bytes | corpo |

- `L = 0` é inválido. O receptor deve tratá-lo como erro de protocolo [PROTO].
- Depois do passo 3, o corpo de cada frame é **exatamente um registro CChannel**: o ciphertext
  inteiro, múltiplo de 16 bytes. Não há cabeçalho extra.
- Um frame pode chegar fragmentado em vários `recv`, e vários frames podem chegar num só. O
  receptor precisa de um buffer de remontagem.
- O mesmo enquadramento é usado nos canais entre peers, sobre TCP ou relay (ver spec de peers).

### 2.2 Limites

| Contexto | Limite do corpo | Marca |
|---|---|---|
| Frame 1 (marcador C→S) | exatamente 4 bytes | [PROTO] |
| Frame 2 (bloco RSA) | igual à largura do módulo (192 bytes para a chave oficial). Um servidor pode limitar a leitura deste frame a 4096 bytes. | 192 é [PROTO], 4096 é [IMPL] |
| Frame 3 (eco S→C) | exatamente 4 bytes | [PROTO] |
| Registros durante o SH (passos 4–9) e o Login | ≤ 65 536 bytes. O maior registro do SH tem 240 bytes. | [IMPL] |
| Registros da sessão estabelecida | 1 a 4 194 304 bytes (4 MiB) | [IMPL] [?] |
| Plaintext de um registro | ≥ 1 byte. O emissor recusa mais de 4 MiB. | mínimo [BIN], máximo [IMPL] |

O texto cifrado é de 9 a 24 bytes maior que o plaintext (§6). Para caber num frame de 4 MiB, o
plaintext deve ter no máximo `4 194 304 − 24` bytes. O limite real do servidor oficial é
desconhecido [?].

### 2.3 Frame grande demais ou inválido

O protocolo não tem mensagem de erro de enquadramento. Se o prefixo anunciar um tamanho fora do
limite, o receptor fecha a conexão TCP sem ler o corpo [PROTO]. O mesmo vale para EOF no meio de
um frame. Não existe ressincronização.

---

## 3. Bootstrap: marcador e bloco RSA ("RSession")

### 3.1 Marcador

O primeiro frame do cliente tem corpo `03 00 00 00`. Em hex de fio, o frame completo é
`00 00 00 04 03 00 00 00`.

Interpretação provável, não confirmada [?]: é `u32le 3`, a versão do protocolo de rede.
`SHelper_GetNetworkProtocolVersion` (`shelper.dll`, VA `0x1006B1D0`) retorna a constante 3 [BIN].

### 3.2 Mensagem RSA em claro (M, 76 bytes) [PROTO]

| Offset | Tamanho | Tipo | Valor |
|---|---|---|---|
| 0 | 4 | u32le | `3` |
| 4 | 4 | u32le | `0x4B` (75) |
| 8 | 4 | u32le | propósito: `3`, `4` ou `5` |
| 12 | 64 | bytes | segredo de sessão `Z`, aleatório (CSPRNG) |

O significado de `3` e `0x4B` é desconhecido [?]. São constantes, e o servidor confere as duas.

**Propósitos:**

| Valor | Sessão | Identidade SH | Senha SH |
|---|---|---|---|
| 3 | Registro de um dispositivo novo (§10) | seletor de bootstrap, 1..1000 | `rpassword` |
| 4 | Sessão de anexação de longa duração (presença, redes) | RID | credencial |
| 5 | Sessão de coordenação para conectar a um peer | RID | credencial |

O conteúdo do Login de cada propósito está na spec de controle.

### 3.3 Padding PKCS#1 v1.5 tipo 2 [PROTO]

Seja `k` a largura do módulo em bytes (`k = 192` para a chave oficial). O bloco codificado EM
tem `k` bytes:

| Offset | Tamanho | Valor |
|---|---|---|
| 0 | 1 | `0x00` |
| 1 | 1 | `0x02` |
| 2 | `k − 79` | PS: bytes aleatórios **não nulos** (113 bytes com k = 192) |
| `k − 77` | 1 | `0x00` |
| `k − 76` | 76 | M |

- Ciphertext: `C = int(EM)^e mod n`, com `e = 65537`, serializado em big-endian com zeros à
  esquerda até exatamente `k` bytes. O frame 2 é `u32be(k) ‖ C`, ou seja, `00 00 00 C0 ‖ C`
  com a chave oficial.
- O padding exige `k − 76 − 3 ≥ 8`, portanto `k ≥ 87`. Aceitar módulos de 87 a 1024 bytes,
  ímpares e maiores que `e`, é validação local [IMPL]. O serviço oficial usa 192 bytes.
- O padding é aleatório, então duas cifragens do mesmo segredo dão ciphertexts diferentes.

### 3.4 Lado do servidor

Ao receber o frame 2, o servidor:

1. Confere que o tamanho do ciphertext é igual a `k`.
2. Decifra com a chave privada e remove o padding PKCS#1 v1.5.
3. Confere que M tem 76 bytes, que os campos 0 e 4 valem 3 e `0x4B`, e que o propósito está
   em {3, 4, 5}.
4. Guarda o propósito e `Z`.
5. Responde com um frame de corpo `03 00 00 00` (frame completo `00 00 00 04 03 00 00 00`) [PROTO].
6. Cria o CChannel com K0 = `Z[0:32]` (§5).

Qualquer falha nos passos 1–3 fecha a conexão sem resposta [PROTO]. O comportamento do servidor
oficial nesse caso não foi confirmado [?].

O cliente exige um eco de exatamente 4 bytes iguais a `03 00 00 00` antes de enviar o SH-1 [PROTO].

### 3.5 Uso do segredo de sessão

| Bytes de `Z` | Uso |
|---|---|
| `Z[0:32]` | Chave AES-256 inicial K0 do CChannel, nas duas direções. |
| `Z[32:64]` | Nenhum uso conhecido [?]. Precisa ser enviado, aleatório. |

---

## 4. Chave RSA pública do servidor oficial

- Tamanho: 1536 bits (192 bytes). Expoente `e = 65537`.
- Módulo `n` (big-endian, 192 bytes):

```
e5a22d757626a24793eccf9574b33e3c8a77c2fd468a44ab335095be04336584
d9f47a9728f07478b161d3a004fca4fd36da5f28d436c51bcd0baa515909fc2a
3697941554747892e205cc165e53d7758175738a4350f22583b2f415aabe3810
b5fc60d3958c257523355152c0fca6b6167864514af08b0a0017c76d69d54dff
12b63cd7b3d83da7d13315dad870e6f4813a0c58a4d0a7e4d783a4dc2d3b3fa7
1528549a71c415e02428cf75626d1ef8a7bc654d44efbc249bd5e3ac1dbbba0d
```

**Origem no binário [BIN]:** `RvControlSvc.exe`, seção `.rdata`. A chave está gravada como dois
registros no mesmo formato TLV do protocolo (`u32be` tamanho, `u32be` tag, valor):

| Offset no arquivo | VA | Bytes | Significado |
|---|---|---|---|
| `0x120460` | `0x521A60` | `00 00 00 C1` `0A 00 02 57` + 193 bytes | tag `0x0A000257`: `00 ‖ n` (um byte zero inicial seguido do módulo) |
| `0x120469` | `0x521A69` | `E5 A2 2D 75 …` | início dos 192 bytes de `n` |
| `0x120529` | `0x521B29` | `00 00 00 03` `0A 00 02 58` `01 00 01` | tag `0x0A000258`: `e = 65537` |
| `0x120534` | `0x521B34` | `72 70 61 73 73 77 6F 72 64 00` | string C `rpassword` (senha de bootstrap, §10) |
| `0x120458` | `0x521A58` | `E8 03 00 00` | `u32le 1000`, logo antes da chave. Provavelmente o limite dos seletores de bootstrap [?]. |

Um servidor novo terá a sua própria chave. O cliente novo precisa aceitar um módulo configurável
(bytes big-endian crus) [IMPL]. Só o servidor oficial tem a chave privada do módulo acima.

---

## 5. Derivação de chaves e IVs

A sessão **não** deriva chaves por direção nem IVs a partir do segredo. A regra completa:

| Momento | Chave de cifragem | Chave de decifragem | IV de cifragem | IV de decifragem |
|---|---|---|---|---|
| Criação do canal (após o eco) | `Z[0:32]` | `Z[0:32]` | 16 × `00` | 16 × `00` |
| Após o SH (rekey) | `K[0:32]` | `K[0:32]` | **mantido** (último bloco cifrado enviado) | **mantido** (último bloco cifrado recebido) |

Detalhes [BIN] (`shelper.dll`):

- `SHelper_CChannel_CreateClient` e `SHelper_CChannel_CreateServer` têm o mesmo ponto de entrada
  (VA `0x1006A8B0`). Não há assimetria de papel no canal.
- A criação recebe `(chave_cifragem, 32, chave_decifragem, 32)`. Rejeita qualquer tamanho
  diferente de 32 (rotina VA `0x1006A630`). A sessão de controle passa a mesma chave nas duas
  posições [PROTO].
- O construtor (VA `0x10062B60`) zera os dois IVs de 16 bytes. No objeto, eles ficam nos offsets
  `0x1EC` (cifragem) e `0x1FC` (decifragem).
- `SHelper_CChannel_SetKeyEnc` (VA `0x1006AB00`) e `SetKeyDec` (VA `0x1006AAC0`) só refazem o
  key schedule AES (métodos VA `0x10062FB0` e `0x10062F30`). Não tocam nos IVs.

Cada lado mantém dois IVs independentes. O IV de cifragem de C é sempre igual ao IV de
decifragem de S, e vice-versa.

---

## 6. Registro do canal cifrado (CChannel)

### 6.1 Cifragem

Entrada: plaintext `P` com `L = |P| ≥ 1` bytes [BIN].

1. Tamanho total `T = 16 · ⌈(L + 9) / 16⌉`. A forma usada no binário é a equivalente
   `T = 16 · ⌊(L + 24) / 16⌋` [BIN].
2. `pad = T − L`. Sempre vale `9 ≤ pad ≤ 24`.
3. Região autenticada `R = P ‖ 0xCC × (T − 9 − L)`. Tem `T − 9` bytes. O enchimento é `0xCC` [BIN].
4. Soma `s`: divida `R` em blocos de 8 bytes. Leia cada bloco como `u64le`. Some todos os blocos
   módulo 2^64 [BIN] (VA `0x1006A0C0`, soma com `add`/`adc`). Se o último bloco for incompleto,
   complete-o **à direita** com zeros antes de ler, ou seja, os bytes faltantes são os mais
   significativos [PROTO].
5. `D = MD4(u64le(s))`: MD4 de exatamente 8 bytes [BIN].
6. Trailer `A[i] = (D[i] + D[i + 8]) mod 256`, para `i = 0..7`. Tem 8 bytes [BIN].
7. Corpo `B = R ‖ A ‖ byte(pad)`. `|B| = T` [BIN].
8. `C = AES-256-CBC(chave_cifragem, IV_cifragem, B)`, sem padding adicional [BIN].
9. `IV_cifragem ← C[T−16 : T]`: o último bloco cifrado vira o IV do próximo registro [BIN].

Layout de `B` antes da cifragem:

| Offset | Tamanho | Conteúdo |
|---|---|---|
| 0 | `L` | plaintext |
| `L` | `T − 9 − L` (0 a 15) | `0xCC` repetido |
| `T − 9` | 8 | trailer `A` |
| `T − 1` | 1 | `pad = T − L` |

Fórmula compacta: `A = fold8(MD4(u64le(Σ_le64(P ‖ 0xCC^(T−9−L)) mod 2^64)))`, onde
`fold8(D)[i] = D[i] + D[i+8] mod 256`.

**Atenção.** O trailer não usa a chave nem o IV. É uma soma de verificação dentro da cifra,
**não** um MAC. Não substitua por HMAC: o par rejeitaria todos os registros.

### 6.2 Decifragem

Entrada: ciphertext `C`.

1. Exigir `|C|` múltiplo de 16 e `|C| > 9`, o que dá `|C| ≥ 16` [BIN].
2. `B = AES-256-CBC-Decrypt(chave_decifragem, IV_decifragem, C)`.
3. **Imediatamente:** `IV_decifragem ← C[|C|−16 : |C|]`. Isso acontece antes de qualquer
   verificação, e também se a verificação falhar [BIN]: em `SHelper_CChannel_DecryptBuffer`, a
   decifragem CBC (VA `0x10069D70`) roda antes da rotina de verificação (VA `0x10069F90`).
4. `pad = B[T−1]`. Exigir `9 ≤ pad < 25` e `pad < T` [BIN].
5. Recalcular o trailer sobre `B[0 : T−9]` como em §6.1, passos 4–6. Comparar com
   `B[T−9 : T−1]` [BIN]. O binário oficial compara com `cmp` comum. Uma implementação nova
   deve comparar em tempo constante [IMPL].
6. `P = B[0 : T − pad]`.
7. O valor dos bytes de enchimento (entre `P` e o trailer) **não é conferido**. Só entram na
   soma [BIN].

### 6.3 Falha de verificação

- O registro é descartado e a mensagem não é entregue.
- O IV de decifragem já avançou (passo 3). Pela propriedade do CBC, o registro seguinte do mesmo
  fluxo ainda decifra corretamente (ver vetor V3).
- Reação recomendada: tratar como erro fatal e fechar a conexão [IMPL]. O protocolo não define
  uma mensagem de erro para isso.

### 6.4 Implementação AES

A primitiva é AES-256 padrão (FIPS-197) em modo CBC padrão. O binário usa a rotina CBC do
OpenSSL, que atualiza o IV no lugar (método de cifragem VA `0x10062E00`, exige tamanho múltiplo
de 16) [BIN]. Não há padding PKCS#7: o padding é o do §6.1.

---

## 7. Rekey

- **Gatilho:** conclusão bem-sucedida do SH na sessão de controle. **Não há mensagem própria de
  rekey.** A troca é implícita, numa posição fixa da sequência (§1) [PROTO].
- **Servidor:** verifica M1, cifra e envia SH-6 com K0, e só então troca as duas chaves para
  `K[0:32]`.
- **Cliente:** recebe SH-6 (decifrado com K0), verifica M2, e então troca as duas chaves para
  `K[0:32]`. O primeiro registro cifrado com K1 é o Login do cliente.
- **Material novo:** `K1 = K[0:32]`, onde `K` é a chave SH de 40 bytes (§8.4). Os bytes
  `K[32:40]` não são usados no canal.
- **Preservado:** os dois IVs. O IV de cifragem do cliente no primeiro registro com K1 é o último
  bloco do ciphertext de SH-5. O do servidor é o último bloco do ciphertext de SH-6.
- **Frequência:** uma vez por sessão de controle. Não há rekey periódico conhecido [?].
- **Canais de peer:** não fazem rekey. Criam um CChannel **novo**, com IVs zerados e chave
  `K[0:32]` do SH entre peers (§8.8).
- **Entrada em rede privada:** a chave SH resultante é descartada. A sessão não troca de chave
  por causa dela [PROTO].

---

## 8. Troca SH (SRP-6a com SHA-1)

### 8.1 Grupo [BIN]

`g = 5`. `N` é um primo seguro de 1536 bits (192 bytes, big-endian):

```
e634471e75f2d76a0a3f5e252c5a6efb48edad645d31d9ecbc400416e14f5c6c
2ed378602d6eb8e9478b99e6474932393538b4be7177e0e05d3aaed17b5ae87a
a20f3dad37af019518f45b6dde76b2bfdfb140f379cc15383b304b7975b90796
7553cd6fdaf08d68832b603120430a501067d21beb2ce2275a20036a2dc80f1c
9d3ab9221afd5baceda5c2a31077c54fc6f274aaeba17ddd0b5c68f4f8e751a8
90a58648147a82e6f4f532ccdc939a12942799a713500e17dd4f6ff216cd54c7
```

- Localização: `shelper.dll`, `.data`. `N` fica no VA `0x100AC280` (offset de arquivo `0xAA880`).
  O byte `g = 05` fica no VA `0x100AC279`. Uma tabela de pares (ponteiro, tamanho) no VA
  `0x100AC340` aponta para `(0x100AC280, 0xC0)` e `(0x100AC279, 1)`.
- A mesma tabela aponta também para um **segundo grupo**: um primo seguro de 2048 bits no VA
  `0x100AC178`, com `g = 5` no VA `0x100AC278` (hex no Apêndice A). Nenhum fluxo conhecido o usa [?].
- Constantes derivadas do grupo, úteis para conferência:
  - `k = int(H(N ‖ PAD(5))) = 0x7b12a483fe77c3ed56e5a4dd8e7acc4fe7ec1233`
  - `H(N) ⊕ H(05) = 11516552b27cd364a4ea23de2b72fe6eb340ce54`

### 8.2 Formato dos registros SH [PROTO]

Uma mensagem SH é uma sequência de registros. Cada registro tem um cabeçalho de 4 bytes:

| Bits do `u32be` | Campo |
|---|---|
| 31..27 (5 bits) | tipo |
| 26..0 (27 bits) | tamanho do valor em bytes |

Em seguida vêm `tamanho` bytes de valor.

| Cabeçalho com tamanho 0 | Tipo | Conteúdo |
|---|---|---|
| `0x10000000` | índice | sempre 4 bytes: `u32be` com o número da mensagem (0 a 6) |
| `0x20000000` | identidade | 8 bytes: identidade `u64le` |
| `0x30000000` | primo | `N`, 192 bytes |
| `0x40000000` | gerador | 1 byte: `05` |
| `0x50000000` | salt | 1 a 10 240 bytes |
| `0x60000000` | público | `MIN(A)` ou `MIN(B)`, 1 a 192 bytes |
| `0x70000000` | prova | `M1` ou `M2`, 20 bytes |

Regras de leitura, obrigatórias nos dois lados:

- O primeiro registro é sempre o índice, e o seu valor deve ser o número esperado.
- Depois vêm exatamente os registros esperados para aquela mensagem, na ordem da tabela de §8.3.
- Cada valor tem de 1 a `0x2800` (10 240) bytes. `SHelper_GetMaxPacketSize` retorna `0x2800`
  (`shelper.dll`, VA `0x10067060`) [BIN].
- Não pode sobrar nenhum byte depois do último registro.

### 8.3 Mensagens

| Nome | Direção | Registros, em ordem | Tamanho |
|---|---|---|---|
| SH-1 | cliente→servidor | índice=1, identidade | 20 |
| SH-2 | servidor→cliente | índice=2, primo, gerador, salt | 213 + \|salt\| (229 com salt de 16) |
| SH-3 | cliente→servidor | índice=3, público(A) | 12 + \|MIN(A)\| (≤ 204) |
| SH-4 | servidor→cliente | índice=4, público(B) | 12 + \|MIN(B)\| (≤ 204) |
| SH-5 | cliente→servidor | índice=5, prova(M1) | 32 |
| SH-6 | servidor→cliente | índice=6, prova(M2) | 32 |
| Falha | servidor→cliente | índice=0 (só esse registro): `10 00 00 04 00 00 00 00` | 8 |

A mensagem de falha é usada na entrada em rede privada (§8.11). Na sessão de controle, a falha
é sinalizada fechando a conexão [PROTO] [?].

### 8.4 Cálculos

Entradas: identidade `id` (u64), senha `P` (bytes, ver §8.8), salt.

| Grandeza | Definição |
|---|---|
| Bytes de identidade `I` (8 bytes) | Escreva `id` em `u64le` = `e0 e1 e2 e3 e4 e5 e6 e7` e troque os bytes dentro de cada par: `I = e1 e0 e3 e2 e5 e4 e7 e6`. É o mesmo que escrever as quatro palavras de 16 bits, da menos para a mais significativa, cada uma em big-endian [PROTO]. |
| `k` | `int(H(N ‖ PAD(g)))`, com `N` de 192 bytes e `PAD(g)` = 191 zeros ‖ `05` |
| `x` | `int(H(salt ‖ H(I ‖ 0x3A ‖ P)))`, onde `0x3A` é `:` |
| `v` (verificador) | `g^x mod N` |
| `a`, `b` | expoentes privados, ver §8.9 |
| `A` | `g^a mod N`. No fio vai `MIN(A)`. |
| `B` | `(k·v + g^b) mod N`. No fio vai `MIN(B)`. |
| `u` | `int(H(PAD(A) ‖ PAD(B)))`. É o **único** cálculo que usa A e B com padding. |
| `S` (cliente) | `((B − k·v) mod N)^(a + u·x) mod N` |
| `S` (servidor) | `(A · v^u mod N)^b mod N` |
| `K` (40 bytes) | `H(MIN(S) ‖ 00 00 00 00) ‖ H(MIN(S) ‖ 00 00 00 01)`, ou seja MGF1-SHA1(`MIN(S)`, 40) |
| `M1` | `H( (H(N) ⊕ H(05)) ‖ H(I) ‖ salt ‖ A_fio ‖ B_fio ‖ K )` |
| `M2` | `H( A_fio ‖ M1 ‖ K )` |

- `A_fio` e `B_fio` são os bytes **exatamente como transmitidos** (`MIN`). Se `A` tiver menos de
  192 bytes significativos, `A_fio` é mais curto. O vetor V5 tem um `A` de 191 bytes.
- `H(N)` é o SHA-1 dos 192 bytes de `N`. `H(05)` é o SHA-1 de um único byte `05`.
- A derivação de `K` é um MGF1-SHA1 com contador `u32be` [BIN] (`shelper.dll`, VA `0x10061790`:
  laço com SHA-1 sobre semente ‖ contador BE de 4 bytes, saída truncada ao tamanho pedido). O
  tamanho 40 é [PROTO]: entra em M1 e M2, e qualquer outro tamanho muda as provas.
- Comparado com o SRP-6a do RFC 5054, as diferenças são: a identidade é binária (`I`), não texto;
  `K` tem 40 bytes (MGF1), em vez de `H(S)`; e A e B entram em M1 e M2 sem padding.

### 8.5 Verificações obrigatórias

**Cliente:**

| Momento | Verificação |
|---|---|
| Ao receber SH-2 | Formato estrito (§8.2). O valor do primo é **byte a byte igual** aos 192 bytes de §8.1. O gerador é exatamente 1 byte `05`. O salt tem de 1 a 10 240 bytes. Qualquer diferença aborta [PROTO]. |
| Ao receber SH-4 | `1 ≤ \|B_fio\| ≤ 192` e `0 < int(B_fio) < N`. Recomendado: abortar se `u = 0` [IMPL]. |
| Ao receber SH-6 | `M2` recebido igual ao esperado, em comparação de tempo constante. Só então liberar `K`. |
| Antes de começar | Senha com mais de 5 bytes [IMPL]. |

**Servidor:**

| Momento | Verificação |
|---|---|
| Ao receber SH-1 | Formato estrito. A identidade tem exatamente 8 bytes. A identidade existe ou é a esperada. Para o propósito 3, deve estar em 1..1000 (§10). |
| Ao receber SH-3 | `1 ≤ \|A_fio\| ≤ 192`, `0 < int(A_fio) < N`, e `u ≠ 0`. |
| Ao receber SH-5 | `M1` igual ao esperado, em tempo constante. Com falha, o handshake está consumido: não aceitar nova tentativa na mesma troca. |

Qualquer mensagem fora de ordem, com índice inesperado ou malformada aborta a troca.

### 8.6 Máquinas de estado

Cliente:

| Estado | Evento | Ação | Próximo |
|---|---|---|---|
| inicial | iniciar | enviar SH-1 | aguardando SH-2 |
| aguardando SH-2 | SH-2 válido | calcular `x`, `a`, `A`; enviar SH-3 | aguardando SH-4 |
| aguardando SH-4 | SH-4 válido | calcular `u`, `S`, `K`, `M1`, `M2` esperado; enviar SH-5 | aguardando SH-6 |
| aguardando SH-6 | SH-6 com `M2` correto | liberar `K` | concluído |
| qualquer | erro ou mensagem inesperada | abortar (fechar a conexão ou desistir da operação) | — |

Servidor:

| Estado | Evento | Ação | Próximo |
|---|---|---|---|
| inicial | SH-1 válido | obter salt e `v` da identidade; enviar SH-2 | aguardando SH-3 |
| aguardando SH-3 | SH-3 válido | calcular `b`, `B`, `u`, `S`, `K`, `M1`, `M2`; enviar SH-4 | aguardando SH-5 |
| aguardando SH-5 | SH-5 com `M1` correto | enviar SH-6; liberar `K` | concluído |
| aguardando SH-5 | `M1` errado | não liberar `K` | encerrado (falha) |
| qualquer | erro | abortar | — |

### 8.7 Variantes de servidor SH

| Variante | O servidor guarda | Salt | Onde se usa |
|---|---|---|---|
| Por verificador | `(salt, v)` | o guardado | Sessões de propósito 4 e 5 (credencial emitida no registro), entrada em rede privada |
| Por senha | `P` | escolhido na hora (16 bytes aleatórios [IMPL]) e calculando `v = g^x` | Propósito 3 (`rpassword`), canal entre peers (senha de conexão) |

O cliente não distingue as duas: o salt sempre chega no SH-2.

### 8.8 Para que o SH é usado

| Uso | Transporte das mensagens SH | Identidade `id` | Senha `P` | Papel de servidor SH | Destino de `K` |
|---|---|---|---|---|---|
| Sessão de controle, propósito 3 | registros CChannel com K0 (§1) | seletor 1..1000 | `72 70 61 73 73 77 6F 72 64` (`rpassword`, 9 bytes ASCII, **sem** NUL) | servidor de coordenação | rekey |
| Sessão de controle, propósitos 4 e 5 | registros CChannel com K0 | RID | credencial: os bytes crus do campo `0x0A0001C8` (§10.3) | servidor de coordenação | rekey |
| Entrada em rede privada | campo TLV `0x0A00030E` nas operações 39/40, dentro da sessão de anexação já cifrada (§8.11) | identidade de rede: CRC-64 do nome (§9.1) | `UTF-8(senha) ‖ 00` (§9.2) | servidor de coordenação, por verificador | descartada; serve só para autenticar |
| Canal entre peers | frames em claro (§2), antes de existir canal | RID do peer **que aceita** a conexão | senha de conexão entregue pelo servidor aos dois peers (campo `0x0A0001CD`; 32 bytes aleatórios num servidor novo [IMPL]) | o peer que aceita, por senha | CChannel novo: chave `K[0:32]` nas duas direções, IVs zerados |

O fluxo completo do canal entre peers está na spec de peers.

### 8.9 Expoentes privados [IMPL]

Qualquer expoente positivo e aleatório funciona. O protocolo não o observa. Sugestão:
`a = int(32 bytes de CSPRNG) + 1536`, e o mesmo para `b`. O 1536 é o número de bits de `N`. Use
expoentes novos a cada troca.

### 8.10 Latência medida durante o SH

O cliente pode medir o tempo entre enviar cada SH-1, SH-3, SH-5 e receber a resposta. O menor
dos três valores, arredondado ao milissegundo mais próximo (empates para o par), vai no campo
de latência do Login dos propósitos 4 e 5 (ver spec de controle) [IMPL].

### 8.11 Transporte do SH na entrada em rede privada

Resumo: os códigos de operação e tags completos estão na spec de redes. Em todas as mensagens,
o blob SH vai como valor do TLV `0x0A00030E`, dentro do contêiner `0x131C`.

| Passo | Mensagem | Campos no contêiner `0x131C` |
|---|---|---|
| 1 | C→S op 39 | nome `0x03000306` (texto), indicador `0x0B00033F = 0` (privada), blob = SH-1, id de pedido `0x02000340` (u64), sequência `0x010003BE` (u32) |
| 2 | S→C op 40 | status `0x02000303` (u64, 0 = continuar), id de pedido, sequência, blob = SH-2 |
| 3 | C→S op 39 (continuação) | blob = SH-3, sequência (sem nome) |
| 4 | S→C op 40 | status 0, blob = SH-4 |
| 5 | C→S op 39 (continuação) | blob = SH-5, sequência |
| 6 | S→C op 40 | status 0, blob = SH-6 **ou** a mensagem de falha (índice 0) |

Depois do passo 6 com sucesso, vem a resposta de associação (op 37). Status diferente de zero
indica recusa antes do SH. Os códigos de um servidor novo são: 1 = rede desconhecida, 2 = é
preciso senha, 3 = a rede não é privada, 4 = SH-1 malformado [IMPL]. Os códigos do servidor
oficial são desconhecidos [?]. Expirar um SH de entrada pendente depois de 60 s é [IMPL].

---

## 9. Identidade de rede e verificador (criação de rede privada)

### 9.1 Identidade de rede (u64) [PROTO]

`id_rede = CRC-64` do nome da rede, com os parâmetros abaixo (catálogo: "CRC-64/WE"):

| Parâmetro | Valor |
|---|---|
| Largura | 64 |
| Polinômio | `0x42F0E1EBA9EA3693` (ECMA-182) |
| Valor inicial | `0xFFFFFFFFFFFFFFFF` |
| Reflexão de entrada e de saída | não, não (processamento MSB-first) |
| XOR final | `0xFFFFFFFFFFFFFFFF` |
| Check (`"123456789"` ASCII) | `0x62EC59E3F1A4F00A` |

- Entrada: as unidades UTF-16 do nome, cada uma em **little-endian**, sem BOM e sem terminador.
- O nome entra **exatamente** como digitado: sem normalização, sem mudar maiúsculas, sem tirar
  espaços. Um caractere fora do BMP vira dois surrogates.
- No SH-1, o registro de identidade leva `u64le(id_rede)`. No cálculo de `x`, entra
  `I = troca_de_pares(u64le(id_rede))`, como em §8.4.

### 9.2 Bytes da senha de rede

`P = UTF-8(senha) ‖ 0x00` [PROTO] [?]: a senha em UTF-8, seguida de um byte NUL. Isso não foi
conferido no binário.

Validação local sugerida: de 6 a 256 unidades UTF-16, sem caracteres de controle [IMPL].

### 9.3 Blob do verificador

Vai no TLV `0x0A000307` do pedido de criação de rede privada. O contêiner e os demais campos
estão na spec de redes.

| Offset | Tamanho | Tipo | Conteúdo |
|---|---|---|---|
| 0 | 4 | u32le | `32` (tamanho do salt) |
| 4 | 32 | bytes | salt aleatório (CSPRNG) |
| 36 | 1..192 | bytes | `MIN(v)`, com `v = g^x mod N` e `x = int(H(salt ‖ H(I ‖ 0x3A ‖ P)))` |

- Total: de 37 a 228 bytes. Normalmente 228, porque `v` raramente tem menos de 192 bytes.
- O servidor guarda `(salt, v)` e depois atua como servidor SH por verificador (§8.7), com
  `id = id_rede` e esse salt no SH-2.
- Validação no servidor: prefixo igual a 32, tamanho total ≤ 228, `0 < v < N` [IMPL]. Não se sabe
  se o servidor oficial aceita outros tamanhos de salt [?].
- A exportação oficial `SHelper_GenerateUserParams` provavelmente gera este blob [?].

---

## 10. Registro (propósito 3)

### 10.1 Seletores e senha de bootstrap

- Antes de ter identidade, o cliente faz uma sessão de propósito 3. Usa como identidade SH um
  **seletor** `s` no intervalo 1..1000 e como senha `rpassword` (9 bytes, sem NUL) [PROTO].
- O seletor não identifica o dispositivo. Todos os seletores compartilham a mesma senha pública.
  Sortear `s` de modo uniforme é sugestão [IMPL]. O motivo exato de existirem 1000 seletores é
  desconhecido (talvez distribuição de carga) [?].
- O cliente oficial usa seletores de 1 a 1000 [PROTO] [?]. Um servidor novo deve aceitar no
  propósito 3 apenas esse intervalo e fechar a conexão para qualquer outro valor [IMPL]. Para cada
  seletor, o servidor usa a variante por senha (§8.7): `P = rpassword`, com salt novo ou
  pré-calculado.
- Os RIDs emitidos não podem cair em 1..1000. Um servidor novo pode emitir RIDs aleatórios em
  [2^40, 2^53) [IMPL]. A faixa usada pelo servidor oficial é desconhecida [?].

### 10.2 Sequência

| Passo | Ação |
|---|---|
| 1 | Bootstrap (§3) com propósito 3, seguido do SH com `id = s` e `P = rpassword`, e do rekey. |
| 2 | C→S: Login (op 20) na variante do propósito 3 (spec de controle). |
| 3a | S→C: op 21 (LoginComplete), depois op 8 (Registered, §10.3). O cliente guarda a identidade e fecha. |
| 3b | S→C: op 12 (redirecionamento). Contêiner `0x1238` → `0x1234` → texto `0x030001C9` com um IPv4 literal. O cliente reconecta nesse IPv4 e recomeça do passo 1, com RSA e SH novos. |
| 3c | S→C: op 16 (desconexão) com código `0x010001D2`. Registro recusado. Um servidor novo usa o código 2 para limite de taxa [IMPL]. |

Regras sugeridas [IMPL]:

- Falhas de transporte **antes** de enviar o Login de registro podem ser retentadas: 3
  tentativas, espera de 1 s e depois 2 s, prazo total de 60 a 90 s.
- **Depois** de enviar o Login de registro, nunca retentar automaticamente. O servidor pode já
  ter criado o dispositivo, e uma nova tentativa geraria uma identidade órfã.
- No máximo 3 redirecionamentos, sem revisitar um host. O mesmo seletor pode ser reutilizado
  depois de um redirecionamento.
- O servidor espera cerca de 15 s o cliente fechar depois do Registered.

### 10.3 Conteúdo de Registered (op 8, contêiner `0x1233`)

| Tag | Tipo | Tamanho | Conteúdo | Uso posterior |
|---|---|---|---|---|
| `0x020001E1` | u64be | 8 | RID | identidade SH dos propósitos 4 e 5 |
| `0x01000305` | u32be | 4 | IPv4 virtual | configuração da interface |
| `0x03000304` | texto UTF-16BE ‖ `00 01` | variável | nome do nó | — |
| `0x09000305` | bytes | 16 | endereço IPv6 companheiro | configuração da interface |
| `0x0A0001C8` | bytes | 6..4096 aceitos pelo cliente [IMPL] | **credencial** | senha SH dos propósitos 4 e 5, como bytes crus |
| `0x030001E2` | texto UTF-16BE ‖ `00 01` | variável | endereço IPv4 do servidor, em texto | host das sessões seguintes |
| `0x0A0001C7` | bytes | 0..4096, opcional | semântica desconhecida [?] | guardar, mas não usar |

- O cliente guarda RID, IPv4 virtual, nome do nó, endereço de 16 bytes, credencial e endereço do
  servidor. A credencial é segredo de longa duração e deve ser armazenada como os bytes recebidos.
  Codificar em hex só para guardar em disco é aceitável, mas o SH usa os bytes crus, **não** o
  texto hex.
- Tamanho da credencial: um servidor novo pode emitir 32 bytes aleatórios [IMPL]. O tamanho que
  o servidor oficial emite é desconhecido [?]. O cliente deve aceitar de 6 a 4096 bytes.
- Ao emitir uma credencial, o servidor guarda `salt` (16 bytes aleatórios [IMPL]) e
  `v = g^x mod N`, com `x` calculado sobre `I(RID)` e a credencial. Não precisa guardar a
  credencial em si.
- Tags, operações e formato de texto estão detalhados na spec de controle. Os textos são
  UTF-16BE terminados por `00 01`.

---

## 11. Particularidades das primitivas

| Primitiva | Observação |
|---|---|
| MD4 | Padrão RFC 1320, sem desvios. É o MD4 do OpenSSL (contexto de `0x5C` bytes, init `67452301 EFCDAB89 98BADCFE 10325476`, constantes de rodada `0x5A827999` e `0x6ED9EBA1`, rotina de bloco no VA `0x10004780`) [BIN]. Só é aplicado a entradas de exatamente 8 bytes. O `hashlib` da biblioteca padrão pode não ter MD4 (OpenSSL 3 sem o provedor legacy), então um cliente só-stdlib precisa de um MD4 próprio. |
| SHA-1 | Padrão (FIPS 180-4). |
| AES | AES-256 padrão, CBC padrão, sem PKCS#7 (§6.4). Um cliente só-stdlib precisa de uma implementação própria de AES. |
| RSA | Encriptação PKCS#1 v1.5 tipo 2 padrão. `e = 65537`. A saída tem sempre `k` bytes, com zeros à esquerda. |
| Inteiros SRP | Lidos e escritos em big-endian sem sinal. A serialização é mínima (`MIN`), exceto em `k` e `u` (`PAD`). Zero serializa como string vazia, o que nunca ocorre para valores válidos. |
| CRC-64 | CRC-64/WE (§9.1). |
| Comparações | Comparar trailer, M1 e M2 em tempo constante [IMPL]. O binário oficial usa comparação comum. |
| Aleatoriedade | `Z`, PS, salts, `a`, `b` e credenciais vêm de CSPRNG (`secrets` / `crypto/rand`). |

---

## 12. Timeouts e tentativas [IMPL]

Nenhum destes valores é imposto pelo protocolo. São sugestões coerentes com o comportamento
observado.

| Item | Valor sugerido |
|---|---|
| Conexão TCP | 6 a 8 s |
| Espera por cada frame durante o handshake (cliente) | 10 s |
| Autenticação completa por tentativa (cliente) | ≤ 20 s (até 35 s) |
| Handshake completo no servidor, do aceite até receber o Login | 30 s |
| Registro, prazo total | 60 a 90 s |
| Tentativas antes do Login de registro | 3, com espera de 1 s e 2 s |
| Redirecionamentos de registro | ≤ 3 |
| Espera do servidor após Registered | 15 s |
| Ociosidade da sessão de anexação no servidor | 120 s (depende dos keepalives, ver spec de controle) |
| Ociosidade da sessão de coordenação no servidor | 30 min |
| SH de entrada em rede privada pendente | 60 s |
| Espera pelo SH-1 num canal de peer entrante | 25 s |
| Opções TCP no servidor | `TCP_NODELAY`; keepalive a cada 30 s |

---

## 13. Vetores de teste

Os vetores abaixo foram gerados para esta spec, com entradas novas. Foram conferidos de forma
independente: AES-CBC com o `openssl enc`, MD4 com o `openssl dgst -md4` (provedor legacy), e a
aritmética SRP recalculada separadamente. Os valores longos estão em hex contínuo, em ordem de
fio.

### V1. Sanidade das primitivas

| Entrada | Saída |
|---|---|
| `MD4("")` | `31d6cfe0d16ae931b73c59d7e0c089c0` |
| `MD4("abc")` | `a448017aaf21d8525fc10ae87aa6729d` |
| `CRC-64/WE("123456789")` | `0x62ec59e3f1a4f00a` |

Bytes de identidade `I` (§8.4):

| `id` | `u64le(id)` | `I` |
|---|---|---|
| `0x0123456789abcdef` | `efcdab8967452301` | `cdef89ab45670123` |
| `777` (`0x309`) | `0903000000000000` | `0309000000000000` |
| `0x0000010000a1b2c3` | `c3b2a10000010000` | `b2c300a101000000` |

Trailer em casos de borda (§6.1, passos 4–6):

| Região R | `s` | trailer |
|---|---|---|
| 24 × `ff` | `0xfffffffffffffffd` (com estouro) | `88d8c169cb3cb981` |
| `010203` (só bloco parcial) | `0x30201` | `5bd314473b227751` |

### V2. Registros CChannel (cifragem e decifragem com trailer)

Chave: `a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`. Os três registros vão
em sequência no mesmo canal. O IV inicial é zero.

**R1.** Plaintext de 35 bytes (`"Olá, canal! registro #1 do vetor A"` em UTF-8). `T = 48`, `pad = 13`.

```
P          4f6cc3a12c2063616e616c2120726567697374726f20233120646f207665746f722041
R          4f6cc3a12c2063616e616c2120726567697374726f20233120646f207665746f722041cccccccc
s          0x6a2ce4ff2254c5b8      u64le(s) = b8c55422ffe42c6a
MD4        1067d298aac0d1bb08930d62b3686aae
trailer    18fadffa5d283b69
B          4f6cc3a12c2063616e616c2120726567697374726f20233120646f207665746f722041cccccccc18fadffa5d283b690d
IV         00000000000000000000000000000000
C          b576d5018545043f4fab0aa3b322c5e0a283746686f9a732030b9fe33d90bfda883108135ab1d09572c34c2eab0cd289
IV depois  883108135ab1d09572c34c2eab0cd289
```

**R2.** Plaintext `00010203040506` (7 bytes). `T = 16`, `pad = 9`, sem enchimento `0xCC`.

```
R          00010203040506
s          0x0006050403020100      u64le(s) = 0001020304050600
MD4        89575a469f3fa11e7fa6ce19d3fb848d
trailer    08fd285f723a25ab
B          0001020304050608fd285f723a25ab09
IV         883108135ab1d09572c34c2eab0cd289
C          680f859df74041a66a59fde7f5fa9abf
IV depois  680f859df74041a66a59fde7f5fa9abf
```

**R3.** Plaintext com 23 bytes `0x51` (`"Q"`). `T = 32`, `pad = 9`.

```
s          0xa2f3f3f3f3f3f3f3      u64le(s) = f3f3f3f3f3f3f3a2
MD4        77f22c66299ea960e3a67553c4f5310a
trailer    5a98a1b9ed93da6a
B          51515151515151515151515151515151515151515151515a98a1b9ed93da6a09
IV         680f859df74041a66a59fde7f5fa9abf
C          425ed04e2ecf764e20249b16ada59fef49fca75b3c20faa723b8b5b389fde446
IV depois  49fca75b3c20faa723b8b5b389fde446
```

Decifrar `C` de R1, R2 e R3 em sequência, com a mesma chave e IV inicial zero, devolve os três
plaintexts. Depois de R3, o IV de decifragem é `49fca75b3c20faa723b8b5b389fde446`.

### V3. Falha de verificação

Continuando o canal de V2:

1. Cifre um quarto registro.
2. Inverta o bit 0 do byte 0 do ciphertext e entregue-o ao receptor.

Resultado esperado: a verificação falha, mas o IV de decifragem do receptor passa a ser o último
bloco do ciphertext adulterado. Esse bloco é idêntico ao original, porque só o primeiro bloco
mudou. O quinto registro, íntegro, decifra normalmente.

### V4. Rekey isolado

```
KA                  00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f
KB                  e1635c19d8dd3369015327b020e2636b91ee09d494112a6c19bb446657f3a79c
c1 = Enc(KA, IV=0, "antes do rekey")
                    7d0b5e4a446533d1a9303bebe5146080bce5dca490bb15499bbc34012f85207a
IV depois de c1     bce5dca490bb15499bbc34012f85207a
-- troca das duas chaves para KB, IVs mantidos --
c2 = Enc(KB, IV=bce5…207a, "depois do rekey")
                    5c58d8217acf6f5c5e079224bb07ce98058241e461b24fc92fcb9f1bd2d8b373
valor ERRADO (IV zerado no rekey; não usar)
                    d25723e282a709b16fef67a5a597fb6b7d256d99cf528960a5d428989cc1480d
```

### V5. Transcrição SH completa (sessão de controle, propósito 4)

Entradas:

```
id        0x000001a2b3c4d5e6
I         d5e6b3c401a20000
P         303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f   (32 bytes)
salt      c0ffee00112233445566778899aabbcc                                   (16 bytes)
a         0x46fce31724633f6e4182a42f478798246bdda36cb9f85daa6f83cf02ce5c3791
b         0x69b4b55ced7f34b91ba41804cbfaf7189690e95932f28ea03b1b20126629d8ca
```

Intermediários:

```
H(I‖:‖P)  dea0f97f50d5037f2f9c726e0219289137c554d6
x         0xee938b6f9b74906702dec2d322e5d4a4eb3030c2
k         0x7b12a483fe77c3ed56e5a4dd8e7acc4fe7ec1233
v         482da64c6c75cba64598739525a3ffa03f561471a6e24cdb8cc0e9c67d9573cf76e858d7c620fa1befd10de2fb80b36ceae9c3ff3fe7eea7df0cc725f7e1d700f0cadc7e5cce1a858dd0911f3cfa57b11a0c7d0d744bef499c39e8c78a93f20d74de3da3c89ff13f138b283b708db4690e993552139163d91a1e7d10757c26144b8d93a7113cf1b551787d102d10ed7fbdf0a53f3a2e7751928abac924686e9381fbc5a7c3e49b267c9f4a5df9ef576f88398e86024a4a767bf388b62deab1f0
A (191 B) 56eece85c035ae4537298473e8f0f09d70fe24e1cf4321534bdbff09bf133b768730285f28f1aab683de14f70994cc6faa72821f26e98e48a268c4c4146ebdddddd0703487d1dcecb7e41ece55c48930cd840ff1d244e9eb043c892bc740abe22bc0f9b6ed49341c9b92f65e46a1a08f63daea384b84ee210901ecd8d7c52e94515b1a023702c2a94691126b73ca3f1cf89f3b4bdbed2e349a6e1cdbba6f3906a5c99317863f9853f4161ef37a3663b0253e3e1c824243a80f0cc248d5b505
B (192 B) 83f9bf843dce732984237ac833e2ac5eb5325a31993f667e084c81800ce02d6b9bf4ebc50f5bff9f7b9eb266fd025f04ea325ed14cf135d3237c08046c7427b376308f06426cb510818aa692f25b50d658be3c8ee33e0dc930a8d7399489428a45f3b9e692759120e6901174056f4722ba947a2836ad1b65fe457f13458e9ce2984f14ac657c05e13da247cbb2a6debf969a96b5d707d862a9303b0e3b1a44ea7e7b17f61925b9dd346a191d20077527749774ee2861bd72d4e70f36a8d1286e
u         0x45d729a9c8fe3f57cabea094e419ab8c658f1c67
S         9610d96da3fc1c6628ea163c1b28402508dc28a91f3e01100d8aa91b578cd0e79d68a8ddb13a6e687a414a42018f5aac70696a643497a603a3c65fba0b5057ee3a0c8c1a4f3b6754c4e681508a5376bc1f976e72ec3e4fc81f2ff38ee09efcdcd94e34340a891e2a41d8effbe962bb777025050a45e340c6e5fb952212a6d1edb4485279372af5dc29a522eb5f9835cf851a8d7e31c65ea1474d0eaea116ed197cf6d465a32f8721d209b600ea00bdc884200ae8d6482cea3f857f2aae194492
K         421d41e5f809561f1e6ca8a3e0c90293497cea507de78fb3e557e46d54dc710563e0ec59a7afcf82
M1        fc5fb4469caba1cff41ffc5f0589208e5b81bf00
M2        7cd82a5595b155e90bc8e7949a3c7e342325a1c6
K1=K[0:32] 421d41e5f809561f1e6ca8a3e0c90293497cea507de78fb3e557e46d54dc7105
```

Mensagens SH em claro:

```
SH-1 (20)  100000040000000120000008e6d5c4b3a2010000
SH-2 (229) 1000000400000002300000c0e634471e75f2d76a0a3f5e252c5a6efb48edad645d31d9ecbc400416e14f5c6c2ed378602d6eb8e9478b99e6474932393538b4be7177e0e05d3aaed17b5ae87aa20f3dad37af019518f45b6dde76b2bfdfb140f379cc15383b304b7975b907967553cd6fdaf08d68832b603120430a501067d21beb2ce2275a20036a2dc80f1c9d3ab9221afd5baceda5c2a31077c54fc6f274aaeba17ddd0b5c68f4f8e751a890a58648147a82e6f4f532ccdc939a12942799a713500e17dd4f6ff216cd54c7400000010550000010c0ffee00112233445566778899aabbcc
SH-3 (203) 1000000400000003600000bf56eece85c035ae4537298473e8f0f09d70fe24e1cf4321534bdbff09bf133b768730285f28f1aab683de14f70994cc6faa72821f26e98e48a268c4c4146ebdddddd0703487d1dcecb7e41ece55c48930cd840ff1d244e9eb043c892bc740abe22bc0f9b6ed49341c9b92f65e46a1a08f63daea384b84ee210901ecd8d7c52e94515b1a023702c2a94691126b73ca3f1cf89f3b4bdbed2e349a6e1cdbba6f3906a5c99317863f9853f4161ef37a3663b0253e3e1c824243a80f0cc248d5b505
SH-4 (204) 1000000400000004600000c083f9bf843dce732984237ac833e2ac5eb5325a31993f667e084c81800ce02d6b9bf4ebc50f5bff9f7b9eb266fd025f04ea325ed14cf135d3237c08046c7427b376308f06426cb510818aa692f25b50d658be3c8ee33e0dc930a8d7399489428a45f3b9e692759120e6901174056f4722ba947a2836ad1b65fe457f13458e9ce2984f14ac657c05e13da247cbb2a6debf969a96b5d707d862a9303b0e3b1a44ea7e7b17f61925b9dd346a191d20077527749774ee2861bd72d4e70f36a8d1286e
SH-5 (32)  100000040000000570000014fc5fb4469caba1cff41ffc5f0589208e5b81bf00
SH-6 (32)  1000000400000006700000147cd82a5595b155e90bc8e7949a3c7e342325a1c6
```

Repare no cabeçalho `600000bf` do SH-3: o tipo é público e o tamanho é 191 (A sem padding).

### V6. Sessão ponta a ponta: frames cifrados, SH e rekey

Usa as mesmas entradas SH de V5. O segredo de sessão é
`Z = 404142…7e7f` (os bytes `0x40` a `0x7f`, 64 bytes), portanto
`K0 = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f`. K1 é o de V5. Cada linha
abaixo é o frame completo (prefixo `u32be` mais ciphertext). Os registros C→S encadeiam o IV de
cifragem do cliente; os S→C, o do servidor.

```
C→S SH-1        000000208f145e3b77b88c46940491f40d2844d2b016da453baf5d818f5894cbc4924423
S→C SH-2        000000f0c3a1866162a02351b278ae834233b0ab640c5a3ae695c03ce32c012e97c04d67cf2304fe66093b92121c304d4219407a87d5d48e41e4603d248b0a5d27cf7671b27dafdb0cefe5773bbac10b8533d374cee6c8cc4ead1ab853350f8410d2fd1a99ebceb947bafe2a711d5863f65938d7187197fa6d0d92e258e68e7af7f149488bb583bc64a96290610f8b4bf1c13f4521dd8c1b8f2f23a7bd7c2f13a352532804107ae8c520122dc833efea2fac87b713365f31f7c814b1a5880a44862fbb696b03f685eb0c1d487d402fa0d64756847f0bb4739d6378786eb8608251401e3cb13532af88603a16ce9bd262c014783a
C→S SH-3        000000e0d9b848d77e782608031343b8e1eadc97ddf2aa825da2eee86e1e2a61db48687863897167280aaf2db872a873926593e32c97c825b13251c6989fe0dba8bde6ee3c9dd6a6b0df21920a003753f7d64bb937e14b0591a95ab22ed291e5da37218cda1a2854d2d3dd4c653b658adb7475cafeb6bfbfa353d8fd6411ac2f17ca066883727abf8f21afe7b2b489af766fd61c6a3710ba181a62aaceb8efb98c35d0ecd201c2cf6231274e305a6adfd698caf47949f66c2f59230b140b67d76bd4068dfdc6209d9c8b888350a02fa9a606185eb7587c50cda54735cf2cf22a8106eda3
S→C SH-4        000000e051b2566a273aa7fe756d783f03b838226a59ffa5806a67a0e47dae0182296351ffdc4f81b1eedeaff9a23a152a2272057ebfa31f27806e1ae15a17c9f54e0b09d2a5217c9529f3ec0d731565d0a8654dea31d0af23f0558db1605644cc6230fc436032fae3e5d6dce7fd6046d7072fca5e3c41d886312e9d1a329906db36ce12ab1c28daea0c8568116855455a76e12129a71c909ecec9a2eae6568c7133b0a02db6a0336faaadf959c4011242cac1bfb395a0b36f8edf7be2024d3e03dccfeb1e8eb38532e32ef8afcc464927ce89796f6f043aa7667dde4905a180b3a48eb1
C→S SH-5        00000030d97f64debc675dcaecfd0241132248f9094fba77800cf8377f11e7781f07f3c8dbb00b38f2169c3d8fc90c08be04285e
S→C SH-6        00000030c8f3d4c9ec6174c77b2628551212d978f271f4fae3d78b341e3250f8096c4067f721ea1ca14782a4ae72639c6952ef51
-- rekey: as duas pontas passam a usar K1, IVs mantidos --
C→S 1º com K1   000000307d2d06cbf7215ce0d015b927e70eb962ab33de65bbb61e6c99b06460e564a14a79e50b82e7ffbada12a5c5b32fcfa224
S→C 1º com K1   000000302cb348d38c3978a58e682a74ae7e6c8795d4ef2a35ad6524d499bf8f467ec639f50e42c52eecc5e3cd14ccdbca2bb10d
```

Plaintexts dos dois últimos registros (de exemplo, não são TLV):

| Registro | Plaintext (ASCII) | Hex |
|---|---|---|
| C→S | `PRIMEIRO REGISTRO APOS REKEY (C->S)` | `5052494d4549524f20524547495354524f2041504f532052454b45592028432d3e5329` |
| S→C | `resposta do servidor apos rekey` | `726573706f73746120646f207365727669646f722061706f732072656b6579` |

O IV do primeiro registro C→S com K1 é `dbb00b38f2169c3d8fc90c08be04285e`, o último bloco de SH-5.

### V7. Verificadores de bootstrap (`P = rpassword`)

Salt `0f1e2d3c4b5a69788796a5b4c3d2e1f0`:

```
s=1     x 0xe70eca85d88b2d3784529ec305530674dc059cb0
        v 7660a469b7748e8b3f9f43dc028ab25c30940bc7c9eb2019faf9b3d62d247d828f7fc96e8810f9b410534ea975132286962f5ebd18b0df17e3080061b07dd58e276fa89d4e503f7c966bd20b4ce95667f5caf178e8d86b7cd79428cbb35fefdb96e94ac98a22403e5d7e94e837c1bd8bba6a293c72baa279085e8b3e174c681257cf3366aa76b84fec6f0129926df970342ad5c152aa371d5136ea40d82358acd738fec615afe0a8b0641e512b62d33514cf28e8a00257d317a567c630c8871d
s=777   x 0x6bf48654f72b8533085b3cc5c3a22b332abc18c9
        v 078145f2bb10cbf19e403cdd8df4b2703769dd983dc244f1015c8798c80278371ebc5a70baa541a7d355bec4ed8b32d20e9b6e3183db11c0a9159af3d2c47f61655ebfecd3199ba5292555955f29fdd57e79fd2c98810ba4924ac7f1b9b3dd38b2b2f279792311559307fce69ade6e9b70f5fd01a316d024e30b8de3fe0d67cf0d0a97eb2aafd49ffad193f814ea03694d9eb9ee10b0c513ff6bbb8be91c913fd5586ae1bbaff976d14a7ec776b60a8947f851a7ad8ebc17afc1e342ef756218
s=1000  x 0x4fab6534126fcb60081ccc6862d46ccdc8b0572c
        v 8dfb56315fe5293e09d636b4dd44a9bf8db9985796b60e738c26130b4624675c9771887d6d913cd05f1edbe480a1392fd4b18262b732da7bc268dd30d5f8a63d16d6af4a063d2f314e87c3c7b57a152bc4dbd9985fcbf172f7a826c24b5ca1a55df6232ade7881daadf835b79cbea6affb8eaa2c1af2c466fd63efddc231bd6adecab7f341e368e1cdf1f0faefd747c88fdcf9e348ba634ec00948c388ef046f65858c0a20a199e2864b9a0ce9ad3755ff47b55d2ffe47144864eeb1ec746991
```

### V8. Identidade e verificador de rede

**Caso 1.** Nome `Rede Teste Ω` (o último caractere é U+03A9), senha `senha-secreta-ç`.

```
nome UTF-16LE   52006500640065002000540065007300740065002000a903
id_rede         0xaae35a0826ee5142
registro SH-1   (identidade) 4251ee26085ae3aa
I               514226ee5a08aae3
P               73656e68612d736563726574612dc3a700
salt            40eda23816a2f61035e55f31e76181dee26926c011f6ad8ec52a2984abaafd7c
x               0xc5d5eb978a5541bfc33127f048679021991d339
blob (228)      2000000040eda23816a2f61035e55f31e76181dee26926c011f6ad8ec52a2984abaafd7c22dc942200d9f2b05650ca16d9cf85cb13fdf7dca3fee62603a1bae60c6bc543ba20f7d1fba8c1ccabf22deb81938a833bf8dd25a3b3cf225d8e018fb0cb8c4168401e5efddf3555192ba95726e8074c2e80ccaaa6b71e4bca175a276727e140aaf52c06256f408011dd972de3470455dbdfeb5d03471f4fd38c65ee64d90a9899caa1afab3df0fc1ad6dd17ff50048e13322fecec34e51792fef5e36c2b5acd173c68327dde9756bbb7b678c372a6c190d523dd9c62283d218e26f785f2fcb3
```

**Caso 2.** Nome `lan-party-2026`, senha `abcdef`.

```
nome UTF-16LE   6c0061006e002d00700061007200740079002d003200300032003600
id_rede         0xf1af08fe8fe3503f
registro SH-1   (identidade) 3f50e38ffe08aff1
I               503f8fe308fef1af
P               61626364656600
salt            f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c
x               0xff4b625029202820019f16a1ed2a1e8d5e65a944
blob (228)      20000000f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c75a996439c83c7d31d18e99c9a9b4319827281247de6a048abdc975994babf48befc9fb63944d3f8c931cf60a1f079ca6f07c75388f5ef06114661ad62f58c5f87f2d3775558fe696a4cf732f81b1b03daadde549da89860a471bc1bb80709d0d587aed50fae16dd5a0e2411c6a30305026ef1548bb7a088b857d1f4d7631aeccfebe0308c58b5362eda68cd793eb522a8b7d276d0c2eeabdf98216a3e8b1e92300f1026df67165e65fc97c26acf8c9c8d23ba74fb5c7193d33c5337c7270274
```

**SH de entrada na rede do caso 2.** O servidor usa o salt e o verificador do blob acima.
Expoentes: `a = 0x1234567890abcdef1234567890abcdef + 1536` e
`b = 0xfedcba0987654321fedcba0987654321 + 1536`. O SH-2 é igual ao de V5 até o gerador, e
termina com o registro de salt `50000020 ‖ salt`.

```
SH-1   1000000400000001200000083f50e38ffe08aff1
SH-2   (… prefixo igual ao de V5 até 4000000105 …) 50000020f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c
SH-3   1000000400000003600000c051ba66b7ccb0c953a773bfe61b08d3a309d55b44be5f3b93b433170d667b3c6176e8b2d8cd504d9a28e1bd4e55e72dc50b7aafcc63861a3f3827d68b275ef0f498515dab61b8ced3ce0ab0a8cdccde4eb778c22b00b953d07536515601b6e2e7e36c92863199bc5647186eeb3a8415411754647b10ce89b5e247ba8d1a78249d03661e00cbcccd0147d40a781bf2897a59c4a399a7fc8c9da14173eba63a18cd4e53d2bc1032988ab1edf17c2710260d575faf7aeede7881db16256b549225a3
SH-4   1000000400000004600000c07935788f8ddf85f07ae3dfe92ec3ca527b20a03452793e860e61ed10a5bdade03d71bcbdd69a8be76e38d9a76663f1a114ce861b59503d55ab5cca92cdb481abab4e68102422d1316750e6a4435319c3372d750c974c29db631d886fc9585f4928a64684d12c8b2b1cae0c729d0a6101bc6b9e442c9c220d6bedbb6f6884efa3ff4c7a1abc231a2bdda23ccc6e4b598fbe001cb734da65d5104d3611fddd421ca93937e8fb44a33204e70316495dc92b8b3ee409aeb45f9eefde963dd5c0e938
SH-5   1000000400000005700000146d8acf8f262567d93eb98d52df4fa3bb74e25615
SH-6   100000040000000670000014cbe03207a6b869406cedb3a09a176499faf7f4d9
Falha  1000000400000000
```

### V9. Bloco RSA de bootstrap (chave oficial, propósito 3)

`Z` = bytes `0x40` a `0x7f`. Para o vetor ser reproduzível, o PS é determinístico:
`PS[i] = ((37·i + 11) mod 255) + 1`, para `i = 0..112`. Em uso real, o PS é aleatório.

```
M  (76)   030000004b00000003000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
EM (192)  00020c31567ba0c5ea10355a7fa4c9ee14395e83a8cdf2183d6287acd1f61c41668bb0d5fa20456a8fb4d9fe24496e93b8dd03284d7297bce1072c51769bc0e50b30557a9fc4e90f34597ea3c8ed13385d82a7ccf1173c6186abd0f51b40658aafd4f91f44698eb3d8fd23486d92b7dc02274c00030000004b00000003000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
C  (192)  34c563e866acfd3b9e60c5a051ef80ae4f3a358fd4bd2c54f7accd6423474999f724107c471e2f287b1aafb6c4a635141f26bfffef59f85e67b39872970a359763ce2b594eb53e6040409348808d26f988cd309f756fee8138bc344050ec31b33875796b7438a367addac788078438e3a6d88fb96226a9836b0c211295ab354c6c215947e368b782871087ca5ce64f53b88de4ebed8a7545a66707077ecca65de3326311c12972c9ef3c8689c153e827067654f663b63b2f83c918dd45bda419
frame 2   000000c0 ‖ C
```

`C = int(EM)^65537 mod n`, com o `n` oficial de §4. Este vetor permite testar a exponenciação
sem a chave privada. O servidor oficial não decifraria nada útil dele, porque o PS é fixo e
público. Não o envie para o serviço.

---

## 14. Lacunas e incertezas

| # | Ponto | Situação |
|---|---|---|
| 1 | Uso de `Z[32:64]` | Nenhum uso conhecido. Enviar aleatório. |
| 2 | Significado das constantes 3 e `0x4B` no bloco RSA e do marcador `03 00 00 00` | O marcador provavelmente é a versão de protocolo 3. O resto é desconhecido. O cabeçalho RSA não foi conferido no binário. |
| 3 | Resposta do servidor oficial a falhas (RSA, SH, trailer) | Supõe-se que feche a conexão sem mensagem. |
| 4 | Limites reais de frame e plaintext no servidor oficial | Desconhecidos. 4 MiB é escolha de implementação. |
| 5 | Tamanho da credencial emitida pelo servidor oficial e semântica de `0x0A0001C7` | Desconhecidos. Aceitar de 6 a 4096 bytes. |
| 6 | Senha de rede como `UTF-8 ‖ 00` | Exigido para interoperar segundo o comportamento conhecido, mas não conferido no binário. A senha de bootstrap, ao contrário, vai **sem** NUL. |
| 7 | Segundo grupo SH de 2048 bits em `shelper.dll` | Uso desconhecido. Nenhum fluxo documentado o usa. |
| 8 | Tamanho 40 de `K` | O formato MGF1 foi conferido no binário. O tamanho 40 é inferido de M1/M2 interoperáveis. |
| 9 | Rekeys além do pós-SH | Nenhum conhecido. |
| 10 | Motivo dos 1000 seletores e se o servidor oficial usa salts fixos por seletor | Desconhecido. Não afeta o cliente, porque o salt vem no SH-2. |
| 11 | Códigos de status e de erro da entrada em rede privada no servidor oficial | Desconhecidos. Os valores de §8.11 são escolha de implementação. |
| 12 | Faixa de RIDs emitidos pelo servidor oficial | Desconhecida. Só se sabe que não pode colidir com 1..1000. |

---

## Apêndice A. Segundo grupo presente em `shelper.dll` (uso desconhecido)

Primo seguro de 2048 bits no VA `0x100AC178`, com `g = 5` no VA `0x100AC278` [BIN]:

```
9847fc7e0f891dfd5d02f19d587d8f77aec0b980d4304b0113b406f23e2cec58
cafca04a53e36fb68e0c3bff92cf335786b0dbe60dfe4178ef2fcd2a4dd09947
ffd8df96fd0f9e2981a32da95503342eca9f08062cbdd4ac2d7cdf810db4db96
db70102266261cd3f8bdd56a102fc6ceedbba5eae99e6127bdd952f7a0d18a79
021c881ae63ec4b3590387f548598f2cb8f90dea36fc4f80c5473fdb6b0c6bdb
0fdbaf4601f560dd149167ea125db8ad34fd0fd45350dec72cfb3b528ba2332d
6091acea89dfd06c9c4d18f697245bd2ac9278b92bfe7dbafaa0c43b40a71f19
30ebc4fd24c9e5a2e5a4ccf5d7f51544d70b2bca4af5b8d37b379fd7740a682f
```
