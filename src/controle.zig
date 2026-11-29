//! As mensagens de controle do registro, da sessão de anexação, das operações de rede e do
//! broker de peers (spec 02 §6 a §8). O cliente monta o Login (op 20) dos propósitos 3, 4 e 5,
//! o heartbeat (op 4), a busca de redes públicas (43), a entrada em rede (39), a gestão de rede
//! (52) e as mensagens do broker: candidatos TCP (2), endpoint mapeado (3), pedido de relay (22)
//! e candidatos UDP (28). Lê Registered (8), LoginComplete (21), Networks (38), a resposta de
//! heartbeat (17), o op 16, o Redirect (12), a resposta de operação de rede (37), o passo da
//! entrada (40), NetworksChanges (41), JoinApproved (42), a recusa (44), PublicNetworks (45) e,
//! do broker, NewConnection (11), candidatos TCP (6), endpoint mapeado (7), oferta de relay (23)
//! e candidatos UDP (29).
//!
//! Cada leitura valida a mensagem inteira antes de devolver qualquer campo, para que uma
//! entrada malformada não mude nada (§2.7). Slices e textos devolvidos apontam para o buffer
//! da mensagem: copie o que precisar guardar antes de reaproveitá-lo.
//!
//! A correlação (§5) é de quem chama: os pedidos levam o ID, a sequência e o contexto que ele
//! escolher (ver `Contador`), e as respostas trazem os ecos para comparar.
const std = @import("std");
const IpAddress = std.Io.net.IpAddress;
const tlv = @import("tlv.zig");
const rsa = @import("rsa.zig");
const sh = @import("sh.zig");

/// Opcodes do cliente, na tag 0x0100031F (§4.1).
pub const OpCliente = enum(u32) {
    /// Pedido ou anúncio de candidatos TCP (§8.4).
    candidatos_tcp = 2,
    /// Anúncio do endpoint UDP mapeado (§8.4).
    endpoint_mapeado = 3,
    heartbeat = 4,
    login = 20,
    /// Pedido de relay (§8.4).
    pedido_relay = 22,
    /// Anúncio dos candidatos UDP locais (§8.4).
    candidatos_udp = 28,
    /// Entrar em rede, ou passo SH da entrada (§7.9).
    entrar_rede = 39,
    /// Buscar redes públicas (§7.8).
    buscar_redes = 43,
    /// Gestão de rede: criar, sair, expulsar, excluir, administrador (§7.10, §7.11).
    gestao_rede = 52,
    _,
};

/// Opcodes do servidor, na tag 0x01000320 (§4.2).
pub const OpServidor = enum(u32) {
    /// Candidatos TCP do outro lado (§8.5).
    candidatos_tcp = 6,
    /// Endpoint mapeado do outro lado (§8.5).
    endpoint_mapeado = 7,
    registered = 8,
    /// Mensagem de texto do servidor, formato desconhecido (§7.13).
    mensagem = 9,
    /// NewConnection: a oferta de conexão com o segredo (§8.3).
    new_connection = 11,
    redirect = 12,
    /// Sessão encerrada ou substituída (§7.5).
    encerrada = 16,
    heartbeat = 17,
    login_complete = 21,
    /// Oferta de relay, com o ticket (§8.5).
    oferta_relay = 23,
    /// Candidatos UDP locais do outro lado (§8.5).
    candidatos_udp = 29,
    /// Resposta de operação de rede (§7.9 a §7.11).
    resposta_rede = 37,
    networks = 38,
    /// Passo da entrada em rede: status e blob SH (§7.9.3).
    passo_entrada = 40,
    networks_changes = 41,
    join_approved = 42,
    /// Recusa de conexão de peer (§8.3, §7.14).
    recusa = 44,
    public_networks = 45,
    _,
};

/// As tags (§3), com os nomes neutros da spec. O byte alto é o tipo (§2.2).
pub const tag = struct {
    // §3.1 Comuns e de sessão
    /// Perfil de login A (valor fixo 11) [?].
    pub const perfil_login_a: u32 = 0x010003E0;
    /// Identificação do nó (contêiner).
    pub const identificacao: u32 = 0x0000122F;
    /// Perfil de login B (valor fixo 31) [?].
    pub const perfil_login_b: u32 = 0x0100023B;
    /// Perfil de login C (valor fixo 0) [?].
    pub const perfil_login_c: u32 = 0x0100025A;
    pub const nome_no: u32 = 0x03000304;
    /// Versão do cliente (contêiner).
    pub const versao: u32 = 0x00001286;
    /// Componente ou produto (valor fixo 8) [?].
    pub const componente: u32 = 0x010001EC;
    /// Versão do cliente, em texto.
    pub const versao_cliente: u32 = 0x030001ED;
    /// Perfil do sistema operacional (contêiner).
    pub const perfil_so: u32 = 0x00001331;
    /// Latência medida, em ms.
    pub const latencia: u32 = 0x01000343;
    /// RID do peer-alvo.
    pub const rid_alvo: u32 = 0x0200030B;
    /// Opção de conexão (valor fixo 0) [?].
    pub const opcao_conexao: u32 = 0x01000377;
    pub const id_servidor: u32 = 0x0100025B;
    /// Lista de hosts UES (contêiner) e cada host (ASCIIZ).
    pub const hosts_ues: u32 = 0x00001340;
    pub const host_ues: u32 = 0x0E00036C;
    /// Código de erro ou motivo.
    pub const motivo: u32 = 0x010001D2;
    /// Redirecionamento e endereço de servidor (contêineres).
    pub const redirecionamento: u32 = 0x00001238;
    pub const endereco_servidor: u32 = 0x00001234;
    /// Endereço do servidor (IPv4 em texto).
    pub const servidor: u32 = 0x030001C9;

    // §3.2 Identidade e registro
    /// Identidade emitida (contêiner).
    pub const identidade: u32 = 0x00001233;
    pub const rid: u32 = 0x020001E1;
    pub const vip: u32 = 0x01000305;
    /// Endereço companion (IPv6, 16 bytes).
    pub const companion: u32 = 0x09000305;
    /// Credencial do nó.
    pub const credencial: u32 = 0x0A0001C8;
    /// Credencial legada (opcional) [?].
    pub const credencial_legada: u32 = 0x0A0001C7;
    /// Servidor de origem (IPv4 em texto).
    pub const servidor_origem: u32 = 0x030001E2;

    // §3.3 Redes e membros
    /// Snapshot de redes (contêiner).
    pub const snapshot: u32 = 0x00001316;
    /// Entrada de rede (contêiner).
    pub const rede: u32 = 0x00001315;
    pub const nid: u32 = 0x0D000309;
    pub const nome_rede: u32 = 0x03000306;
    pub const papel: u32 = 0x0100030A;
    /// Peer, os dados de um membro (contêiner).
    pub const peer: u32 = 0x00001317;
    /// Estado de presença.
    pub const presenca: u32 = 0x010003A0;
    /// Associação membro×rede no snapshot, ou evento de papel no 41 (contêiner).
    pub const associacao: u32 = 0x00001318;
    /// Lista de mudanças, do 41 e do 42 (contêiner).
    pub const mudancas: u32 = 0x0000131F;
    /// Upsert de membro, ou linha de aprovação no 42 (contêiner).
    pub const upsert_membro: u32 = 0x0000131E;
    /// Upsert de rede (contêiner).
    pub const upsert_rede: u32 = 0x00001323;
    /// Membro removido (contêiner).
    pub const membro_removido: u32 = 0x0000131D;
    /// Rede excluída (contêiner).
    pub const rede_excluida: u32 = 0x0000132E;
    /// Mudança de presença (contêiner).
    pub const mudanca_presenca: u32 = 0x00001366;
    /// Consulta de redes públicas (contêiner).
    pub const consulta: u32 = 0x00001332;
    /// Resultado da consulta (contêiner) e cada rede pública listada nele (contêiner).
    pub const resultado: u32 = 0x00001334;
    pub const rede_publica: u32 = 0x00001333;
    /// Contagem de membros informada.
    pub const contagem_membros: u32 = 0x01000341;
    /// ID da requisição (§5).
    pub const id_requisicao: u32 = 0x02000340;
    /// Cursor de paginação.
    pub const cursor: u32 = 0x0200030F;
    /// Pedido ou passo de entrada em rede (contêiner).
    pub const entrada: u32 = 0x0000131C;
    /// Pedido público (1) ou privado com senha (0).
    pub const publica: u32 = 0x0B00033F;
    /// Mensagem SH embutida.
    pub const blob_sh: u32 = 0x0A00030E;
    /// Sequência da entrada (§5).
    pub const sequencia: u32 = 0x010003BE;
    /// Status da entrada (0 = prosseguir).
    pub const status_entrada: u32 = 0x02000303;
    /// Contexto: o eco da sequência de gestão (§5).
    pub const contexto: u32 = 0x0100034A;
    /// Resposta de operação de rede (contêiner).
    pub const resposta_rede: u32 = 0x0000131A;
    /// Ação de rede.
    pub const acao: u32 = 0x0100030C;
    /// Pedido de gestão (contêiner).
    pub const gestao: u32 = 0x00001319;
    /// Descritor de criação (contêiner).
    pub const descritor: u32 = 0x00001314;
    /// Tipo de rede na criação (0 = privada com senha).
    pub const tipo_rede: u32 = 0x0B000308;
    /// Verificador da senha da rede.
    pub const verificador: u32 = 0x0A000307;

    // §3.4 Broker de peers
    /// CID, logo depois do opcode em toda mensagem de broker (§8.1).
    pub const cid: u32 = 0x020001C1;
    /// Oferta de conexão (contêiner) e o segredo compartilhado da conexão.
    pub const oferta_conexao: u32 = 0x00001235;
    pub const segredo: u32 = 0x0A0001CD;
    /// Listeners TCP anunciados no op 2 e candidatos TCP encaminhados no op 6 (contêineres).
    pub const listeners_tcp: u32 = 0x00001230;
    pub const candidatos_tcp: u32 = 0x00001236;
    /// Candidato, um endpoint (contêiner), com o IP em texto e a porta.
    pub const candidato: u32 = 0x0000127D;
    pub const ip_candidato: u32 = 0x030001C2;
    pub const porta_candidato: u32 = 0x010001C3;
    /// Marca do servidor no candidato do op 6 [?]: lida e ignorada.
    pub const marca_candidato: u32 = 0x0B000360;
    /// Candidatos UDP locais (op 28) e os encaminhados (op 29) (contêineres).
    pub const candidatos_udp: u32 = 0x0000127B;
    pub const candidatos_udp_remotos: u32 = 0x0000127C;
    /// Nonce UDP, de 1 a 65535.
    pub const nonce: u32 = 0x0100020A;
    /// Endpoint UDP mapeado, anunciado (op 3) e encaminhado (op 7) (contêineres).
    pub const endpoint_mapeado: u32 = 0x00001231;
    pub const endpoint_remoto: u32 = 0x00001237;
    pub const ip_mapeado: u32 = 0x030001C4;
    pub const porta_mapeada: u32 = 0x010001C5;
    /// Flags de mapeamento A e B (enviar 0) [?].
    pub const mapeamento_a: u32 = 0x0B0001DC;
    pub const mapeamento_b: u32 = 0x0B0001DB;
    /// Oferta de relay (contêiner): host, porta e ticket.
    pub const oferta_relay: u32 = 0x0000123F;
    pub const host_relay: u32 = 0x030001CB;
    pub const porta_relay: u32 = 0x010001CC;
    pub const ticket: u32 = 0x090001CA;
};

/// Os valores fixos do Login (§6.2). A semântica é desconhecida, e se o oficial recusa outros
/// valores também (§14, item 3).
pub const fixo = struct {
    pub const perfil_login_a = 11;
    pub const perfil_login_b = 31;
    pub const perfil_login_c = 0;
    pub const componente = 8;
    pub const versao_cliente = "2.1.4951.1";
    pub const opcao_conexao = 0;
};

/// O perfil de SO (0x1331, §6.2): dez campos, nesta ordem, com os valores de uma instalação
/// oficial conhecida (Windows 10 build 19045, x64). Vão literalmente [P].
pub const perfil_so = [_]struct { tag: u32, valor: u32 }{
    .{ .tag = 0x01000337, .valor = 10 }, // versão principal do SO
    .{ .tag = 0x01000338, .valor = 0 }, // versão secundária
    .{ .tag = 0x01000339, .valor = 19045 }, // build
    .{ .tag = 0x0100033A, .valor = 0 }, // service pack
    .{ .tag = 0x0B00033B, .valor = 0 }, // flag
    .{ .tag = 0x0B00039F, .valor = 1 }, // flag
    .{ .tag = 0x010003C8, .valor = 0 }, // ?
    .{ .tag = 0x010003C9, .valor = 0x8664 }, // arquitetura (AMD64)
    .{ .tag = 0x0B00033C, .valor = 1 }, // flag (64 bits?)
    .{ .tag = 0x010003DC, .valor = 1 }, // ?
};

/// Os seletores de bootstrap do registro vão de 1 a 1000; nenhum RID emitido cai aí
/// (spec 01 §10.1).
pub const max_seletor = 1000;
pub const min_credencial = 6;
pub const max_credencial = 4096;
pub const max_hosts_ues = 32;
/// Um nome de nó ou de rede tem de 1 a 255 unidades UTF-16 (§2.4).
pub const max_unidades_nome = 255;
/// O maior Login: propósito 4 com um nome de 255 unidades (256 bytes fixos + 2 por unidade).
pub const max_login = 256 + 2 * max_unidades_nome;
/// O maior blob SH que se lê num 40: o SH-2 com o maior salt (spec 01 §8.3).
pub const max_blob_sh = sh.max_message;
/// Os maiores pedidos de rede, para o buffer de `montar`. A busca, com 256 unidades de texto.
pub const max_busca = 12 + 8 + 16 + 16 + 8 + tlv.max_fio_escrita;
/// O pedido de entrada, com um nome de 255 unidades e o SH-1, que tem sempre 20 bytes.
pub const max_pedido_entrada = 12 + 8 + (8 + 2 * max_unidades_nome + 2) + 12 + (8 + 20) + 16 + 12;
/// A continuação, com o SH-3 de um valor público de 192 bytes.
pub const max_continuacao_entrada = 12 + 8 + (8 + 12 + sh.prime_length) + 12;
/// A criação, com um nome de 255 unidades e o maior verificador.
pub const max_criacao = 12 + 8 + 12 + 16 + 12 + 8 + 12 + (8 + 2 * max_unidades_nome + 2) + (8 + sh.max_verifier_blob);
/// A gestão, com o RID do alvo.
pub const max_gestao = 12 + 8 + 12 + 16 + 12 + 24 + 16;

/// O segredo da conexão (0x0A0001CD) tem de 6 a 1024 bytes (§8.3).
pub const min_segredo = 6;
pub const max_segredo = 1024;
/// O ticket de relay tem exatamente 256 bytes (§8.5).
pub const tamanho_ticket = 256;
/// Candidatos por mensagem, nos dois sentidos (§8.4 e §8.6).
pub const max_candidatos = 32;
/// O maior IP em texto que se escreve: o IPv6 com os oito grupos (`ffff:…:ffff`).
pub const max_texto_ip = 39;
/// Um candidato no fio: o contêiner, o IP em texto e a porta.
const max_candidato = 8 + (8 + 2 * max_texto_ip + 2) + 12;
/// Os pedidos do broker (2, 3, 22 e 28) cabem em `max_broker` bytes: o maior é o 28 com 32
/// candidatos IPv6 e o nonce.
pub const max_broker = 12 + 16 + 8 + max_candidatos * max_candidato + 12;

pub const ErroEscrita = tlv.ErroEscrita || error{
    NomeInvalido,
    /// ID de requisição, sequência ou contexto zero (§5).
    CorrelacaoInvalida,
    /// NID todo zero, RID zero, CID zero ou nonce zero.
    ValorInvalido,
    /// Candidato fora da regra de §8.6 (porta 0, IP proibido ou com zona), ou fora de 1..32.
    CandidatoInvalido,
    /// Blob SH fora do formato da mensagem que o campo leva (spec 01 §8.2 e §8.3).
    BlobInvalido,
    /// Verificador fora do formato, ou com `v` fora de `0 < v < N` (spec 01 §9.3).
    VerificadorInvalido,
};

/// Por que um 37 que é da operação pendente (mesmo ID) não fecha com ela (§7.9.4, §7.10,
/// §7.11). Qualquer um deles é erro da operação, não da sessão.
pub const ErroConferencia = error{
    /// A ação não é a do pedido.
    AcaoErrada,
    /// O contexto não é o eco da sequência enviada.
    ContextoErrado,
    /// O sucesso não traz o que devia, ou traz outra rede ou outro alvo.
    RespostaIncoerente,
    /// Sucesso de entrada privada antes da prova do servidor (SH-6).
    ForaDeOrdem,
};

pub const ErroLeitura = tlv.ErroLeitura || error{
    /// O opcode não é o da mensagem pedida.
    OpErrado,
    /// RID zero ou dentro da faixa dos seletores de bootstrap.
    RidInvalido,
    /// VIP fora de 26.0.0.0/8.
    VipInvalido,
    /// Endereço companion todo zero.
    CompanionInvalido,
    /// Credencial fora de 6..4096 bytes, ou credencial legada acima de 4096.
    CredencialInvalida,
    /// Texto que devia ser um IPv4 literal e não é, ou host UES proibido.
    IpInvalido,
    /// ID do servidor zero, NID todo zero, VIP sem endereço companion, mais de 32 hosts UES, CID
    /// zero, porta do relay fora de 1..65535 ou mais de 32 candidatos.
    ValorInvalido,
    /// ID de requisição, sequência ou contexto fora da regra de §5.
    CorrelacaoInvalida,
    /// Blob SH vazio ou grande demais, ausente com status 0 ou presente com status ≠ 0.
    BlobInvalido,
    /// Segredo da conexão fora de 6..1024 bytes (§8.3).
    SegredoInvalido,
};

// --- Login (op 20, §6) e heartbeat (op 4, §7.4) -------------------------------------------

/// O Login, primeira mensagem depois do rekey (§6.2). Não leva credencial: o RID e o
/// propósito já vieram no handshake.
pub const Login = struct {
    /// O nome do nó, em UTF-8 (ver `validarNome`).
    nome: []const u8,
    /// O que muda com o propósito do RSession: o registro (3) não leva latência; a anexação
    /// (4) leva o perfil de SO e a latência; o broker (5), a latência e o RID do peer-alvo.
    proposito: union(rsa.Purpose) {
        register,
        attach: struct { latencia: u32 },
        broker: struct { latencia: u32, alvo: u64 },
    },

    /// Escreve o Login na ordem da tabela de §6.2 [P]. Latência 0 fica de fora.
    pub fn escrever(self: Login, w: *std.Io.Writer) ErroEscrita!void {
        try validarNome(self.nome);
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.login));
        try e.int32(tag.perfil_login_a, fixo.perfil_login_a);
        try e.abrir(tag.identificacao);
        try e.int32(tag.perfil_login_b, fixo.perfil_login_b);
        try e.int32(tag.perfil_login_c, fixo.perfil_login_c);
        try e.texto(tag.nome_no, self.nome);
        e.fechar();
        try e.abrir(tag.versao);
        try e.int32(tag.componente, fixo.componente);
        try e.texto(tag.versao_cliente, fixo.versao_cliente);
        e.fechar();
        switch (self.proposito) {
            .register => {},
            .attach => |a| {
                try e.abrir(tag.perfil_so);
                for (perfil_so) |c| switch (tlv.tipoDe(c.tag)) {
                    .flag => try e.flag(c.tag, c.valor != 0),
                    else => try e.int32(c.tag, c.valor),
                };
                e.fechar();
                if (a.latencia != 0) try e.int32(tag.latencia, a.latencia);
            },
            .broker => |b| {
                if (b.latencia != 0) try e.int32(tag.latencia, b.latencia);
                try e.int64(tag.rid_alvo, b.alvo);
                try e.int32(tag.opcao_conexao, fixo.opcao_conexao);
            },
        }
    }

    /// Monta o Login em `buf`; `max_login` bytes sempre bastam.
    pub fn montar(self: Login, buf: []u8) ErroEscrita![]u8 {
        var w: std.Io.Writer = .fixed(buf);
        try self.escrever(&w);
        return w.buffered();
    }
};

/// A latência do Login (§6.2): os três intervalos medidos no SH, em ns, arredondados para ms
/// ao mais próximo com empate para o par; vale o menor, saturado num u32.
pub fn latencia(intervalos_ns: [3]u64) u32 {
    var menor: u64 = std.math.maxInt(u64);
    for (intervalos_ns) |ns| {
        var ms = ns / std.time.ns_per_ms;
        const resto = ns % std.time.ns_per_ms;
        if (resto > std.time.ns_per_ms / 2 or (resto == std.time.ns_per_ms / 2 and ms % 2 == 1)) ms += 1;
        menor = @min(menor, ms);
    }
    return std.math.cast(u32, menor) orelse std.math.maxInt(u32);
}

/// Confere um nome de nó ou de rede do próprio cliente (§2.4): UTF-8 válido, de 1 a 255
/// unidades UTF-16, sem controle (C0, DEL, C1) e sem ser só espaços. "Espaço" aqui é qualquer
/// caractere White_Space do Unicode, a leitura mais estrita.
pub fn validarNome(nome: []const u8) (tlv.ErroTexto || error{NomeInvalido})!void {
    const view = std.unicode.Utf8View.init(nome) catch return error.Utf8Invalido;
    var it = view.iterator();
    var unidades: usize = 0;
    var so_espacos = true;
    while (it.nextCodepoint()) |c| {
        if (tlv.ehControle(c)) return error.Controle;
        unidades += if (c >= 0x10000) 2 else 1;
        if (!ehEspaco(c)) so_espacos = false;
    }
    if (unidades == 0 or unidades > max_unidades_nome or so_espacos) return error.NomeInvalido;
}

/// White_Space do Unicode, fora os controles (que `validarNome` já recusa).
fn ehEspaco(c: u21) bool {
    return switch (c) {
        0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000 => true,
        else => false,
    };
}

/// O heartbeat (op 4, §7.4): só o opcode. O servidor responde com o op 17.
pub fn escreverHeartbeat(w: *std.Io.Writer) std.Io.Writer.Error!void {
    _ = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.heartbeat));
}

pub fn montarHeartbeat(buf: []u8) std.Io.Writer.Error![]u8 {
    var w: std.Io.Writer = .fixed(buf);
    try escreverHeartbeat(&w);
    return w.buffered();
}

// --- Operações de rede: o que o cliente manda (§7.8 a §7.11) -------------------------------

/// Um contador único para ID de requisição, sequência e contexto, uma das alocações
/// compatíveis de §5: 1, 2, 3…, com volta de 2³²−1 para 1. Nunca dá 0.
pub const Contador = struct {
    ultimo: u32 = 0,

    pub fn proximo(c: *Contador) u32 {
        c.ultimo = if (c.ultimo == std.math.maxInt(u32)) 1 else c.ultimo + 1;
        return c.ultimo;
    }
};

/// Ação de rede (0x0100030C, §7.11).
pub const Acao = enum(u32) {
    criar = 1,
    /// Só aparece nas respostas 37.
    entrar = 2,
    sair = 3,
    expulsar = 4,
    excluir = 7,
    conceder_admin = 8,
    revogar_admin = 9,
    /// 5, 6 e outras são desconhecidas [?].
    _,
};

/// Busca de redes públicas (op 43, §7.8). A resposta é o 45 com o mesmo ID.
pub const BuscaPublica = struct {
    /// ≠ 0.
    id: u64,
    /// 0 na primeira página. Depois, o próximo cursor do 45, opaco, com o mesmo texto.
    cursor: u64 = 0,
    /// O texto buscado, em UTF-8. Vazio lista tudo.
    texto: []const u8,

    pub fn escrever(self: BuscaPublica, w: *std.Io.Writer) ErroEscrita!void {
        if (self.id == 0) return error.CorrelacaoInvalida;
        var fio: [tlv.max_fio_escrita]u8 = undefined;
        const texto = try tlv.textoParaFio(self.texto, &fio);
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.buscar_redes));
        try e.abrir(tag.consulta);
        try e.int64(tag.id_requisicao, self.id);
        try e.int64(tag.cursor, self.cursor);
        try e.registro(tag.nome_rede, texto);
        e.fechar();
    }

    /// `max_busca` bytes sempre bastam.
    pub fn montar(self: BuscaPublica, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// O primeiro pedido de entrada em rede (op 39, §7.9.1). Na pública, o servidor responde com
/// o 37 (ou recusa com o 40). Na privada, o SH segue em passos 40 e continuações até o 37.
pub const PedidoEntrada = struct {
    /// O nome exato da rede, em UTF-8 (ver `validarNome`).
    nome: []const u8,
    /// `null` pede a entrada como pública, sem senha. Na privada, o SH-1 do cliente, com a
    /// identidade da rede (`sh.networkId(nome)`) no lugar do RID.
    hello: ?[]const u8,
    /// ≠ 0.
    id: u64,
    /// ≠ 0 e única entre as entradas em andamento na sessão (§5).
    sequencia: u32,

    pub fn escrever(self: PedidoEntrada, w: *std.Io.Writer) ErroEscrita!void {
        try validarNome(self.nome);
        if (self.id == 0 or self.sequencia == 0) return error.CorrelacaoInvalida;
        if (self.hello) |h| try conferirHello(h, self.nome);
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.entrar_rede));
        try e.abrir(tag.entrada);
        try e.texto(tag.nome_rede, self.nome);
        try e.flag(tag.publica, self.hello == null);
        if (self.hello) |h| try e.blob(tag.blob_sh, h);
        try e.int64(tag.id_requisicao, self.id);
        try e.int32(tag.sequencia, self.sequencia);
        e.fechar();
    }

    /// `max_pedido_entrada` bytes sempre bastam.
    pub fn montar(self: PedidoEntrada, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// A continuação SH de uma entrada privada (op 39, §7.9.2): só o blob e a sequência do
/// primeiro pedido. O servidor a reconhece pela falta do nome [P].
pub const ContinuacaoEntrada = struct {
    /// O SH-3 (resposta ao SH-2) ou o SH-5 (resposta ao SH-4) do cliente.
    blob: []const u8,
    /// A mesma do primeiro pedido.
    sequencia: u32,

    pub fn escrever(self: ContinuacaoEntrada, w: *std.Io.Writer) ErroEscrita!void {
        if (self.sequencia == 0) return error.CorrelacaoInvalida;
        try conferirContinuacao(self.blob);
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.entrar_rede));
        try e.abrir(tag.entrada);
        try e.blob(tag.blob_sh, self.blob);
        try e.int32(tag.sequencia, self.sequencia);
        e.fechar();
    }

    /// `max_continuacao_entrada` bytes sempre bastam.
    pub fn montar(self: ContinuacaoEntrada, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// O SH-1 de uma entrada privada (spec 01 §8.3 e §9.1): só o índice 1 e a identidade da rede
/// do nome pedido, em 8 bytes LE. Um hello de outro nome levaria a "senha errada".
fn conferirHello(hello: []const u8, nome: []const u8) ErroEscrita!void {
    const v = sh.decode(1, hello, 1, .{.identity}) catch return error.BlobInvalido;
    const id = sh.networkId(nome) catch unreachable; // o nome já passou por `validarNome`
    if (v[0].len != 8 or std.mem.readInt(u64, v[0][0..8], .little) != id) return error.BlobInvalido;
}

/// Uma continuação leva o SH-3 (valor público de 1 a 192 bytes) ou o SH-5 (prova de 20 bytes),
/// no formato estrito de spec 01 §8.2.
fn conferirContinuacao(blob: []const u8) ErroEscrita!void {
    if (sh.decode(1, blob, 3, .{.public}) catch null) |v| {
        if (v[0].len <= sh.prime_length) return;
    } else if (sh.decode(1, blob, 5, .{.proof}) catch null) |v| {
        if (v[0].len == sh.proof_length) return;
    }
    return error.BlobInvalido;
}

/// Criação de rede (op 52, ação 1, §7.10). A resposta é o 37 com a rede criada, sem 41 nem 42.
pub const Criacao = struct {
    /// ≠ 0.
    id: u64,
    /// A sequência, ≠ 0, que o servidor ecoa no 37 (§5).
    contexto: u32,
    /// Em UTF-8 (ver `validarNome`).
    nome: []const u8,
    tipo: union(enum) {
        /// O blob do verificador da senha (`sh.verifierBlob`, spec 01 §9.3).
        privada: []const u8,
        /// Tipo 1, sem verificador. Se o oficial deixa clientes criarem rede pública é [?].
        publica,
    },

    pub fn escrever(self: Criacao, w: *std.Io.Writer) ErroEscrita!void {
        try validarNome(self.nome);
        if (self.id == 0 or self.contexto == 0) return error.CorrelacaoInvalida;
        switch (self.tipo) {
            .privada => |v| _ = sh.parseVerifierBlob(v) catch return error.VerificadorInvalido,
            .publica => {},
        }
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.gestao_rede));
        try e.abrir(tag.gestao);
        try e.int32(tag.acao, @backingInt(Acao.criar));
        try e.int64(tag.id_requisicao, self.id);
        try e.int32(tag.contexto, self.contexto);
        try e.abrir(tag.descritor);
        try e.flag(tag.tipo_rede, self.tipo == .publica);
        try e.texto(tag.nome_rede, self.nome);
        switch (self.tipo) {
            .privada => |v| try e.blob(tag.verificador, v),
            .publica => {},
        }
        e.fechar();
        e.fechar();
    }

    /// `max_criacao` bytes sempre bastam.
    pub fn montar(self: Criacao, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// Gestão de rede (op 52, ações 3, 4, 7, 8 e 9, §7.11). A resposta é o 37 com o mesmo ID e o
/// contexto ecoado. Mande sempre ação, ID e contexto: sem eles, o servidor próprio não responde.
pub const Gestao = struct {
    /// ≠ 0.
    id: u64,
    /// A sequência, ≠ 0, que o servidor ecoa no 37 (§5).
    contexto: u32,
    /// Não todo zero.
    nid: [16]u8,
    operacao: Operacao,

    pub const Operacao = union(enum) {
        sair,
        /// O RID do membro expulso.
        expulsar: u64,
        excluir,
        /// O RID de quem vira administrador. No servidor próprio, também aprova um pendente,
        /// direto para o papel 2 [E].
        conceder_admin: u64,
        /// O RID de quem volta a membro. No servidor próprio, aprova um pendente (papel 0 → 1) [E].
        revogar_admin: u64,

        pub fn acao(o: Operacao) Acao {
            return switch (o) {
                .sair => .sair,
                .expulsar => .expulsar,
                .excluir => .excluir,
                .conceder_admin => .conceder_admin,
                .revogar_admin => .revogar_admin,
            };
        }

        /// O RID do alvo, que só as ações 4, 8 e 9 levam.
        pub fn alvo(o: Operacao) ?u64 {
            return switch (o) {
                .expulsar, .conceder_admin, .revogar_admin => |rid| rid,
                .sair, .excluir => null,
            };
        }
    };

    pub fn escrever(self: Gestao, w: *std.Io.Writer) ErroEscrita!void {
        if (self.id == 0 or self.contexto == 0) return error.CorrelacaoInvalida;
        if (zerado(&self.nid)) return error.ValorInvalido;
        const alvo = self.operacao.alvo();
        if (alvo != null and alvo.? == 0) return error.ValorInvalido;
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.gestao_rede));
        try e.abrir(tag.gestao);
        try e.int32(tag.acao, @backingInt(self.operacao.acao()));
        try e.int64(tag.id_requisicao, self.id);
        try e.int32(tag.contexto, self.contexto);
        try e.guid(tag.nid, self.nid);
        if (alvo) |rid| try e.int64(tag.rid, rid);
        e.fechar();
    }

    /// `max_gestao` bytes sempre bastam.
    pub fn montar(self: Gestao, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

fn montarEm(buf: []u8, msg: anytype) ErroEscrita![]u8 {
    var w: std.Io.Writer = .fixed(buf);
    try msg.escrever(&w);
    return w.buffered();
}

// --- Broker de peers: o que o cliente manda (§8.4) -----------------------------------------
//
// O iniciador manda pela sessão de propósito 5; o aceitante, pela sessão de anexação. O CID
// vai logo depois do opcode (§8.1).

/// Candidatos TCP (op 2, §8.4). Sem listeners, é o pedido simples do iniciador ("quero os
/// candidatos TCP do outro lado"). Com listeners, o anúncio do aceitante, de 1 a 32.
pub const PedidoTcp = struct {
    /// ≠ 0: o do NewConnection.
    cid: u64,
    /// Os endereços em que o aceitante escuta, com a porta (§8.4, candidatos locais).
    listeners: []const IpAddress = &.{},

    pub fn escrever(self: PedidoTcp, w: *std.Io.Writer) ErroEscrita!void {
        if (self.cid == 0) return error.ValorInvalido;
        if (self.listeners.len > max_candidatos) return error.CandidatoInvalido;
        for (self.listeners) |l| try conferirCandidato(l);
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.candidatos_tcp));
        try e.int64(tag.cid, self.cid);
        if (self.listeners.len != 0) {
            try e.abrir(tag.listeners_tcp);
            for (self.listeners) |l| try escreverCandidato(&e, tag.ip_candidato, tag.porta_candidato, l);
            e.fechar();
        }
    }

    /// `max_broker` bytes sempre bastam.
    pub fn montar(self: PedidoTcp, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// Candidatos UDP locais (op 28, §8.4): de 1 a 32, todos com a porta do socket UDP.
pub const AnuncioUdp = struct {
    /// ≠ 0.
    cid: u64,
    locais: []const IpAddress,
    /// Só o aceitante manda, de 1 a 65535; o iniciador omite (§8.4).
    nonce: ?u16 = null,

    pub fn escrever(self: AnuncioUdp, w: *std.Io.Writer) ErroEscrita!void {
        if (self.cid == 0) return error.ValorInvalido;
        if (self.nonce) |n| if (n == 0) return error.ValorInvalido;
        if (self.locais.len == 0 or self.locais.len > max_candidatos) return error.CandidatoInvalido;
        for (self.locais) |l| try conferirCandidato(l);
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.candidatos_udp));
        try e.int64(tag.cid, self.cid);
        try e.abrir(tag.candidatos_udp);
        for (self.locais) |l| try escreverCandidato(&e, tag.ip_candidato, tag.porta_candidato, l);
        if (self.nonce) |n| try e.int32(tag.nonce, n);
        e.fechar();
    }

    /// `max_broker` bytes sempre bastam.
    pub fn montar(self: AnuncioUdp, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// O endpoint UDP mapeado (op 3, §8.4), obtido no UES (apêndice A).
pub const AnuncioMapeado = struct {
    /// ≠ 0.
    cid: u64,
    /// O IPv4 e a porta mapeados.
    ip: [4]u8,
    porta: u16,
    /// Só o aceitante, o mesmo do op 28.
    nonce: ?u16 = null,

    pub fn escrever(self: AnuncioMapeado, w: *std.Io.Writer) ErroEscrita!void {
        if (self.cid == 0) return error.ValorInvalido;
        if (self.nonce) |n| if (n == 0) return error.ValorInvalido;
        const ip: IpAddress = .{ .ip4 = .{ .bytes = self.ip, .port = self.porta } };
        try conferirCandidato(ip);
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.endpoint_mapeado));
        try e.int64(tag.cid, self.cid);
        try e.abrir(tag.endpoint_mapeado);
        var buf: [max_texto_ip]u8 = undefined;
        try e.texto(tag.ip_mapeado, textoDoIp(ip, &buf));
        try e.int32(tag.porta_mapeada, self.porta);
        try e.flag(tag.mapeamento_a, false);
        try e.flag(tag.mapeamento_b, false);
        if (self.nonce) |n| try e.int32(tag.nonce, n);
        e.fechar();
    }

    /// `max_broker` bytes sempre bastam.
    pub fn montar(self: AnuncioMapeado, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// Pedido de relay (op 22, §8.4): só o CID. A resposta é o 23 com o ticket deste lado.
pub const PedidoRelay = struct {
    /// ≠ 0.
    cid: u64,

    pub fn escrever(self: PedidoRelay, w: *std.Io.Writer) ErroEscrita!void {
        if (self.cid == 0) return error.ValorInvalido;
        var e = try tlv.Codificador.mensagem(w, .cliente, @backingInt(OpCliente.pedido_relay));
        try e.int64(tag.cid, self.cid);
    }

    /// `max_broker` bytes sempre bastam.
    pub fn montar(self: PedidoRelay, buf: []u8) ErroEscrita![]u8 {
        return montarEm(buf, self);
    }
};

/// Um candidato que o próprio cliente anuncia (§8.4 e §8.6): porta ≠ 0, sem zona e fora das
/// classes proibidas. O loopback passa, para os testes locais.
fn conferirCandidato(ip: IpAddress) ErroEscrita!void {
    if (ip.getPort() == 0 or candidatoProibido(ip)) return error.CandidatoInvalido;
    switch (ip) {
        .ip4 => {},
        .ip6 => |a| if (!a.interface.isNone()) return error.CandidatoInvalido,
    }
}

fn escreverCandidato(e: *tlv.Codificador, tag_ip: u32, tag_porta: u32, ip: IpAddress) ErroEscrita!void {
    var buf: [max_texto_ip]u8 = undefined;
    try e.abrir(tag.candidato);
    try e.texto(tag_ip, textoDoIp(ip, &buf));
    try e.int32(tag_porta, ip.getPort());
    e.fechar();
}

/// O IP em texto (§2.4): IPv4 com pontos, ou IPv6 na forma compacta do RFC 5952, sem zona.
fn textoDoIp(ip: IpAddress, buf: *[max_texto_ip]u8) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    switch (ip) {
        .ip4 => |a| w.print("{d}.{d}.{d}.{d}", .{ a.bytes[0], a.bytes[1], a.bytes[2], a.bytes[3] }) catch unreachable,
        .ip6 => |a| w.print("{f}", .{std.Io.net.Ip6Address.Unresolved{ .bytes = a.bytes, .interface_name = null }}) catch unreachable,
    }
    return w.buffered();
}

// --- Mensagens do servidor ----------------------------------------------------------------

/// Uma mensagem do servidor, já lida e validada.
pub const DoServidor = union(enum) {
    registered: Registered,
    login_complete: LoginComplete,
    networks: Networks,
    /// Op 17, resposta de heartbeat. Não precisa ser correlacionada (§7.4).
    heartbeat,
    encerrada: Encerrada,
    redirect: Redirect,
    /// Op 9: o formato é desconhecido e o cliente ignora (§7.13).
    mensagem,
    /// Op 37: entregue à operação de rede pendente (`conferirEntrada`, `conferirCriacao`,
    /// `conferirGestao`).
    resposta_rede: RespostaRede,
    /// Op 40: entregue à entrada privada pendente (`corresponde`).
    passo_entrada: PassoEntrada,
    networks_changes: NetworksChanges,
    join_approved: JoinApproved,
    recusa: Recusa,
    /// Op 45: entregue à busca pendente, se o ID for o dela.
    public_networks: PublicNetworks,
    /// Op 11: a oferta de conexão do broker (§8.3).
    new_connection: NewConnection,
    /// Ops 6, 7, 29 e 23: entregues à tentativa de peer com o mesmo CID (§8.6, ver `cidBroker`).
    candidatos_tcp: CandidatosTcp,
    endpoint_mapeado: EndpointMapeado,
    candidatos_udp: CandidatosUdp,
    oferta_relay: OfertaRelay,
    /// Outro opcode: fica para as outras camadas, com o nível externo já validado.
    outro: tlv.Mensagem,

    /// O CID de uma mensagem de broker (11, 6, 7, 23 e 29); `null` nas outras. Mensagem com CID
    /// que não é o de uma tentativa conhecida se descarta (§8.6).
    pub fn cidBroker(d: DoServidor) ?u64 {
        return switch (d) {
            .new_connection => |m| m.cid,
            .candidatos_tcp => |m| m.cid,
            .endpoint_mapeado => |m| m.cid,
            .candidatos_udp => |m| m.cid,
            .oferta_relay => |m| m.cid,
            else => null,
        };
    }
};

/// Lê uma mensagem do servidor e despacha pelo opcode. O Redirect sai daqui como qualquer
/// outra, e o chamador o confere antes de processar o resto (§7.12).
pub fn lerDoServidor(bytes: []const u8) ErroLeitura!DoServidor {
    const m = try tlv.lerMensagem(bytes, .servidor);
    return switch (@as(OpServidor, @fromBackingInt(m.op))) {
        .registered => .{ .registered = try .ler(m) },
        .login_complete => .{ .login_complete = try .ler(m) },
        .networks => .{ .networks = try .ler(m) },
        .heartbeat => .heartbeat,
        .encerrada => .{ .encerrada = try .ler(m) },
        .redirect => .{ .redirect = try .ler(m) },
        .mensagem => .mensagem,
        .resposta_rede => .{ .resposta_rede = try .ler(m) },
        .passo_entrada => .{ .passo_entrada = try .ler(m) },
        .networks_changes => .{ .networks_changes = try .ler(m) },
        .join_approved => .{ .join_approved = try .ler(m) },
        .recusa => .{ .recusa = try .ler(m) },
        .public_networks => .{ .public_networks = try .ler(m) },
        .new_connection => .{ .new_connection = try .ler(m) },
        .candidatos_tcp => .{ .candidatos_tcp = try .ler(m) },
        .endpoint_mapeado => .{ .endpoint_mapeado = try .ler(m) },
        .candidatos_udp => .{ .candidatos_udp = try .ler(m) },
        .oferta_relay => .{ .oferta_relay = try .ler(m) },
        _ => .{ .outro = m },
    };
}

fn conferirOp(m: tlv.Mensagem, op: OpServidor) ErroLeitura!void {
    if (m.op != @backingInt(op)) return error.OpErrado;
}

/// A identidade emitida no registro (op 8, §6.4 e spec 01 §10.3). É o que o cliente persiste
/// (§11): a credencial é segredo.
pub const Registered = struct {
    /// > 1000: fora da faixa dos seletores.
    rid: u64,
    /// Em 26.0.0.0/8.
    vip: [4]u8,
    /// O eco do nome do nó, na leitura estrita.
    nome: tlv.Texto,
    /// 16 bytes, não todos zero.
    companion: [16]u8,
    /// De 6 a 4096 bytes. É a senha SH dos propósitos 4 e 5, como bytes crus.
    credencial: []const u8,
    /// O host das sessões seguintes, de um IPv4 literal.
    servidor_origem: [4]u8,
    /// Opcional, até 4096 bytes, uso desconhecido [?]: guarde, mas não use.
    credencial_legada: ?[]const u8,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!Registered {
        try conferirOp(m, .registered);
        const id = try (try m.raiz.obrigatorio(tag.identidade)).conteiner();
        const rid = try (try id.obrigatorio(tag.rid)).int64();
        if (rid <= max_seletor) return error.RidInvalido;
        const companion = try (try id.obrigatorio(tag.companion)).binario(16);
        if (zerado(&companion)) return error.CompanionInvalido;
        const credencial = try (try id.obrigatorio(tag.credencial)).blob();
        if (credencial.len < min_credencial or credencial.len > max_credencial) return error.CredencialInvalida;
        var legada: ?[]const u8 = null;
        if (try id.um(tag.credencial_legada)) |r| {
            legada = try r.blob();
            if (legada.?.len > max_credencial) return error.CredencialInvalida;
        }
        return .{
            .rid = rid,
            .vip = try lerVip(try id.obrigatorio(tag.vip)),
            .nome = try (try id.obrigatorio(tag.nome_no)).textoEstrito(),
            .companion = companion,
            .credencial = credencial,
            .servidor_origem = try lerIp4(try id.obrigatorio(tag.servidor_origem)),
            .credencial_legada = legada,
        };
    }
};

/// A primeira resposta ao Login, nos três propósitos (op 21, §7.2). Os valores valem só para
/// a sessão: não persista.
pub const LoginComplete = struct {
    /// Usado no rendezvous TCP direto. Ausente: não tente TCP direto.
    id_servidor: ?u32,
    ues: HostsUes,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!LoginComplete {
        try conferirOp(m, .login_complete);
        var lc: LoginComplete = .{ .id_servidor = null, .ues = .{} };
        if (try m.raiz.um(tag.id_servidor)) |r| {
            // "≠ 0": o 0 presente invalida a mensagem, em vez de valer como ausente.
            lc.id_servidor = try r.int32();
            if (lc.id_servidor.? == 0) return error.ValorInvalido;
        }
        if (try m.raiz.um(tag.hosts_ues)) |r| {
            const lista = try r.conteiner();
            // O limite de 32 conta os registros recebidos, antes de remover duplicatas.
            if (lista.contar(tag.host_ues) > max_hosts_ues) return error.ValorInvalido;
            var it = lista.todos(tag.host_ues);
            while (it.next()) |h| lc.ues.por(try lerHostUes(h));
        }
        return lc;
    }
};

/// Os hosts UES de uma sessão, sem duplicatas e na ordem em que vieram.
pub const HostsUes = struct {
    buf: [max_hosts_ues][4]u8 = undefined,
    n: usize = 0,

    pub fn lista(h: *const HostsUes) []const [4]u8 {
        return h.buf[0..h.n];
    }

    /// A descoberta do endpoint mapeado exige dois hosts distintos; com menos, não envie op 3.
    pub fn bastamParaDescoberta(h: *const HostsUes) bool {
        return h.n >= 2;
    }

    fn por(h: *HostsUes, ip: [4]u8) void {
        for (h.lista()) |x| if (std.mem.eql(u8, &x, &ip)) return;
        h.buf[h.n] = ip;
        h.n += 1;
    }
};

/// Um host UES (§7.2): ASCIIZ de 2 a 16 bytes com o NUL, um IPv4 válido, e não 0.0.0.0,
/// multicast, broadcast nem loopback.
fn lerHostUes(r: tlv.Registro) ErroLeitura![4]u8 {
    const s = try r.asciiz();
    if (s.len + 1 < 2 or s.len + 1 > 16) return error.IpInvalido;
    const ip = ip4(s) orelse return error.IpInvalido;
    const proibido = std.mem.eql(u8, &ip, &.{ 0, 0, 0, 0 }) or
        std.mem.eql(u8, &ip, &.{ 255, 255, 255, 255 }) or
        ip[0] == 127 or (ip[0] >= 224 and ip[0] <= 239);
    if (proibido) return error.IpInvalido;
    return ip;
}

/// Papel de um nó numa rede (§7.3). Valores desconhecidos se tratam como membro.
pub const Papel = enum(u32) {
    /// Pendente de aprovação [P].
    pendente = 0,
    membro = 1,
    administrador = 2,
    _,
};

/// Estado de presença de um peer (§7.3).
pub const Presenca = enum(u32) {
    offline = 0,
    online = 1,
    /// Online, variante de significado desconhecido [?].
    online_variante = 5,
    _,

    /// Só 1 e 5 são discáveis [I].
    pub fn discavel(p: Presenca) bool {
        return p == .online or p == .online_variante;
    }
};

/// O snapshot de redes e membros (op 38, §7.3). Um 38 no meio da sessão se mescla ao estado.
pub const Networks = struct {
    /// O 0x1316. Ausente: a mensagem não muda nada.
    snapshot: ?Snapshot,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!Networks {
        try conferirOp(m, .networks);
        const r = try m.raiz.um(tag.snapshot) orelse return .{ .snapshot = null };
        return .{ .snapshot = try Snapshot.ler(try r.conteiner()) };
    }

    /// A sessão fica online com um 38 que traz o VIP próprio no nível direto do 0x1316 (§7.1).
    pub fn trazVipProprio(n: Networks) bool {
        return if (n.snapshot) |s| s.vip != null else false;
    }
};

/// O conteúdo de um 0x1316, todo validado. As listas são percorridas sob demanda, sem alocar.
pub const Snapshot = struct {
    /// O VIP próprio, opcional, em 26.0.0.0/8 [I]. Quando vem, o endereço também vem.
    vip: ?[4]u8,
    companion: ?[16]u8,
    corpo: tlv.Conteiner,

    fn ler(c: tlv.Conteiner) ErroLeitura!Snapshot {
        var s: Snapshot = .{ .vip = null, .companion = null, .corpo = c };
        if (try c.um(tag.vip)) |r| s.vip = try lerVip(r);
        if (try c.um(tag.companion)) |r| s.companion = try r.binario(16);
        if (s.vip != null and s.companion == null) return error.ValorInvalido;
        // Valida todas as entradas antes de entregar qualquer uma.
        inline for (.{ Rede, Peer, Associacao }) |T| {
            var it = c.todos(T.tag_entrada);
            while (it.next()) |r| _ = try T.ler(try r.conteiner());
        }
        return s;
    }

    pub fn redes(s: Snapshot) Entradas(Rede) {
        return .{ .it = s.corpo.todos(Rede.tag_entrada) };
    }

    pub fn peers(s: Snapshot) Entradas(Peer) {
        return .{ .it = s.corpo.todos(Peer.tag_entrada) };
    }

    pub fn associacoes(s: Snapshot) Entradas(Associacao) {
        return .{ .it = s.corpo.todos(Associacao.tag_entrada) };
    }
};

/// Percorre as entradas de um `Snapshot` devolvido por `Networks.ler`, que já as validou.
pub fn Entradas(comptime T: type) type {
    return struct {
        it: tlv.Iterador,

        pub fn next(e: *@This()) ?T {
            const r = e.it.next() orelse return null;
            return T.ler(r.conteiner() catch unreachable) catch unreachable;
        }
    };
}

/// Entrada de rede (0x1315).
pub const Rede = struct {
    /// 16 bytes, não todo zero.
    nid: [16]u8,
    /// Leitura leniente: o nome é escolhido por terceiros.
    nome: tlv.Texto,
    /// O papel do próprio nó nessa rede.
    papel: ?Papel,

    const tag_entrada = tag.rede;

    fn ler(c: tlv.Conteiner) ErroLeitura!Rede {
        return .{
            .nid = try lerNid(try c.obrigatorio(tag.nid)),
            .nome = try (try c.obrigatorio(tag.nome_rede)).texto(),
            .papel = try lerPapel(c),
        };
    }
};

/// Peer, os dados de um membro (0x1317).
pub const Peer = struct {
    rid: u64,
    /// Leitura leniente.
    nome: tlv.Texto,
    vip: [4]u8,
    /// O servidor onde se abre o propósito 5 para alcançar o peer [P]. Sem ele, o peer não é
    /// discável.
    servidor: ?[4]u8,
    /// Ausente: mantenha o estado já conhecido, ou use 0.
    presenca: ?Presenca,

    const tag_entrada = tag.peer;

    fn ler(c: tlv.Conteiner) ErroLeitura!Peer {
        var p: Peer = .{
            .rid = try lerRid(try c.obrigatorio(tag.rid)),
            .nome = try (try c.obrigatorio(tag.nome_no)).texto(),
            .vip = ipDeU32(try (try c.obrigatorio(tag.vip)).int32()),
            .servidor = null,
            .presenca = null,
        };
        if (try c.um(tag.servidor)) |r| p.servidor = try lerIp4(r);
        if (try c.um(tag.presenca)) |r| p.presenca = @fromBackingInt(try r.int32());
        return p;
    }

    /// A presença de um peer novo, criado por um upsert do 41 (§7.6 a): a explícita, ou online
    /// se veio o servidor, ou offline [I].
    pub fn presencaInicial(p: Peer) Presenca {
        return p.presenca orelse if (p.servidor != null) .online else .offline;
    }
};

/// Associação membro×rede (0x1318) no snapshot.
pub const Associacao = struct {
    rid: u64,
    nid: [16]u8,
    /// O papel do membro nessa rede.
    papel: ?Papel,

    const tag_entrada = tag.associacao;

    fn ler(c: tlv.Conteiner) ErroLeitura!Associacao {
        return .{
            .rid = try lerRid(try c.obrigatorio(tag.rid)),
            .nid = try lerNid(try c.obrigatorio(tag.nid)),
            .papel = try lerPapel(c),
        };
    }
};

/// Sessão encerrada ou substituída (op 16, §7.5).
pub const Encerrada = struct {
    motivo: ?Motivo,

    pub const Motivo = enum(u32) {
        /// A mesma identidade entrou em outra conexão [I]. Não reconecte automaticamente.
        substituida = 1,
        /// Registro recusado por limite de taxa (só o servidor próprio) [E].
        limite_de_taxa = 2,
        _,
    };

    pub fn ler(m: tlv.Mensagem) ErroLeitura!Encerrada {
        try conferirOp(m, .encerrada);
        const r = try m.raiz.um(tag.motivo) orelse return .{ .motivo = null };
        return .{ .motivo = @fromBackingInt(try r.int32()) };
    }
};

/// Use outro servidor (op 12, §7.12): 0x1238 → 0x1234 → o host. Só um IPv4 literal, sem DNS.
pub const Redirect = struct {
    host: [4]u8,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!Redirect {
        try conferirOp(m, .redirect);
        const red = try (try m.raiz.obrigatorio(tag.redirecionamento)).conteiner();
        const end = try (try red.obrigatorio(tag.endereco_servidor)).conteiner();
        return .{ .host = try lerIp4(try end.obrigatorio(tag.servidor)) };
    }
};

// --- Operações de rede: o que o servidor manda (§7.6 a §7.9, §7.14) ------------------------

/// Código de erro num 37 (0x010001D2, §12.2). Só 5 e 19 têm indício de serem do protocolo; os
/// outros são do servidor próprio [E]. Conhecido ou não, informe a recusa e mostre o número.
pub const CodigoErro = enum(u32) {
    /// Erro genérico ou interno.
    generico = 1,
    /// Rede inexistente (inclusive pública inexistente na entrada).
    nao_encontrado = 2,
    /// O solicitante (ou o alvo) não é membro.
    nao_membro = 3,
    /// Não é administrador, a rede é pública ou a criação pública está desabilitada [I].
    sem_permissao = 5,
    /// Já existe rede com esse nome.
    nome_existe = 6,
    /// Campo ausente ou malformado, ação desconhecida, expulsar a si mesmo.
    pedido_invalido = 7,
    /// O último administrador não sai nem é rebaixado enquanto houver outros membros: antes,
    /// promova outro membro ou exclua a rede [I].
    ultimo_admin = 19,
    /// Rede cheia.
    rede_cheia = 20,
    _,
};

/// Status ≠ 0 num 40 (0x02000303, §12.3), com os valores do servidor próprio [E]. Os do
/// oficial são [?]: qualquer um deles é recusa.
pub const StatusEntrada = enum(u64) {
    /// Rede inexistente ou nome inválido (pedido privado).
    rede_inexistente = 1,
    /// A rede é privada: o pedido público precisa de senha.
    exige_senha = 2,
    /// A rede é pública: o pedido privado não se aplica.
    rede_publica = 3,
    /// Hello ausente ou malformado.
    hello_invalido = 4,
    _,
};

/// Resposta de operação de rede (op 37). `ler` confere o formato; quem fecha a resposta com o
/// pedido é `conferirEntrada`, `conferirCriacao` ou `conferirGestao`.
pub const RespostaRede = struct {
    acao: Acao,
    /// ≠ 0. Diferente do pendente: é resposta de outra operação (ou atrasada), e se ignora.
    id: u64,
    /// O eco da sequência na criação e na gestão. A resposta da entrada não leva [P].
    contexto: ?u32,
    /// Presente: a operação falhou.
    erro: ?CodigoErro,
    nid: ?[16]u8,
    /// O RID do alvo (ações 4, 8 e 9).
    rid: ?u64,
    /// A rede criada (ação 1): NID, nome e papel próprio.
    rede: ?Rede,
    /// O snapshot da rede em que se entrou (ação 2), para mesclar como um 38 (§7.3).
    snapshot: ?Snapshot,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!RespostaRede {
        try conferirOp(m, .resposta_rede);
        const c = try (try m.raiz.obrigatorio(tag.resposta_rede)).conteiner();
        var r: RespostaRede = .{
            .acao = @fromBackingInt(try (try c.obrigatorio(tag.acao)).int32()),
            .id = try lerId(try c.obrigatorio(tag.id_requisicao)),
            .contexto = null,
            .erro = null,
            .nid = null,
            .rid = null,
            .rede = null,
            .snapshot = null,
        };
        // O contexto ecoa uma sequência, que é ≠ 0: um 0 presente invalida [leitura estrita].
        if (try c.um(tag.contexto)) |x| r.contexto = try lerSequencia(x);
        if (try c.um(tag.motivo)) |x| r.erro = @fromBackingInt(try x.int32());
        if (try c.um(tag.nid)) |x| r.nid = try lerNid(x);
        // RID 0 não identifica ninguém (§11): vale como ausente. Na saída e na exclusão o RID
        // não é conferido; nas ações com alvo, a falta dele já não fecha a gestão.
        if (try c.um(tag.rid)) |x| r.rid = if ((try x.int64()) == 0) null else try lerRid(x);
        if (try c.um(tag.rede)) |x| r.rede = try Rede.ler(try x.conteiner());
        if (try c.um(tag.snapshot)) |x| r.snapshot = try Snapshot.ler(try x.conteiner());
        return r;
    }

    /// Fecha a resposta com uma entrada (§7.9.4): ID (outro → `null`, ignore), ação e erro.
    /// No sucesso, o snapshot tem de trazer a rede pedida, pelo nome exato, uma vez e com o
    /// papel próprio. Na entrada privada, `provado` diz se a prova do servidor (SH-6) já foi
    /// conferida; antes dela, o sucesso é erro [P]. A pública não olha `provado`.
    pub fn conferirEntrada(r: RespostaRede, pedido: PedidoEntrada, provado: bool) ErroConferencia!?Desfecho {
        if (r.id != pedido.id) return null;
        if (r.acao != .entrar) return error.AcaoErrada;
        if (r.erro) |e| return .{ .recusada = e };
        if (pedido.hello != null and !provado) return error.ForaDeOrdem;
        const snap = r.snapshot orelse return error.RespostaIncoerente;
        var achada: ?Rede = null;
        var redes = snap.redes();
        while (redes.next()) |rede| if (rede.nome.igual(pedido.nome)) {
            if (achada != null) return error.RespostaIncoerente;
            achada = rede;
        };
        const rede = achada orelse return error.RespostaIncoerente;
        // "0x1315 da rede com o papel próprio": sem o papel, não se sabe se ficou pendente.
        if (rede.papel == null) return error.RespostaIncoerente;
        return .{ .entrou = .{ .rede = rede, .snapshot = snap } };
    }

    /// Fecha a resposta com uma criação (§7.10): ID (outro → `null`), ação, contexto e erro. No
    /// sucesso, a rede criada com o nome pedido e o papel próprio.
    pub fn conferirCriacao(r: RespostaRede, pedido: Criacao) ErroConferencia!?Desfecho {
        if (r.id != pedido.id) return null;
        if (r.acao != .criar) return error.AcaoErrada;
        if (r.contexto == null or r.contexto.? != pedido.contexto) return error.ContextoErrado;
        if (r.erro) |e| return .{ .recusada = e };
        const rede = r.rede orelse return error.RespostaIncoerente;
        // A tabela de §7.10 lista o papel sem colchetes: obrigatório [leitura estrita].
        if (!rede.nome.igual(pedido.nome) or rede.papel == null) return error.RespostaIncoerente;
        return .{ .criada = rede };
    }

    /// Fecha a resposta com uma gestão, na ordem de §7.11: ID (outro → `null`), ação, contexto,
    /// erro, NID e, nas ações 4, 8 e 9, o RID do alvo.
    pub fn conferirGestao(r: RespostaRede, pedido: Gestao) ErroConferencia!?Desfecho {
        if (r.id != pedido.id) return null;
        if (r.acao != pedido.operacao.acao()) return error.AcaoErrada;
        if (r.contexto == null or r.contexto.? != pedido.contexto) return error.ContextoErrado;
        if (r.erro) |e| return .{ .recusada = e };
        const nid = r.nid orelse return error.RespostaIncoerente;
        if (!std.mem.eql(u8, &nid, &pedido.nid)) return error.RespostaIncoerente;
        if (pedido.operacao.alvo()) |alvo| {
            const rid = r.rid orelse return error.RespostaIncoerente;
            if (rid != alvo) return error.RespostaIncoerente;
        }
        return .concluida;
    }
};

/// Um 37 que fecha com a operação pendente.
pub const Desfecho = union(enum) {
    /// O servidor recusou.
    recusada: CodigoErro,
    /// Criação: a rede criada, para mesclar ao estado.
    criada: Rede,
    /// Entrada: a rede pedida, com o papel próprio, e o snapshot para mesclar (§7.3). Papel 0:
    /// pendente de aprovação. Papel ≥ 1: a entrada só conclui com o 42 com o NID dela, que
    /// pode já ter chegado [P].
    entrou: struct { rede: Rede, snapshot: Snapshot },
    /// Gestão concluída. Sair ou excluir remove a rede; expulsar remove o membro dela;
    /// conceder dá o papel 2; revogar, o 1 (§7.11).
    concluida,
};

/// O passo do servidor na entrada em rede (op 40, §7.9.3).
pub const PassoEntrada = struct {
    /// O eco do ID. Pode faltar no oficial [P].
    id: ?u64,
    /// O eco da sequência. Pode faltar no oficial [P].
    sequencia: ?u32,
    resultado: union(enum) {
        /// Status ≠ 0: a entrada foi recusada antes do SH.
        recusada: StatusEntrada,
        /// Status 0: a próxima mensagem SH do servidor (SH-2, SH-4 ou SH-6) para a máquina SH
        /// do cliente, ou a mensagem de falha (ver `senhaErrada`).
        sh: []const u8,
    },

    pub fn ler(m: tlv.Mensagem) ErroLeitura!PassoEntrada {
        try conferirOp(m, .passo_entrada);
        const c = try (try m.raiz.obrigatorio(tag.entrada)).conteiner();
        const status = try (try c.obrigatorio(tag.status_entrada)).int64();
        var p: PassoEntrada = .{ .id = null, .sequencia = null, .resultado = undefined };
        if (try c.um(tag.id_requisicao)) |r| p.id = try lerId(r);
        if (try c.um(tag.sequencia)) |r| p.sequencia = try lerSequencia(r);
        // O contexto, se vier, vale 0 (§5).
        if (try c.um(tag.contexto)) |r| if ((try r.int32()) != 0) return error.CorrelacaoInvalida;
        const blob = if (try c.um(tag.blob_sh)) |r| try r.blob() else null;
        if (status != 0) {
            // "Ausente quando o status ≠ 0": blob junto com a recusa invalida [leitura estrita].
            if (blob != null) return error.BlobInvalido;
            p.resultado = .{ .recusada = @fromBackingInt(status) };
        } else {
            // Status 0 sempre traz o blob SH ou o de falha (§12.3).
            const b = blob orelse return error.BlobInvalido;
            if (b.len == 0 or b.len > max_blob_sh) return error.BlobInvalido;
            p.resultado = .{ .sh = b };
        }
        return p;
    }

    /// Se o passo é da entrada pendente: o ID e a sequência, quando vêm, têm de ser os dela;
    /// senão, ignore a mensagem. Como os dois podem faltar, só uma entrada privada por vez.
    pub fn corresponde(p: PassoEntrada, id: u64, sequencia: u32) bool {
        if (p.id) |x| if (x != id) return false;
        if (p.sequencia) |x| if (x != sequencia) return false;
        return true;
    }

    /// O blob é a mensagem de falha do SH (`10000004 00000000`): senha errada [P].
    pub fn senhaErrada(p: PassoEntrada) bool {
        return switch (p.resultado) {
            .sh => |b| std.mem.eql(u8, b, &sh.reject),
            .recusada => false,
        };
    }
};

/// NetworksChanges (op 41, §7.6): as mudanças incrementais, a aplicar na ordem de aparição.
pub const NetworksChanges = struct {
    /// O 0x131F. As entradas se validam uma a uma, inteiras, antes de sair de `mudancas`.
    lista: tlv.Conteiner,
    /// Quantas entradas malformadas ficaram de fora, e o erro da primeira (para o log).
    descartadas: usize,
    erro: ?ErroLeitura,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!NetworksChanges {
        try conferirOp(m, .networks_changes);
        // §7.6 dá o 0x131F como a raiz do 41; sem ele, a mensagem é inválida [leitura estrita].
        const lista = try (try m.raiz.obrigatorio(tag.mudancas)).conteiner();
        // §7.6 recomenda que uma entrada malformada invalide a mensagem toda [E]. Aqui ela fica
        // de fora sozinha: cada entrada é validada inteira antes de aplicar (§2.7), e as outras
        // valem. Derrubar a sessão por uma entrada levaria junto todos os canais de peer.
        var n: NetworksChanges = .{ .lista = lista, .descartadas = 0, .erro = null };
        var it = lista.iterador();
        while (it.next()) |r| _ = Mudanca.ler(r) catch |e| {
            n.descartadas += 1;
            if (n.erro == null) n.erro = e;
        };
        return n;
    }

    pub fn mudancas(n: NetworksChanges) Mudancas {
        return .{ .it = n.lista.iterador() };
    }
};

/// Uma entrada do 41 (§7.6).
pub const Mudanca = union(enum) {
    /// (a) 0x131E: upsert de membro ou mudança de papel.
    membro: UpsertMembro,
    /// (b) 0x1323: cria ou atualiza a rede (o corpo é o de 0x1315) [I].
    rede: Rede,
    /// (c) 0x1318: `papel[nid][alvo] = papel`.
    papel: EventoPapel,
    /// (d) 0x131D: membro removido. Se o alvo é o próprio nó, ele foi expulso: remova a rede
    /// inteira. Senão, tire o papel e o NID do peer, e descarte o peer que ficar sem redes.
    removido: MembroRemovido,
    /// (e) 0x132E: rede excluída. Remova a rede, os papéis dela e o NID de todos os peers,
    /// descartando os que ficarem sem redes.
    rede_excluida: [16]u8,
    /// (f) 0x1366: atualize a presença de um peer conhecido; desconhecido, ignore.
    presenca: MudancaPresenca,

    /// `null` para uma tag que não é de mudança: ignorada (§2.7).
    fn ler(r: tlv.Registro) ErroLeitura!?Mudanca {
        return switch (r.tag) {
            tag.upsert_membro => .{ .membro = try UpsertMembro.ler(try r.conteiner()) },
            tag.upsert_rede => .{ .rede = try Rede.ler(try r.conteiner()) },
            tag.associacao => .{ .papel = try EventoPapel.ler(try r.conteiner()) },
            tag.membro_removido => .{ .removido = try MembroRemovido.ler(try r.conteiner()) },
            tag.rede_excluida => .{ .rede_excluida = try lerNid(try (try r.conteiner()).obrigatorio(tag.nid)) },
            tag.mudanca_presenca => .{ .presenca = try MudancaPresenca.ler(try r.conteiner()) },
            else => null,
        };
    }
};

/// Percorre as mudanças válidas de um `NetworksChanges`, pulando as malformadas e as tags que
/// não são de mudança.
pub const Mudancas = struct {
    it: tlv.Iterador,

    pub fn next(m: *Mudancas) ?Mudanca {
        while (m.it.next()) |r| if (Mudanca.ler(r) catch null) |x| return x;
        return null;
    }
};

/// Upsert de membro ou mudança de papel (0x131E no 41).
pub const UpsertMembro = struct {
    nid: [16]u8,
    rid: u64,
    /// O papel do membro nessa rede.
    papel: ?Papel,
    /// Veio o VIP: o upsert completo do peer. Conhecido, atualize nome e VIP, o servidor e a
    /// presença só se vieram, e acrescente o NID. Novo, crie-o com o NID e `presencaInicial`.
    /// Sem o VIP, a entrada só aplica o papel.
    peer: ?Peer,

    fn ler(c: tlv.Conteiner) ErroLeitura!UpsertMembro {
        var u: UpsertMembro = .{
            .nid = try lerNid(try c.obrigatorio(tag.nid)),
            .rid = try lerRid(try c.obrigatorio(tag.rid)),
            .papel = try lerPapel(c),
            .peer = null,
        };
        if (try c.um(tag.vip) != null) {
            // Com o VIP, o nome é obrigatório.
            u.peer = try Peer.ler(c);
        } else {
            // Sem o VIP, os outros campos não se aplicam, mas a entrada é validada inteira.
            if (try c.um(tag.nome_no)) |r| _ = try r.texto();
            if (try c.um(tag.servidor)) |r| _ = try lerIp4(r);
            if (try c.um(tag.presenca)) |r| _ = try r.int32();
        }
        return u;
    }
};

/// Evento de papel (0x1318 no 41).
pub const EventoPapel = struct {
    alvo: u64,
    /// Quem concedeu ou revogou, se veio.
    autor: ?u64,
    nid: [16]u8,
    /// O novo papel.
    papel: ?Papel,

    fn ler(c: tlv.Conteiner) ErroLeitura!EventoPapel {
        const alvo, const autor = try lerAlvoAutor(c);
        return .{ .alvo = alvo, .autor = autor, .nid = try lerNid(try c.obrigatorio(tag.nid)), .papel = try lerPapel(c) };
    }
};

/// Membro removido (0x131D no 41).
pub const MembroRemovido = struct {
    alvo: u64,
    /// Presente na expulsão; ausente na saída voluntária.
    autor: ?u64,
    nid: [16]u8,

    fn ler(c: tlv.Conteiner) ErroLeitura!MembroRemovido {
        const alvo, const autor = try lerAlvoAutor(c);
        return .{ .alvo = alvo, .autor = autor, .nid = try lerNid(try c.obrigatorio(tag.nid)) };
    }
};

/// Mudança de presença (0x1366 no 41).
pub const MudancaPresenca = struct {
    rid: u64,
    presenca: Presenca,

    fn ler(c: tlv.Conteiner) ErroLeitura!MudancaPresenca {
        // "RID e estado": os dois obrigatórios [leitura estrita].
        return .{
            .rid = try lerRid(try c.obrigatorio(tag.rid)),
            .presenca = @fromBackingInt(try (try c.obrigatorio(tag.presenca)).int32()),
        };
    }
};

/// JoinApproved (op 42, §7.7). Chega ao nó que entrou, depois do 37 ou antes dele: guarde os
/// NIDs aprovados. O NID é o sinal de aprovação, não o RID próprio [P]. As linhas valem também
/// como mudanças de papel (um 0x131E sem VIP).
pub const JoinApproved = struct {
    /// O 0x131F, com as linhas já validadas.
    lista: tlv.Conteiner,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!JoinApproved {
        try conferirOp(m, .join_approved);
        const lista = try (try m.raiz.obrigatorio(tag.mudancas)).conteiner();
        var it = lista.todos(LinhaAprovacao.tag_entrada);
        while (it.next()) |r| _ = try LinhaAprovacao.ler(try r.conteiner());
        return .{ .lista = lista };
    }

    pub fn linhas(j: JoinApproved) Entradas(LinhaAprovacao) {
        return .{ .it = j.lista.todos(LinhaAprovacao.tag_entrada) };
    }

    /// Se alguma linha traz o NID: a entrada nessa rede foi aprovada.
    pub fn aprova(j: JoinApproved, nid: [16]u8) bool {
        var it = j.linhas();
        while (it.next()) |l| if (std.mem.eql(u8, &l.nid, &nid)) return true;
        return false;
    }
};

/// Uma linha do 42 (0x131E).
pub const LinhaAprovacao = struct {
    nid: [16]u8,
    rid: u64,
    /// A tabela de §7.7 lista o papel sem "opcional": obrigatório [leitura estrita].
    papel: Papel,

    const tag_entrada = tag.upsert_membro;

    fn ler(c: tlv.Conteiner) ErroLeitura!LinhaAprovacao {
        return .{
            .nid = try lerNid(try c.obrigatorio(tag.nid)),
            .rid = try lerRid(try c.obrigatorio(tag.rid)),
            .papel = @fromBackingInt(try (try c.obrigatorio(tag.papel)).int32()),
        };
    }
};

/// PublicNetworks (op 45, §7.8): uma página do resultado da busca.
pub const PublicNetworks = struct {
    /// O eco do ID. Diferente do pendente: resposta atrasada, ignore.
    id: u64,
    /// O próximo cursor, opaco: reenvie-o com o mesmo texto. 0: não há mais páginas.
    cursor: u64,
    resultado: tlv.Conteiner,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!PublicNetworks {
        try conferirOp(m, .public_networks);
        // O 0x1334, o ID e o cursor estão na tabela sem "opcional": obrigatórios [leitura estrita].
        const c = try (try m.raiz.obrigatorio(tag.resultado)).conteiner();
        const p: PublicNetworks = .{
            .id = try lerId(try c.obrigatorio(tag.id_requisicao)),
            .cursor = try (try c.obrigatorio(tag.cursor)).int64(),
            .resultado = c,
        };
        var it = c.todos(RedePublica.tag_entrada);
        while (it.next()) |r| _ = try RedePublica.ler(try r.conteiner());
        return p;
    }

    pub fn redes(p: PublicNetworks) Entradas(RedePublica) {
        return .{ .it = p.resultado.todos(RedePublica.tag_entrada) };
    }

    /// Quantas redes a página traz.
    pub fn quantas(p: PublicNetworks) usize {
        return p.resultado.contar(RedePublica.tag_entrada);
    }

    pub fn haMais(p: PublicNetworks) bool {
        return p.cursor != 0;
    }
};

/// Uma rede pública listada (0x1333).
pub const RedePublica = struct {
    /// Leitura leniente: o nome é escolhido por terceiros.
    nome: tlv.Texto,
    /// A ocupação informada (o servidor próprio conta os pendentes). A capacidade não vem [?].
    /// Obrigatória, como o nome [leitura estrita].
    membros: u32,

    const tag_entrada = tag.rede_publica;

    fn ler(c: tlv.Conteiner) ErroLeitura!RedePublica {
        return .{
            .nome = try (try c.obrigatorio(tag.nome_rede)).texto(),
            .membros = try (try c.obrigatorio(tag.contagem_membros)).int32(),
        };
    }
};

/// Recusa (op 44, §8.3 e §7.14). No broker (propósito 5), aborte a tentativa. No attachment,
/// registre e ignore; se veio até 5 s depois de um op 22 do aceitante, pare de mandá-lo.
pub const Recusa = struct {
    /// O RID do alvo. §7.14 não descreve o 44 do attachment: o RID é obrigatório nos dois
    /// casos [leitura estrita].
    alvo: u64,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!Recusa {
        try conferirOp(m, .recusa);
        return .{ .alvo = try lerRid(try m.raiz.obrigatorio(tag.rid)) };
    }
};

// --- Broker de peers: o que o servidor manda (§8.3 e §8.5) ---------------------------------
//
// Nos candidatos (6, 7 e 29), o que é do formato TLV fora das entradas (tipo, tamanho, singleton
// repetido, mais de 32 entradas) invalida a mensagem, como em toda mensagem (§2). Já um candidato
// inválido é descartado sozinho e não invalida a mensagem (§8.6): incompleto, com IP que não é
// um endereço, de classe proibida, porta fora de 1..65535, repetido, ou com um campo fora do
// formato TLV (texto fora da leitura estrita, porta com outro tamanho, marca fora de {0, 1}).

/// NewConnection (op 11, §8.3): a oferta de conexão, igual nos dois lados a menos do RID.
pub const NewConnection = struct {
    /// ≠ 0.
    cid: u64,
    /// O RID do outro lado: ao iniciador, o alvo pedido (confira); ao aceitante, o iniciador.
    rid: u64,
    /// A senha SH do canal de peer, bytes crus como vieram, de 6 a 1024 bytes.
    segredo: []const u8,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!NewConnection {
        try conferirOp(m, .new_connection);
        const cid = try lerCid(m.raiz);
        const oferta = try (try m.raiz.obrigatorio(tag.oferta_conexao)).conteiner();
        const segredo = try (try oferta.obrigatorio(tag.segredo)).blob();
        if (segredo.len < min_segredo or segredo.len > max_segredo) return error.SegredoInvalido;
        return .{ .cid = cid, .rid = try lerRid(try oferta.obrigatorio(tag.rid)), .segredo = segredo };
    }
};

/// Os candidatos TCP do outro lado (op 6, §8.5). O 0x1236 pode estar vazio ou ausente.
pub const CandidatosTcp = struct {
    cid: u64,
    candidatos: Candidatos,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!CandidatosTcp {
        try conferirOp(m, .candidatos_tcp);
        const cid = try lerCid(m.raiz);
        const lista = if (try m.raiz.um(tag.candidatos_tcp)) |r| try Candidatos.ler(try r.conteiner()) else Candidatos{};
        return .{ .cid = cid, .candidatos = lista };
    }
};

/// Os candidatos UDP locais do outro lado (op 29, §8.5): a cópia do 0x127B dele, com o nonce.
pub const CandidatosUdp = struct {
    cid: u64,
    candidatos: Candidatos,
    /// O nonce do aceitante, que o iniciador lê daqui; `null` se veio fora de 1..65535 ou não veio.
    nonce: ?u16,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!CandidatosUdp {
        try conferirOp(m, .candidatos_udp);
        const cid = try lerCid(m.raiz);
        // O servidor oficial pode mandar o 29 só com o opcode e o CID, sem o 0x127C [P]: a lista
        // fica vazia e o nonce, ausente.
        const r = try m.raiz.um(tag.candidatos_udp_remotos) orelse return .{ .cid = cid, .candidatos = .{}, .nonce = null };
        const c = try r.conteiner();
        return .{ .cid = cid, .candidatos = try Candidatos.ler(c), .nonce = try lerNonce(c) };
    }
};

/// O endpoint mapeado do outro lado (op 7, §8.5).
pub const EndpointMapeado = struct {
    cid: u64,
    /// `null`: o candidato foi descartado (§8.6) ou não veio.
    endpoint: ?IpAddress,
    /// Sempre o do aceitante. O iniciador exige de 1 a 65535; sem ele (`null`), descarta o
    /// candidato. O aceitante usa o próprio nonce.
    nonce: ?u16,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!EndpointMapeado {
        try conferirOp(m, .endpoint_mapeado);
        const cid = try lerCid(m.raiz);
        // Sem o 0x1237, como o 6 sem o 0x1236: não há candidato.
        const r = try m.raiz.um(tag.endpoint_remoto) orelse return .{ .cid = cid, .endpoint = null, .nonce = null };
        const c = try r.conteiner();
        return .{
            .cid = cid,
            // O endpoint é o candidato do 7: inválido, fica de fora sozinho (§8.6).
            .endpoint = lerCandidato(c, tag.ip_mapeado, tag.porta_mapeada) catch null,
            .nonce = try lerNonce(c),
        };
    }
};

/// Oferta de relay (op 23, §8.5 e apêndice B): o ticket deste lado, de uso único.
pub const OfertaRelay = struct {
    /// Tem de ser o CID pendente.
    cid: u64,
    /// O host do relay, de um IPv4 literal.
    host: [4]u8,
    /// De 1 a 65535 (17302 no servidor próprio).
    porta: u16,
    ticket: [tamanho_ticket]u8,

    pub fn ler(m: tlv.Mensagem) ErroLeitura!OfertaRelay {
        try conferirOp(m, .oferta_relay);
        const cid = try lerCid(m.raiz);
        const c = try (try m.raiz.obrigatorio(tag.oferta_relay)).conteiner();
        const porta = try (try c.obrigatorio(tag.porta_relay)).int32();
        if (porta == 0 or porta > std.math.maxInt(u16)) return error.ValorInvalido;
        return .{
            .cid = cid,
            .host = try lerIp4(try c.obrigatorio(tag.host_relay)),
            .porta = @intCast(porta),
            .ticket = try (try c.obrigatorio(tag.ticket)).binario(tamanho_ticket),
        };
    }

    /// Onde conectar: host e porta.
    pub fn destino(o: *const OfertaRelay) IpAddress {
        return .{ .ip4 = .{ .bytes = o.host, .port = o.porta } };
    }
};

/// Os candidatos de um 6 ou de um 29, já filtrados como em §8.6, sem duplicatas e na ordem em
/// que vieram. Os de loopback ficam: só quem conhece o servidor de controle sabe se valem.
pub const Candidatos = struct {
    buf: [max_candidatos]IpAddress = undefined,
    n: usize = 0,

    pub fn lista(c: *const Candidatos) []const IpAddress {
        return c.buf[0..c.n];
    }

    /// Sem os de loopback, que só valem quando o servidor de controle é ele mesmo loopback
    /// (teste local, §8.6).
    pub fn semLoopback(c: *const Candidatos) Candidatos {
        var out: Candidatos = .{};
        for (c.lista()) |ip| if (!ehLoopback(ip)) out.por(ip);
        return out;
    }

    fn por(c: *Candidatos, ip: IpAddress) void {
        for (c.lista()) |x| if (x.eql(&ip)) return;
        c.buf[c.n] = ip;
        c.n += 1;
    }

    /// Lê as entradas 0x127D de um 0x1236 ou de um 0x127C. Mais de 32 invalidam a mensagem; uma
    /// entrada inválida, de formato ou de valor, fica de fora sozinha (§8.6).
    fn ler(c: tlv.Conteiner) ErroLeitura!Candidatos {
        if (c.contar(tag.candidato) > max_candidatos) return error.ValorInvalido;
        var out: Candidatos = .{};
        var it = c.todos(tag.candidato);
        while (it.next()) |r| if (lerEntrada(r) catch null) |ip| out.por(ip);
        return out;
    }

    fn lerEntrada(r: tlv.Registro) ErroLeitura!?IpAddress {
        const e = try r.conteiner();
        // A marca do servidor [?] não prova alcance em LAN: só o tipo é conferido.
        if (try e.um(tag.marca_candidato)) |x| _ = try x.flag();
        return lerCandidato(e, tag.ip_candidato, tag.porta_candidato);
    }
};

/// Um candidato: IP em texto e porta. `null` se ficou de fora pela regra de §8.6; erro se um
/// campo está fora do formato TLV (quem chama descarta o candidato do mesmo jeito).
fn lerCandidato(c: tlv.Conteiner, tag_ip: u32, tag_porta: u32) ErroLeitura!?IpAddress {
    const r_ip = try c.um(tag_ip);
    const r_porta = try c.um(tag_porta);
    // O texto e o tamanho da porta são conferidos antes de qualquer descarte.
    const texto = if (r_ip) |r| try r.textoEstrito() else null;
    const porta = if (r_porta) |r| try r.int32() else null;
    if (texto == null or porta == null) return null;
    if (porta.? == 0 or porta.? > std.math.maxInt(u16)) return null;
    const ip = ipDeTexto(texto.?, @intCast(porta.?)) orelse return null;
    return if (candidatoProibido(ip)) null else ip;
}

/// O nonce UDP (§8.4): `null` se não veio ou veio fora de 1..65535.
fn lerNonce(c: tlv.Conteiner) ErroLeitura!?u16 {
    const r = try c.um(tag.nonce) orelse return null;
    const n = try r.int32();
    return if (n == 0 or n > std.math.maxInt(u16)) null else @intCast(n);
}

/// O CID da mensagem (§8.1): u64 ≠ 0.
fn lerCid(raiz: tlv.Conteiner) ErroLeitura!u64 {
    const cid = try (try raiz.obrigatorio(tag.cid)).int64();
    if (cid == 0) return error.ValorInvalido;
    return cid;
}

/// Um IP em texto (§2.4): IPv4 com pontos ou IPv6 na forma do RFC 5952, sem zona. A forma do
/// IPv6 é conferida pela volta (a leitura mais estrita). O IPv6 mapeado em IPv4 vira IPv4 (§8.6).
fn ipDeTexto(t: tlv.Texto, porta: u16) ?IpAddress {
    var s: [64]u8 = undefined;
    const n = t.unidades();
    if (n == 0 or n > s.len) return null;
    for (s[0..n], 0..) |*b, i| b.* = std.math.cast(u8, t.unidade(i)) orelse return null;
    const txt = s[0..n];
    if (std.mem.findScalar(u8, txt, ':') == null) {
        const ip = ip4(txt) orelse return null;
        return .{ .ip4 = .{ .bytes = ip, .port = porta } };
    }
    const a = std.Io.net.Ip6Address.parse(txt, porta) catch return null;
    var volta: [max_texto_ip]u8 = undefined;
    if (!std.mem.eql(u8, txt, textoDoIp(.{ .ip6 = a }, &volta))) return null;
    if (mapeado(a)) |v4| return .{ .ip4 = .{ .bytes = v4, .port = porta } };
    return .{ .ip6 = a };
}

/// As classes que nunca são candidato (§8.6): IPv4 0.0.0.0/8, multicast e broadcast; IPv6 não
/// especificado, multicast e link-local. O mapeado em IPv4 segue as regras do IPv4.
fn candidatoProibido(ip: IpAddress) bool {
    return switch (ip) {
        .ip4 => |a| a.bytes[0] == 0 or (a.bytes[0] >= 224 and a.bytes[0] <= 239) or
            std.mem.eql(u8, &a.bytes, &.{ 255, 255, 255, 255 }),
        .ip6 => |a| if (mapeado(a)) |v4| candidatoProibido(.{ .ip4 = .{ .bytes = v4, .port = 0 } }) else zerado(&a.bytes) or
            a.bytes[0] == 0xff or (a.bytes[0] == 0xfe and (a.bytes[1] & 0xc0) == 0x80),
    };
}

/// 127.0.0.0/8 e ::1 (e o mapeado em IPv4 de 127/8).
pub fn ehLoopback(ip: IpAddress) bool {
    return switch (ip) {
        .ip4 => |a| a.bytes[0] == 127,
        .ip6 => |a| if (mapeado(a)) |v4| v4[0] == 127 else zerado(a.bytes[0..15]) and a.bytes[15] == 1,
    };
}

fn mapeado(a: std.Io.net.Ip6Address) ?[4]u8 {
    if (!std.mem.eql(u8, a.bytes[0..12], &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff })) return null;
    return a.bytes[12..16].*;
}

// --- Campos -------------------------------------------------------------------------------

fn zerado(b: []const u8) bool {
    for (b) |x| if (x != 0) return false;
    return true;
}

fn ipDeU32(v: u32) [4]u8 {
    var ip: [4]u8 = undefined;
    std.mem.writeInt(u32, &ip, v, .big);
    return ip;
}

/// VIP próprio: ≠ 0, ≠ 255.255.255.255 e em 26.0.0.0/8 (o que já exclui os dois primeiros).
fn lerVip(r: tlv.Registro) ErroLeitura![4]u8 {
    const ip = ipDeU32(try r.int32());
    if (ip[0] != 26) return error.VipInvalido;
    return ip;
}

/// RID de um membro. RID 0 não identifica ninguém (§11).
fn lerRid(r: tlv.Registro) ErroLeitura!u64 {
    const rid = try r.int64();
    if (rid == 0) return error.RidInvalido;
    return rid;
}

fn lerNid(r: tlv.Registro) ErroLeitura![16]u8 {
    const nid = try r.guid();
    if (zerado(&nid)) return error.ValorInvalido;
    return nid;
}

fn lerPapel(c: tlv.Conteiner) ErroLeitura!?Papel {
    const r = try c.um(tag.papel) orelse return null;
    return @fromBackingInt(try r.int32());
}

/// ID de requisição (§5): u64 ≠ 0.
fn lerId(r: tlv.Registro) ErroLeitura!u64 {
    const id = try r.int64();
    if (id == 0) return error.CorrelacaoInvalida;
    return id;
}

/// Sequência, ou o contexto que a ecoa (§5): u32 ≠ 0.
fn lerSequencia(r: tlv.Registro) ErroLeitura!u32 {
    const s = try r.int32();
    if (s == 0) return error.CorrelacaoInvalida;
    return s;
}

/// O alvo e o autor dos eventos 0x1318 e 0x131D (§7.6): a primeira e a segunda ocorrência do
/// RID, na ordem. Três ou mais invalidam a entrada.
fn lerAlvoAutor(c: tlv.Conteiner) ErroLeitura!struct { u64, ?u64 } {
    var it = c.todos(tag.rid);
    const alvo = try lerRid(it.next() orelse return error.Ausente);
    const autor = if (it.next()) |r| try lerRid(r) else null;
    if (it.next() != null) return error.Repetido;
    return .{ alvo, autor };
}

/// Um IPv4 em texto (§2.4): leitura estrita e decimal com pontos.
fn lerIp4(r: tlv.Registro) ErroLeitura![4]u8 {
    const t = try r.textoEstrito();
    var s: [15]u8 = undefined;
    const n = t.unidades();
    if (n > s.len) return error.IpInvalido;
    for (s[0..n], 0..) |*b, i| b.* = std.math.cast(u8, t.unidade(i)) orelse return error.IpInvalido;
    return ip4(s[0..n]) orelse error.IpInvalido;
}

/// Quatro octetos decimais de 0 a 255, separados por pontos. Zero à esquerda ("01") é
/// recusado: a leitura mais estrita, sem a ambiguidade do octal.
fn ip4(s: []const u8) ?[4]u8 {
    var ip: [4]u8 = undefined;
    var partes = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (partes.next()) |p| : (i += 1) {
        if (i == 4 or p.len == 0 or p.len > 3 or (p.len > 1 and p[0] == '0')) return null;
        var v: u16 = 0;
        for (p) |c| {
            if (c < '0' or c > '9') return null;
            v = v * 10 + (c - '0');
        }
        ip[i] = std.math.cast(u8, v) orelse return null;
    }
    return if (i == 4) ip else null;
}

// --- Testes (spec 02, §13) ----------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig").bytes;

/// Os 136 bytes iniciais do Login com o nome `Bancada-07`: o Login inteiro do propósito 3.
const login_comum = "00000004" ++ "0100031f" ++ "00000014" ++
    "00000004" ++ "010003e0" ++ "0000000b" ++
    "00000036" ++ "0000122f" ++
    "00000004" ++ "0100023b" ++ "0000001f" ++
    "00000004" ++ "0100025a" ++ "00000000" ++
    "00000016" ++ "03000304" ++ "00420061006e0063006100640061002d003000370001" ++
    "0000002a" ++ "00001286" ++
    "00000004" ++ "010001ec" ++ "00000008" ++
    "00000016" ++ "030001ed" ++ "0032002e0031002e0034003900350031002e00310001";

test "13.1: heartbeat e resposta" {
    var buf: [16]u8 = undefined;
    try testing.expectEqualSlices(u8, &hex("00000004" ++ "0100031f" ++ "00000004"), try montarHeartbeat(&buf));
    const m = try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000011"));
    try testing.expect(m == .heartbeat);
}

test "13.2: Login, propósitos 4 e 3" {
    const p4 = hex(login_comum ++
        "00000078" ++ "00001331" ++
        "00000004" ++ "01000337" ++ "0000000a" ++ "00000004" ++ "01000338" ++ "00000000" ++
        "00000004" ++ "01000339" ++ "00004a65" ++ "00000004" ++ "0100033a" ++ "00000000" ++
        "00000004" ++ "0b00033b" ++ "00000000" ++ "00000004" ++ "0b00039f" ++ "00000001" ++
        "00000004" ++ "010003c8" ++ "00000000" ++ "00000004" ++ "010003c9" ++ "00008664" ++
        "00000004" ++ "0b00033c" ++ "00000001" ++ "00000004" ++ "010003dc" ++ "00000001" ++
        "00000004" ++ "01000343" ++ "0000002a");
    try testing.expectEqual(@as(usize, 276), p4.len);
    var buf: [512]u8 = undefined;
    const login: Login = .{ .nome = "Bancada-07", .proposito = .{ .attach = .{ .latencia = 42 } } };
    try testing.expectEqualSlices(u8, &p4, try login.montar(&buf));

    const p3: Login = .{ .nome = "Bancada-07", .proposito = .register };
    try testing.expectEqualSlices(u8, p4[0..136], try p3.montar(&buf));

    // Latência 0 fica de fora.
    const sem: Login = .{ .nome = "Bancada-07", .proposito = .{ .attach = .{ .latencia = 0 } } };
    try testing.expectEqualSlices(u8, p4[0 .. 276 - 12], try sem.montar(&buf));
}

test "13.3: Login, propósito 5" {
    const p5 = hex(login_comum ++
        "00000004" ++ "01000343" ++ "00000011" ++
        "00000008" ++ "0200030b" ++ "00000123456789ab" ++
        "00000004" ++ "01000377" ++ "00000000");
    try testing.expectEqual(@as(usize, 176), p5.len);
    var buf: [512]u8 = undefined;
    const login: Login = .{ .nome = "Bancada-07", .proposito = .{ .broker = .{ .latencia = 17, .alvo = 0x00000123456789AB } } };
    try testing.expectEqualSlices(u8, &p5, try login.montar(&buf));

    // Também num Writer que cresce.
    var a: std.Io.Writer.Allocating = .init(testing.allocator);
    defer a.deinit();
    try login.escrever(&a.writer);
    try testing.expectEqualSlices(u8, &p5, a.written());
}

test "Login: nome do nó e latência" {
    var buf: [1024]u8 = undefined;
    const com = struct {
        fn nome(n: []const u8, b: []u8) ErroEscrita![]u8 {
            return (Login{ .nome = n, .proposito = .register }).montar(b);
        }
    }.nome;
    try testing.expectError(error.NomeInvalido, com("", &buf));
    try testing.expectError(error.NomeInvalido, com("   ", &buf));
    try testing.expectError(error.NomeInvalido, com("\u{3000}\u{a0}", &buf));
    try testing.expectError(error.Controle, com("nome\n", &buf));
    try testing.expectError(error.Utf8Invalido, com("nome\xff", &buf));
    const longo: [256]u8 = @splat('x');
    try testing.expectError(error.NomeInvalido, com(&longo, &buf));
    _ = try com(longo[0..255], &buf);
    const maior: Login = .{ .nome = longo[0..255], .proposito = .{ .attach = .{ .latencia = 1 } } };
    try testing.expectEqual(@as(usize, max_login), (try maior.montar(&buf)).len);
    _ = try com(" Ação ", &buf);
    // Buffer pequeno demais: erro, não estouro.
    try testing.expectError(error.WriteFailed, com("Bancada-07", buf[0..100]));

    const ms = std.time.ns_per_ms;
    try testing.expectEqual(@as(u32, 12), latencia(.{ 12 * ms + ms / 2, 20 * ms, 30 * ms }));
    try testing.expectEqual(@as(u32, 14), latencia(.{ 13 * ms + ms / 2, 20 * ms, 30 * ms }));
    try testing.expectEqual(@as(u32, 13), latencia(.{ 13 * ms + ms / 2 - 1, 20 * ms, 13 * ms + 1 }));
    try testing.expectEqual(@as(u32, 0), latencia(.{ ms / 2, 1, 7 * ms }));
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), latencia(@splat(std.math.maxInt(u64))));
}

const lc_hex = hex("00000004" ++ "01000320" ++ "00000015" ++
    "00000004" ++ "0100025b" ++ "00000c1d" ++
    "00000028" ++ "00001340" ++
    "0000000c" ++ "0e00036c" ++ "3230332e302e3131332e3500" ++
    "0000000c" ++ "0e00036c" ++ "3230332e302e3131332e3600");

/// O Registered de 13.9, com a credencial a0..bf por extenso.
const reg_hex = hex("00000004" ++ "01000320" ++ "00000008" ++
    "0000009a" ++ "00001233" ++
    "00000008" ++ "020001e1" ++ "0000014a2b3c4d5e" ++
    "00000004" ++ "01000305" ++ "1a2b3c4d" ++
    "00000016" ++ "03000304" ++ "00420061006e0063006100640061002d003000370001" ++
    "00000010" ++ "09000305" ++ "fdfd000000000000000000001a2b3c4d" ++
    "00000020" ++ "0a0001c8" ++ "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" ++
    "00000018" ++ "030001e2" ++ "003200300033002e0030002e003100310033002e00340001");

test "13.9: LoginComplete e Registered" {
    const lc = (try lerDoServidor(&lc_hex)).login_complete;
    try testing.expectEqual(@as(?u32, 0xc1d), lc.id_servidor);
    try testing.expectEqualSlices([4]u8, &.{ .{ 203, 0, 113, 5 }, .{ 203, 0, 113, 6 } }, lc.ues.lista());
    try testing.expect(lc.ues.bastamParaDescoberta());

    try testing.expectEqual(@as(usize, 174), reg_hex.len);
    const r = (try lerDoServidor(&reg_hex)).registered;
    try testing.expectEqual(@as(u64, 0x0000014a2b3c4d5e), r.rid);
    try testing.expectEqual([4]u8{ 26, 43, 60, 77 }, r.vip);
    var nome: [64]u8 = undefined;
    try testing.expectEqualStrings("Bancada-07", try r.nome.utf8(&nome));
    try testing.expectEqual(hex("fdfd000000000000000000001a2b3c4d"), r.companion);
    try testing.expectEqualSlices(u8, &hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"), r.credencial);
    try testing.expectEqual([4]u8{ 203, 0, 113, 4 }, r.servidor_origem);
    try testing.expectEqual(@as(?[]const u8, null), r.credencial_legada);
}

test "13.10: Redirect, 16 e 44" {
    const red = try lerDoServidor(&hex("00000004" ++ "01000320" ++ "0000000c" ++
        "00000028" ++ "00001238" ++
        "00000020" ++ "00001234" ++
        "00000018" ++ "030001c9" ++ "003200300033002e0030002e003100310033002e00390001"));
    try testing.expectEqual([4]u8{ 203, 0, 113, 9 }, red.redirect.host);

    const fim = try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000010" ++ "00000004" ++ "010001d2" ++ "00000001"));
    try testing.expectEqual(@as(?Encerrada.Motivo, .substituida), fim.encerrada.motivo);
    const sem = try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000010"));
    try testing.expectEqual(@as(?Encerrada.Motivo, null), sem.encerrada.motivo);

    const recusa = try lerDoServidor(&hex("00000004" ++ "01000320" ++ "0000002c" ++ "00000008" ++ "020001e1" ++ "0000010000abcdef"));
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), recusa.recusa.alvo);

    // Um opcode desconhecido sai como `outro`, com o nível externo validado.
    const outro = try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000063" ++ "00000008" ++ "020001c1" ++ "1122334455667788"));
    try testing.expectEqual(@as(u32, 99), outro.outro.op);
    try testing.expectEqual(@as(u64, 0x1122334455667788), try (try outro.outro.raiz.obrigatorio(0x020001C1)).int64());

    try testing.expect(try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000009" ++ "00000002" ++ "7f000001" ++ "abcd")) == .mensagem);
}

const snapshot_hex = hex("00000004" ++ "01000320" ++ "00000026" ++
    "0000010e" ++ "00001316" ++
    "00000004" ++ "01000305" ++ "1a2b3c4d" ++
    "00000010" ++ "09000305" ++ "fdfd000000000000000000001a2b3c4d" ++
    "0000003c" ++ "00001315" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000010" ++ "03000306" ++ "004f0066006900630069006e00610001" ++ "00000004" ++ "0100030a" ++ "00000002" ++
    "00000062" ++ "00001317" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000012" ++ "03000304" ++ "004e006f007400650062006f006f006b0001" ++
    "00000004" ++ "01000305" ++ "1a0a0b0c" ++
    "00000018" ++ "030001c9" ++ "003200300033002e0030002e003100310033002e00340001" ++
    "00000004" ++ "010003a0" ++ "00000001" ++
    "00000034" ++ "00001318" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000004" ++ "0100030a" ++ "00000001");

test "13.11: snapshot 38" {
    try testing.expectEqual(@as(usize, 290), snapshot_hex.len);
    const n = (try lerDoServidor(&snapshot_hex)).networks;
    try testing.expect(n.trazVipProprio());
    const s = n.snapshot.?;
    try testing.expectEqual(@as(?[4]u8, .{ 26, 43, 60, 77 }), s.vip);
    try testing.expectEqual(@as(?[16]u8, hex("fdfd000000000000000000001a2b3c4d")), s.companion);
    const nid = hex("5f3a9c10e2b74d0a8c6e11f0a2b3c4d5");
    var buf: [64]u8 = undefined;

    var redes = s.redes();
    const rede = redes.next().?;
    try testing.expectEqual(nid, rede.nid);
    try testing.expectEqualStrings("Oficina", try rede.nome.utf8(&buf));
    try testing.expectEqual(@as(?Papel, .administrador), rede.papel);
    try testing.expectEqual(@as(?Rede, null), redes.next());

    var peers = s.peers();
    const peer = peers.next().?;
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), peer.rid);
    try testing.expectEqualStrings("Notebook", try peer.nome.utf8(&buf));
    try testing.expectEqual([4]u8{ 26, 10, 11, 12 }, peer.vip);
    try testing.expectEqual(@as(?[4]u8, .{ 203, 0, 113, 4 }), peer.servidor);
    try testing.expect(peer.presenca.?.discavel());
    try testing.expectEqual(@as(?Peer, null), peers.next());

    var assoc = s.associacoes();
    const a = assoc.next().?;
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), a.rid);
    try testing.expectEqual(nid, a.nid);
    try testing.expectEqual(@as(?Papel, .membro), a.papel);
    try testing.expectEqual(@as(?Associacao, null), assoc.next());

    // Sem 0x1316, o 38 não muda nada.
    const vazio = (try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000026"))).networks;
    try testing.expectEqual(@as(?Snapshot, null), vazio.snapshot);
    try testing.expect(!vazio.trazVipProprio());
}

/// Uma cópia de `base` com `de` trocado por `para` (do mesmo tamanho), para os testes de
/// mensagens adulteradas.
fn trocar(comptime base: []const u8, comptime de: []const u8, comptime para: []const u8) [base.len]u8 {
    comptime std.debug.assert(de.len == para.len);
    var out = base[0..base.len].*;
    const i = comptime std.mem.find(u8, base, de).?;
    out[i..][0..para.len].* = para[0..para.len].*;
    return out;
}

test "Registered malformado" {
    const adulteradas = [_]struct { err: ErroLeitura, msg: [reg_hex.len]u8 }{
        .{ .err = error.VipInvalido, .msg = trocar(&reg_hex, &hex("010003051a2b3c4d"), &hex("010003051b2b3c4d")) },
        .{ .err = error.RidInvalido, .msg = trocar(&reg_hex, &hex("0000014a2b3c4d5e"), &hex("00000000000003e8")) },
        .{ .err = error.CompanionInvalido, .msg = trocar(&reg_hex, &hex("fdfd000000000000000000001a2b3c4d"), &@as([16]u8, @splat(0))) },
        .{ .err = error.Controle, .msg = trocar(&reg_hex, &hex("00420061006e"), &hex("00070061006e")) },
        .{ .err = error.Utf16Invalido, .msg = trocar(&reg_hex, &hex("00420061006e"), &hex("d8340061006e")) },
        // "203.0.113.4" → "203.0.113.x" e "203.0.013.4" (zero à esquerda).
        .{ .err = error.IpInvalido, .msg = trocar(&reg_hex, &hex("002e00340001"), &hex("002e00780001")) },
        .{ .err = error.IpInvalido, .msg = trocar(&reg_hex, &hex("002e003100310033"), &hex("002e003000310033")) },
        // A tag do nome com outro tipo: o nome some e o campo desconhecido é ignorado.
        .{ .err = error.Ausente, .msg = trocar(&reg_hex, &hex("0000001603000304"), &hex("0000001607000304")) },
        // O nome repetido no lugar do servidor de origem.
        .{ .err = error.Repetido, .msg = trocar(&reg_hex, &hex("00000018030001e2"), &hex("0000001803000304")) },
        // O contêiner diz ter 4 bytes a mais do que a mensagem tem.
        .{ .err = error.ValorTruncado, .msg = trocar(&reg_hex, &hex("0000009a00001233"), &hex("0000009e00001233")) },
        // O último campo diz ter 4 bytes a mais do que o contêiner tem.
        .{ .err = error.ValorTruncado, .msg = trocar(&reg_hex, &hex("00000018030001e2"), &hex("0000001c030001e2")) },
    };
    for (adulteradas) |a| try testing.expectError(a.err, lerDoServidor(&a.msg));

    // Credencial curta (5 bytes) e legada.
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 8);
    try e.abrir(tag.identidade);
    try e.int64(tag.rid, 0x0000014a2b3c4d5e);
    try e.int32(tag.vip, 0x1a2b3c4d);
    try e.texto(tag.nome_no, "Bancada-07");
    try e.binario(tag.companion, &hex("fdfd000000000000000000001a2b3c4d"));
    try e.blob(tag.credencial, "12345");
    try e.texto(tag.servidor_origem, "203.0.113.4");
    e.fechar();
    try testing.expectError(error.CredencialInvalida, lerDoServidor(w.buffered()));

    w = .fixed(&buf);
    e = try tlv.Codificador.mensagem(&w, .servidor, 8);
    try e.abrir(tag.identidade);
    try e.texto(tag.servidor_origem, "203.0.113.4");
    try e.blob(tag.credencial_legada, "x");
    try e.blob(tag.credencial, "123456");
    try e.binario(tag.companion, &hex("fdfd000000000000000000001a2b3c4d"));
    try e.texto(tag.nome_no, "Bancada-07");
    try e.int32(tag.vip, 0x1a2b3c4d);
    try e.int64(tag.rid, 1001);
    e.fechar();
    const r = (try lerDoServidor(w.buffered())).registered;
    try testing.expectEqual(@as(u64, 1001), r.rid);
    try testing.expectEqualStrings("x", r.credencial_legada.?);
    try testing.expectError(error.OpErrado, Registered.ler(try tlv.lerMensagem(&lc_hex, .servidor)));
}

test "LoginComplete malformado ou com hosts repetidos" {
    try testing.expectError(error.ValorInvalido, lerDoServidor(&trocar(&lc_hex, &hex("00000c1d"), &hex("00000000"))));
    // 127.0.113.5 (loopback), 224.0.113.5 (multicast), "203.0.113.5" sem NUL.
    try testing.expectError(error.IpInvalido, lerDoServidor(&trocar(&lc_hex, "203.0.113.5", "127.0.113.5")));
    try testing.expectError(error.IpInvalido, lerDoServidor(&trocar(&lc_hex, "203.0.113.5", "224.0.113.5")));
    try testing.expectError(error.IpInvalido, lerDoServidor(&trocar(&lc_hex, "203.0.113.5", "203.0.113.a")));
    try testing.expectError(error.AsciizInvalido, lerDoServidor(&trocar(&lc_hex, "203.0.113.5\x00", "203.0.113.55")));

    // Repetidos saem; sem 0x1340 e sem ID, vale o mínimo.
    const dup = (try lerDoServidor(&trocar(&lc_hex, "203.0.113.6", "203.0.113.5"))).login_complete;
    try testing.expectEqual(@as(usize, 1), dup.ues.lista().len);
    try testing.expect(!dup.ues.bastamParaDescoberta());
    const min = (try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000015"))).login_complete;
    try testing.expectEqual(@as(?u32, null), min.id_servidor);
    try testing.expectEqual(@as(usize, 0), min.ues.n);

    // 32 hosts passam; 33 não.
    var buf: [1024]u8 = undefined;
    for ([_]usize{ 32, 33 }) |quantos| {
        var w: std.Io.Writer = .fixed(&buf);
        var e = try tlv.Codificador.mensagem(&w, .servidor, 21);
        try e.abrir(tag.hosts_ues);
        for (0..quantos) |i| {
            var ip: [16]u8 = undefined;
            try e.asciiz(tag.host_ues, try std.fmt.bufPrint(&ip, "198.51.100.{d}", .{i + 1}));
        }
        e.fechar();
        const lido = lerDoServidor(w.buffered());
        if (quantos == 32) {
            try testing.expectEqual(@as(usize, 32), (try lido).login_complete.ues.n);
        } else try testing.expectError(error.ValorInvalido, lido);
    }
}

test "snapshot malformado" {
    const adulterados = [_]struct { err: ErroLeitura, msg: [snapshot_hex.len]u8 }{
        .{ .err = error.VipInvalido, .msg = trocar(&snapshot_hex, &hex("010003051a2b3c4d"), &hex("010003050a2b3c4d")) },
        // VIP sem endereço companion (a tag do endereço vira outra, desconhecida).
        .{ .err = error.ValorInvalido, .msg = trocar(&snapshot_hex, &hex("09000305fdfd"), &hex("09000399fdfd")) },
        // NID todo zero na rede.
        .{ .err = error.ValorInvalido, .msg = trocar(&snapshot_hex, &hex("0d0003095f3a9c10e2b74d0a8c6e11f0a2b3c4d500000010"), &(hex("0d000309") ++ @as([16]u8, @splat(0)) ++ hex("00000010"))) },
        // RID zero no peer.
        .{ .err = error.RidInvalido, .msg = trocar(&snapshot_hex, &hex("020001e10000010000abcdef00000012"), &hex("020001e1000000000000000000000012")) },
        // Servidor do peer que não é IPv4.
        .{ .err = error.IpInvalido, .msg = trocar(&snapshot_hex, &hex("002e00340001"), &hex("002e00ff0001")) },
        // O RID repetido na associação (a tag do NID vira a do RID).
        .{ .err = error.Repetido, .msg = trocar(&snapshot_hex, &hex("000000100d0003095f3a9c10e2b74d0a8c6e11f0a2b3c4d500000004"), &hex("00000010020001e15f3a9c10e2b74d0a8c6e11f0a2b3c4d500000004")) },
        // O contêiner do peer diz ter mais bytes do que o snapshot.
        .{ .err = error.ValorTruncado, .msg = trocar(&snapshot_hex, &hex("0000006200001317"), &hex("000000a000001317")) },
        // Papel com 3 bytes: o tamanho do campo não fecha com o do contêiner.
        .{ .err = error.ValorTruncado, .msg = trocar(&snapshot_hex, &hex("000000040100030a00000002"), &hex("000000050100030a00000002")) },
    };
    for (adulterados) |a| try testing.expectError(a.err, lerDoServidor(&a.msg));

    // O nome de um peer com surrogate órfão e controle não derruba o snapshot: vira U+FFFD.
    const torto = trocar(&snapshot_hex, &hex("004e006f0074"), &hex("d834006f0007"));
    const n = (try lerDoServidor(&torto)).networks;
    var peers = n.snapshot.?.peers();
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("\u{FFFD}o\u{FFFD}ebook", try peers.next().?.nome.utf8(&buf));
}

// --- Testes das operações de rede (spec 02, §13.4 a §13.8 e §13.12) ----------------------

const nid_oficina = hex("5f3a9c10e2b74d0a8c6e11f0a2b3c4d5");
const oficina = "004f" ++ "0066" ++ "0069" ++ "0063" ++ "0069" ++ "006e" ++ "0061" ++ "0001";
const sala_azul = "0053" ++ "0061" ++ "006c" ++ "0061" ++ "0020" ++ "0041" ++ "007a" ++ "0075" ++ "006c" ++ "0001";
const ip_203_0_113_4 = "0032" ++ "0030" ++ "0033" ++ "002e" ++ "0030" ++ "002e" ++ "0031" ++ "0031" ++ "0033" ++ "002e" ++ "0034" ++ "0001";

/// Lê `bytes` como mensagem do servidor e a decodifica como `T`.
fn lerComo(comptime T: type, bytes: []const u8) ErroLeitura!T {
    return T.ler(try tlv.lerMensagem(bytes, .servidor));
}

const busca_hex = hex("00000004" ++ "0100031f" ++ "0000002b" ++
    "00000034" ++ "00001332" ++
    "00000008" ++ "02000340" ++ "0000000000000007" ++
    "00000008" ++ "0200030f" ++ "0000000000000000" ++
    "0000000c" ++ "03000306" ++ "0074" ++ "0063" ++ "0068" ++ "0061" ++ "0075" ++ "0001");

const busca_vazia_hex = hex("00000004" ++ "0100031f" ++ "0000002b" ++ "0000002a" ++ "00001332" ++
    "00000008" ++ "02000340" ++ "0000000000000008" ++ "00000008" ++ "0200030f" ++ "0000000000000064" ++
    "00000002" ++ "03000306" ++ "0001");

const public_networks_hex = hex("00000004" ++ "01000320" ++ "0000002d" ++
    "00000054" ++ "00001334" ++
    "00000008" ++ "02000340" ++ "0000000000000007" ++
    "00000008" ++ "0200030f" ++ "0000000000000000" ++
    "0000002c" ++ "00001333" ++
    "00000018" ++ "03000306" ++ "0074" ++ "0063" ++ "0068" ++ "0061" ++ "0075" ++ "0020" ++ "006d" ++ "0075" ++ "006e" ++ "0064" ++ "006f" ++ "0001" ++
    "00000004" ++ "01000341" ++ "00000025");

test "13.4: busca pública e resposta" {
    var buf: [max_busca]u8 = undefined;
    try testing.expectEqualSlices(u8, &busca_hex, try (BuscaPublica{ .id = 7, .texto = "tchau" }).montar(&buf));
    try testing.expectEqualSlices(u8, &busca_vazia_hex, try (BuscaPublica{ .id = 8, .cursor = 100, .texto = "" }).montar(&buf));

    const p = try lerComo(PublicNetworks, &public_networks_hex);
    try testing.expectEqual(@as(u64, 7), p.id);
    try testing.expectEqual(@as(u64, 0), p.cursor);
    try testing.expect(!p.haMais());
    var redes = p.redes();
    const r = redes.next().?;
    var nome: [64]u8 = undefined;
    try testing.expectEqualStrings("tchau mundo", try r.nome.utf8(&nome));
    try testing.expectEqual(@as(u32, 37), r.membros);
    try testing.expectEqual(@as(?RedePublica, null), redes.next());
}

test "busca pública malformada" {
    var buf: [max_busca]u8 = undefined;
    try testing.expectError(error.CorrelacaoInvalida, (BuscaPublica{ .id = 0, .texto = "x" }).montar(&buf));
    try testing.expectError(error.Controle, (BuscaPublica{ .id = 1, .texto = "a\tb" }).montar(&buf));
    try testing.expectError(error.Utf8Invalido, (BuscaPublica{ .id = 1, .texto = "\xc3" }).montar(&buf));
    const longo: [257]u8 = @splat('a');
    try testing.expectError(error.TextoLongo, (BuscaPublica{ .id = 1, .texto = &longo }).montar(&buf));
    try testing.expectEqual(@as(usize, max_busca), (try (BuscaPublica{ .id = 1, .texto = longo[0..256] }).montar(&buf)).len);
    try testing.expectError(error.WriteFailed, (BuscaPublica{ .id = 7, .texto = "tchau" }).montar(buf[0 .. busca_hex.len - 1]));

    const adulterados = [_]struct { err: ErroLeitura, msg: [public_networks_hex.len]u8 }{
        .{ .err = error.CorrelacaoInvalida, .msg = trocar(&public_networks_hex, &hex("020003400000000000000007"), &hex("020003400000000000000000")) },
        .{ .err = error.Ausente, .msg = trocar(&public_networks_hex, &hex("0200030f"), &hex("0200039f")) },
        .{ .err = error.Ausente, .msg = trocar(&public_networks_hex, &hex("00001334"), &hex("00001399")) },
        .{ .err = error.Ausente, .msg = trocar(&public_networks_hex, &hex("01000341"), &hex("01000349")) },
        .{ .err = error.Ausente, .msg = trocar(&public_networks_hex, &hex("0000001803000306"), &hex("0000001803000399")) },
        // A contagem com tipo de u64: outra tag, e a contagem some.
        .{ .err = error.Ausente, .msg = trocar(&public_networks_hex, &hex("01000341"), &hex("02000341")) },
        .{ .err = error.ValorTruncado, .msg = trocar(&public_networks_hex, &hex("0000002c00001333"), &hex("0000002d00001333")) },
        .{ .err = error.OpErrado, .msg = trocar(&public_networks_hex, &hex("0000002d"), &hex("0000002e")) },
    };
    for (adulterados) |a| try testing.expectError(a.err, lerComo(PublicNetworks, &a.msg));

    // O nome da rede é de terceiros: surrogate órfão vira U+FFFD sem invalidar a página.
    const torta = try lerComo(PublicNetworks, &trocar(&public_networks_hex, &hex("00740063"), &hex("dc000063")));
    var redes = torta.redes();
    var nome: [64]u8 = undefined;
    try testing.expectEqualStrings("\u{FFFD}chau mundo", try redes.next().?.nome.utf8(&nome));

    // Página do meio e página vazia.
    var bw: std.Io.Writer = .fixed(&buf);
    var e = try tlv.Codificador.mensagem(&bw, .servidor, 45);
    try e.abrir(tag.resultado);
    try e.int64(tag.cursor, 100);
    try e.int64(tag.id_requisicao, 9);
    e.fechar();
    const meio = try lerComo(PublicNetworks, bw.buffered());
    try testing.expect(meio.haMais());
    try testing.expectEqual(@as(u64, 9), meio.id);
    var vazia = meio.redes();
    try testing.expectEqual(@as(?RedePublica, null), vazia.next());
}

const entrada_publica_hex = hex("00000004" ++ "0100031f" ++ "00000027" ++
    "00000044" ++ "0000131c" ++
    "00000014" ++ "03000306" ++ sala_azul ++
    "00000004" ++ "0b00033f" ++ "00000001" ++
    "00000008" ++ "02000340" ++ "0000000000000009" ++
    "00000004" ++ "010003be" ++ "00000009");

const resposta_entrada_hex = hex("00000004" ++ "01000320" ++ "00000025" ++
    "0000006c" ++ "0000131a" ++
    "00000004" ++ "0100030c" ++ "00000002" ++
    "00000008" ++ "02000340" ++ "0000000000000009" ++
    "00000048" ++ "00001316" ++
    "00000040" ++ "00001315" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000014" ++ "03000306" ++ sala_azul ++
    "00000004" ++ "0100030a" ++ "00000001");

const join_approved_hex = hex("00000004" ++ "01000320" ++ "0000002a" ++
    "0000003c" ++ "0000131f" ++
    "00000034" ++ "0000131e" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000004" ++ "0100030a" ++ "00000002");

test "13.5: entrada pública, 37 e 42" {
    var buf: [max_pedido_entrada]u8 = undefined;
    const pedido: PedidoEntrada = .{ .nome = "Sala Azul", .hello = null, .id = 9, .sequencia = 9 };
    try testing.expectEqualSlices(u8, &entrada_publica_hex, try pedido.montar(&buf));

    const r = try lerComo(RespostaRede, &resposta_entrada_hex);
    try testing.expectEqual(Acao.entrar, r.acao);
    try testing.expectEqual(@as(u64, 9), r.id);
    try testing.expectEqual(@as(?u32, null), r.contexto);
    try testing.expectEqual(@as(?CodigoErro, null), r.erro);
    try testing.expect(r.snapshot != null and r.snapshot.?.vip == null);
    // A pública não depende da prova SH.
    const d = (try r.conferirEntrada(pedido, false)).?;
    try testing.expectEqual(nid_oficina, d.entrou.rede.nid);
    try testing.expectEqual(@as(?Papel, .membro), d.entrou.rede.papel);
    var nome: [64]u8 = undefined;
    try testing.expectEqualStrings("Sala Azul", try d.entrou.rede.nome.utf8(&nome));
    var redes = d.entrou.snapshot.redes();
    _ = redes.next().?;
    try testing.expectEqual(@as(?Rede, null), redes.next());
    // Outro ID: é resposta de outra operação.
    var outro = pedido;
    outro.id = 10;
    try testing.expectEqual(@as(?Desfecho, null), try r.conferirEntrada(outro, false));

    const j = try lerComo(JoinApproved, &join_approved_hex);
    try testing.expect(j.aprova(nid_oficina));
    try testing.expect(!j.aprova(hex("00000000000000000000000000000001")));
    var linhas = j.linhas();
    const l = linhas.next().?;
    try testing.expectEqual(nid_oficina, l.nid);
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), l.rid);
    try testing.expectEqual(Papel.administrador, l.papel);
    try testing.expectEqual(@as(?LinhaAprovacao, null), linhas.next());
}

test "entrada pública: pedido, 37 e 42 malformados" {
    var buf: [max_pedido_entrada]u8 = undefined;
    const com = struct {
        fn pedido(nome: []const u8, id: u64, seq: u32, b: []u8) ErroEscrita![]u8 {
            return (PedidoEntrada{ .nome = nome, .hello = null, .id = id, .sequencia = seq }).montar(b);
        }
    }.pedido;
    try testing.expectError(error.CorrelacaoInvalida, com("Sala Azul", 0, 9, &buf));
    try testing.expectError(error.CorrelacaoInvalida, com("Sala Azul", 9, 0, &buf));
    try testing.expectError(error.NomeInvalido, com("", 9, 9, &buf));
    try testing.expectError(error.NomeInvalido, com("  ", 9, 9, &buf));
    try testing.expectError(error.Controle, com("Sala\x7f", 9, 9, &buf));
    const longo: [256]u8 = @splat('x');
    try testing.expectError(error.NomeInvalido, com(&longo, 9, 9, &buf));
    try testing.expectError(error.WriteFailed, com("Sala Azul", 9, 9, buf[0..40]));

    const adulteradas = [_]struct { err: ErroLeitura, msg: [resposta_entrada_hex.len]u8 }{
        .{ .err = error.Ausente, .msg = trocar(&resposta_entrada_hex, &hex("0000131a"), &hex("0000131b")) },
        .{ .err = error.Ausente, .msg = trocar(&resposta_entrada_hex, &hex("0100030c"), &hex("0100030d")) },
        .{ .err = error.Ausente, .msg = trocar(&resposta_entrada_hex, &hex("02000340"), &hex("02000341")) },
        .{ .err = error.CorrelacaoInvalida, .msg = trocar(&resposta_entrada_hex, &hex("020003400000000000000009"), &hex("020003400000000000000000")) },
        // A rede do snapshot sem nome.
        .{ .err = error.Ausente, .msg = trocar(&resposta_entrada_hex, &hex("0000001403000306"), &hex("0000001403000399")) },
        .{ .err = error.ValorInvalido, .msg = trocar(&resposta_entrada_hex, &nid_oficina, &@as([16]u8, @splat(0))) },
        // A ação repetida no lugar do ID.
        .{ .err = error.Repetido, .msg = trocar(&resposta_entrada_hex, &hex("0000000802000340"), &hex("000000080100030c")) },
        .{ .err = error.ValorTruncado, .msg = trocar(&resposta_entrada_hex, &hex("0000004800001316"), &hex("0000004900001316")) },
    };
    for (adulteradas) |a| try testing.expectError(a.err, lerComo(RespostaRede, &a.msg));

    // Formato certo, mas não fecha com o pedido.
    const pedido: PedidoEntrada = .{ .nome = "Sala Azul", .hello = null, .id = 9, .sequencia = 9 };
    const r = try lerComo(RespostaRede, &resposta_entrada_hex);
    var outro_nome = pedido;
    outro_nome.nome = "Sala azul"; // o nome é exato
    try testing.expectError(error.RespostaIncoerente, r.conferirEntrada(outro_nome, true));
    const acao1 = try lerComo(RespostaRede, &trocar(&resposta_entrada_hex, &hex("0100030c00000002"), &hex("0100030c00000001")));
    try testing.expectError(error.AcaoErrada, acao1.conferirEntrada(pedido, true));
    const sem_papel = try lerComo(RespostaRede, &trocar(&resposta_entrada_hex, &hex("0100030a"), &hex("0100039a")));
    try testing.expectError(error.RespostaIncoerente, sem_papel.conferirEntrada(pedido, true));
    const sem_snapshot = try lerComo(RespostaRede, &trocar(&resposta_entrada_hex, &hex("00001316"), &hex("00001399")));
    try testing.expectError(error.RespostaIncoerente, sem_snapshot.conferirEntrada(pedido, true));

    // A rede pedida duas vezes no snapshot; e o erro 2, que encerra antes de olhar o resto.
    var mb: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&mb);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 37);
    try e.abrir(tag.resposta_rede);
    try e.int32(tag.acao, 2);
    try e.int64(tag.id_requisicao, 9);
    try e.abrir(tag.snapshot);
    for (0..2) |_| {
        try e.abrir(tag.rede);
        try e.guid(tag.nid, nid_oficina);
        try e.texto(tag.nome_rede, "Sala Azul");
        try e.int32(tag.papel, 1);
        e.fechar();
    }
    e.fechar();
    e.fechar();
    try testing.expectError(error.RespostaIncoerente, (try lerComo(RespostaRede, w.buffered())).conferirEntrada(pedido, true));
    w = .fixed(&mb);
    e = try tlv.Codificador.mensagem(&w, .servidor, 37);
    try e.abrir(tag.resposta_rede);
    try e.int32(tag.acao, 2);
    try e.int64(tag.id_requisicao, 9);
    try e.int32(tag.motivo, 2);
    e.fechar();
    const nao = (try (try lerComo(RespostaRede, w.buffered())).conferirEntrada(pedido, true)).?;
    try testing.expectEqual(CodigoErro.nao_encontrado, nao.recusada);

    const linhas_ruins = [_]struct { err: ErroLeitura, msg: [join_approved_hex.len]u8 }{
        .{ .err = error.Ausente, .msg = trocar(&join_approved_hex, &hex("0100030a"), &hex("0100039a")) },
        .{ .err = error.Ausente, .msg = trocar(&join_approved_hex, &hex("0000131f"), &hex("00001399")) },
        .{ .err = error.RidInvalido, .msg = trocar(&join_approved_hex, &hex("0000010000abcdef"), &hex("0000000000000000")) },
        .{ .err = error.ValorInvalido, .msg = trocar(&join_approved_hex, &nid_oficina, &@as([16]u8, @splat(0))) },
        // O RID vira um segundo NID (de 8 bytes): o NID fica repetido.
        .{ .err = error.Repetido, .msg = trocar(&join_approved_hex, &hex("00000008020001e1"), &hex("000000080d000309")) },
        .{ .err = error.OpErrado, .msg = trocar(&join_approved_hex, &hex("0000002a"), &hex("00000029")) },
    };
    for (linhas_ruins) |a| try testing.expectError(a.err, lerComo(JoinApproved, &a.msg));
}

const hello_oficina = hex("10000004" ++ "00000001" ++ "20000008" ++ "161cf9edccefd43a");

const entrada_privada_hex = hex("00000004" ++ "0100031f" ++ "00000027" ++
    "0000005c" ++ "0000131c" ++
    "00000010" ++ "03000306" ++ oficina ++
    "00000004" ++ "0b00033f" ++ "00000000" ++
    "00000014" ++ "0a00030e" ++ "10000004" ++ "00000001" ++ "20000008" ++ "161cf9edccefd43a" ++
    "00000008" ++ "02000340" ++ "000000000000000a" ++
    "00000004" ++ "010003be" ++ "0000000a");

const continuacao_hex = hex("00000004" ++ "0100031f" ++ "00000027" ++
    "00000024" ++ "0000131c" ++
    "00000010" ++ "0a00030e" ++ "10000004" ++ "00000003" ++ "60000004" ++ "abababab" ++
    "00000004" ++ "010003be" ++ "0000000a");

const senha_errada_hex = hex("00000004" ++ "01000320" ++ "00000028" ++
    "0000003c" ++ "0000131c" ++
    "00000008" ++ "02000303" ++ "0000000000000000" ++
    "00000008" ++ "02000340" ++ "000000000000000a" ++
    "00000004" ++ "010003be" ++ "0000000a" ++
    "00000008" ++ "0a00030e" ++ "10000004" ++ "00000000");

test "13.6: entrada privada: pedido com o SH-1, continuação e senha errada" {
    // O SH-1 do exemplo é o que o cliente SH monta para `Oficina`.
    var cli = try sh.Client.init(try sh.networkId("Oficina"), "segredo123\x00", .fromBytes(&.{7}));
    var h: [20]u8 = undefined;
    try testing.expectEqualSlices(u8, &hello_oficina, cli.hello(&h));

    var buf: [max_pedido_entrada]u8 = undefined;
    const pedido: PedidoEntrada = .{ .nome = "Oficina", .hello = &hello_oficina, .id = 10, .sequencia = 10 };
    try testing.expectEqualSlices(u8, &entrada_privada_hex, try pedido.montar(&buf));
    const cont: ContinuacaoEntrada = .{ .blob = &hex("10000004" ++ "00000003" ++ "60000004" ++ "abababab"), .sequencia = 10 };
    try testing.expectEqualSlices(u8, &continuacao_hex, try cont.montar(&buf));

    const p = try lerComo(PassoEntrada, &senha_errada_hex);
    try testing.expectEqual(@as(?u64, 10), p.id);
    try testing.expectEqual(@as(?u32, 10), p.sequencia);
    try testing.expectEqualSlices(u8, &sh.reject, p.resultado.sh);
    try testing.expect(p.senhaErrada());
    try testing.expect(p.corresponde(10, 10));
    try testing.expect(!p.corresponde(11, 10));
    try testing.expect(!p.corresponde(10, 11));
    // A SH do cliente vê a mesma falha.
    try testing.expectError(error.Rejected, sh.decode(1, p.resultado.sh, 6, .{.proof}));
}

test "entrada privada: blobs SH de verdade (spec 01, V8 caso 2)" {
    const sh1 = hex("1000000400000001200000083f50e38ffe08aff1");
    const sh3 = hex("1000000400000003600000c051ba66b7ccb0c953a773bfe61b08d3a309d55b44be5f3b93b433170d667b3c6176e8b2d8cd504d9a28e1bd4e55e72dc50b7aafcc63861a3f3827d68b275ef0f498515dab61b8ced3ce0ab0a8cdccde4eb778c22b00b953d07536515601b6e2e7e36c92863199bc5647186eeb3a8415411754647b10ce89b5e247ba8d1a78249d03661e00cbcccd0147d40a781bf2897a59c4a399a7fc8c9da14173eba63a18cd4e53d2bc1032988ab1edf17c2710260d575faf7aeede7881db16256b549225a3");
    const sh5 = hex("1000000400000005700000146d8acf8f262567d93eb98d52df4fa3bb74e25615");
    const sh6 = hex("100000040000000670000014cbe03207a6b869406cedb3a09a176499faf7f4d9");
    var buf: [max_pedido_entrada]u8 = undefined;
    const pedido: PedidoEntrada = .{ .nome = "lan-party-2026", .hello = &sh1, .id = 3, .sequencia = 3 };
    const m = try tlv.lerMensagem(try pedido.montar(&buf), .cliente);
    try testing.expectEqual(@as(u32, 39), m.op);
    const c = try (try m.raiz.obrigatorio(tag.entrada)).conteiner();
    try testing.expectEqualSlices(u8, &sh1, try (try c.obrigatorio(tag.blob_sh)).blob());
    try testing.expect(!try (try c.obrigatorio(tag.publica)).flag());

    // O SH-3 tem o maior tamanho possível de continuação.
    try testing.expectEqual(@as(usize, max_continuacao_entrada), (try (ContinuacaoEntrada{ .blob = &sh3, .sequencia = 3 }).montar(&buf)).len);
    _ = try (ContinuacaoEntrada{ .blob = &sh5, .sequencia = 3 }).montar(&buf);

    // O 40 com o SH-6.
    var mb: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&mb);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 40);
    try e.abrir(tag.entrada);
    try e.int64(tag.status_entrada, 0);
    try e.blob(tag.blob_sh, &sh6);
    try e.int32(tag.contexto, 0); // o contexto do 40, se vier, vale 0
    e.fechar();
    const p = try lerComo(PassoEntrada, w.buffered());
    try testing.expectEqual(@as(?u64, null), p.id);
    try testing.expectEqual(@as(?u32, null), p.sequencia);
    try testing.expect(p.corresponde(3, 3)); // sem ID nem sequência, serve à entrada pendente
    try testing.expect(!p.senhaErrada());
    try testing.expectEqualSlices(u8, &sh6, p.resultado.sh);

    // O maior pedido: um nome de 255 unidades, com o SH-1 dele.
    const longo: [255]u8 = @splat('x');
    var cli = try sh.Client.init(try sh.networkId(&longo), "segredo123\x00", .fromBytes(&.{7}));
    var h: [20]u8 = undefined;
    const maior: PedidoEntrada = .{ .nome = &longo, .hello = cli.hello(&h), .id = 1, .sequencia = 1 };
    try testing.expectEqual(@as(usize, max_pedido_entrada), (try maior.montar(&buf)).len);
}

test "entrada privada: pedido, continuação e 40 malformados" {
    var buf: [max_pedido_entrada]u8 = undefined;
    const com = struct {
        fn hello(nome: []const u8, h: []const u8, b: []u8) ErroEscrita![]u8 {
            return (PedidoEntrada{ .nome = nome, .hello = h, .id = 10, .sequencia = 10 }).montar(b);
        }
    }.hello;
    // O SH-1 de outro nome, de outra mensagem, com sobra ou truncado.
    try testing.expectError(error.BlobInvalido, com("oficina", &hello_oficina, &buf));
    try testing.expectError(error.BlobInvalido, com("Oficina", &hex("10000004" ++ "00000003" ++ "60000004" ++ "abababab"), &buf));
    try testing.expectError(error.BlobInvalido, com("Oficina", &(hello_oficina ++ hex("00")), &buf));
    try testing.expectError(error.BlobInvalido, com("Oficina", hello_oficina[0..19], &buf));
    try testing.expectError(error.BlobInvalido, com("Oficina", "", &buf));
    try testing.expectError(error.BlobInvalido, com("Oficina", &sh.reject, &buf));
    try testing.expectError(error.BlobInvalido, com("Oficina", &hex("10000004" ++ "00000001" ++ "20000004" ++ "edccefd4"), &buf));

    const cont = struct {
        fn blob(b: []const u8, seq: u32, out: []u8) ErroEscrita![]u8 {
            return (ContinuacaoEntrada{ .blob = b, .sequencia = seq }).montar(out);
        }
    }.blob;
    try testing.expectError(error.CorrelacaoInvalida, cont(&hex("10000004" ++ "00000003" ++ "60000001" ++ "05"), 0, &buf));
    try testing.expectError(error.BlobInvalido, cont(&hello_oficina, 10, &buf));
    try testing.expectError(error.BlobInvalido, cont(&sh.reject, 10, &buf));
    try testing.expectError(error.BlobInvalido, cont("", 10, &buf));
    // SH-3 com um valor público de 193 bytes; SH-5 com prova de 19.
    var grande: [12 + 193]u8 = undefined;
    _ = sh.encode(&grande, 3, &.{.{ .tag = .public, .value = &@as([193]u8, @splat(1)) }});
    try testing.expectError(error.BlobInvalido, cont(&grande, 10, &buf));
    var curta: [12 + 19]u8 = undefined;
    _ = sh.encode(&curta, 5, &.{.{ .tag = .proof, .value = &@as([19]u8, @splat(1)) }});
    try testing.expectError(error.BlobInvalido, cont(&curta, 10, &buf));
    try testing.expectError(error.WriteFailed, cont(&hex("10000004" ++ "00000003" ++ "60000001" ++ "05"), 10, buf[0..20]));

    const adulterados = [_]struct { err: ErroLeitura, msg: [senha_errada_hex.len]u8 }{
        // Recusa (status 2) com blob junto.
        .{ .err = error.BlobInvalido, .msg = trocar(&senha_errada_hex, &hex("020003030000000000000000"), &hex("020003030000000000000002")) },
        // Status 0 sem blob (a tag dele vira outra).
        .{ .err = error.BlobInvalido, .msg = trocar(&senha_errada_hex, &hex("0a00030e"), &hex("0a00039e")) },
        .{ .err = error.CorrelacaoInvalida, .msg = trocar(&senha_errada_hex, &hex("02000340000000000000000a"), &hex("020003400000000000000000")) },
        .{ .err = error.CorrelacaoInvalida, .msg = trocar(&senha_errada_hex, &hex("010003be0000000a"), &hex("010003be00000000")) },
        // A sequência vira o contexto, ≠ 0.
        .{ .err = error.CorrelacaoInvalida, .msg = trocar(&senha_errada_hex, &hex("010003be"), &hex("0100034a")) },
        // O status com o tipo de u32: outra tag, e o status some.
        .{ .err = error.Ausente, .msg = trocar(&senha_errada_hex, &hex("02000303"), &hex("01000303")) },
        .{ .err = error.Ausente, .msg = trocar(&senha_errada_hex, &hex("0000131c"), &hex("0000131d")) },
        // O status repetido no lugar do ID.
        .{ .err = error.Repetido, .msg = trocar(&senha_errada_hex, &hex("02000340"), &hex("02000303")) },
        .{ .err = error.ValorTruncado, .msg = trocar(&senha_errada_hex, &hex("000000080a00030e"), &hex("000000090a00030e")) },
        .{ .err = error.OpErrado, .msg = trocar(&senha_errada_hex, &hex("00000028"), &hex("00000025")) },
    };
    for (adulterados) |a| try testing.expectError(a.err, lerComo(PassoEntrada, &a.msg));

    // A sequência no lugar do contexto, com 0: um contexto 0 é aceito, e a sequência some.
    const ctx0 = try lerComo(PassoEntrada, &trocar(&senha_errada_hex, &hex("010003be0000000a"), &hex("0100034a00000000")));
    try testing.expectEqual(@as(?u32, null), ctx0.sequencia);

    // Recusa sem blob; blob vazio; blob grande demais.
    var mb: [max_blob_sh + 64]u8 = undefined;
    const lixo: [max_blob_sh + 1]u8 = @splat(0x5a);
    for ([_]struct { status: u64, blob: ?usize }{ .{ .status = 2, .blob = null }, .{ .status = 0, .blob = 0 }, .{ .status = 0, .blob = max_blob_sh + 1 }, .{ .status = 0, .blob = max_blob_sh } }) |caso| {
        var w: std.Io.Writer = .fixed(&mb);
        var e = try tlv.Codificador.mensagem(&w, .servidor, 40);
        try e.abrir(tag.entrada);
        try e.int64(tag.status_entrada, caso.status);
        if (caso.blob) |n| try e.blob(tag.blob_sh, lixo[0..n]);
        e.fechar();
        const lido = lerComo(PassoEntrada, w.buffered());
        if (caso.status != 0) {
            const p = try lido;
            try testing.expectEqual(StatusEntrada.exige_senha, p.resultado.recusada);
            try testing.expect(!p.senhaErrada());
        } else if (caso.blob.? == max_blob_sh) {
            try testing.expectEqual(@as(usize, max_blob_sh), (try lido).resultado.sh.len);
        } else try testing.expectError(error.BlobInvalido, lido);
    }
}

test "13.7: criação de rede privada" {
    var salt: [32]u8 = undefined;
    for (&salt, 0x40..) |*b, i| b.* = @intCast(i);
    var vbuf: [sh.max_verifier_blob]u8 = undefined;
    const verificador = try sh.verifierBlob(try sh.networkId("Oficina"), "segredo123\x00", &salt, &vbuf);
    try testing.expectEqual(@as(usize, 228), verificador.len);

    const inicio = hex("00000004" ++ "0100031f" ++ "00000034" ++
        "00000140" ++ "00001319" ++
        "00000004" ++ "0100030c" ++ "00000001" ++
        "00000008" ++ "02000340" ++ "000000000000000b" ++
        "00000004" ++ "0100034a" ++ "0000000b" ++
        "00000110" ++ "00001314" ++
        "00000004" ++ "0b000308" ++ "00000000" ++
        "00000010" ++ "03000306" ++ oficina ++
        "000000e4" ++ "0a000307" ++ "20000000" ++
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" ++
        "29452a2c59a9f08b");
    var buf: [max_criacao]u8 = undefined;
    const criacao: Criacao = .{ .id = 11, .contexto = 11, .nome = "Oficina", .tipo = .{ .privada = verificador } };
    const msg = try criacao.montar(&buf);
    try testing.expectEqual(@as(usize, 340), msg.len);
    try testing.expectEqualSlices(u8, &inicio, msg[0..inicio.len]);
    try testing.expectEqualSlices(u8, verificador, msg[msg.len - verificador.len ..]);

    // A resposta de sucesso (§7.10): 0x1315 com o nome pedido e o papel 2.
    var mb: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&mb);
    try escreverRespostaCriacao(&w, 11, 11, "Oficina", null);
    const r = try lerComo(RespostaRede, w.buffered());
    try testing.expectEqual(Acao.criar, r.acao);
    try testing.expectEqual(@as(?u32, 11), r.contexto);
    const d = (try r.conferirCriacao(criacao)).?;
    try testing.expectEqual(nid_oficina, d.criada.nid);
    try testing.expectEqual(@as(?Papel, .administrador), d.criada.papel);
}

/// Um 37 de criação: sucesso com a rede, ou o erro.
fn escreverRespostaCriacao(w: *std.Io.Writer, id: u64, contexto: u32, nome: []const u8, erro: ?u32) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, 37);
    try e.abrir(tag.resposta_rede);
    try e.int32(tag.acao, 1);
    try e.int64(tag.id_requisicao, id);
    try e.int32(tag.contexto, contexto);
    if (erro) |x| {
        try e.int32(tag.motivo, x);
    } else {
        try e.abrir(tag.rede);
        try e.guid(tag.nid, nid_oficina);
        try e.texto(tag.nome_rede, nome);
        try e.int32(tag.papel, 2);
        e.fechar();
    }
    e.fechar();
}

test "criação: pedido malformado, rede pública e respostas que não fecham" {
    var salt: [32]u8 = @splat(0x40);
    var vbuf: [sh.max_verifier_blob]u8 = undefined;
    const v = try sh.verifierBlob(try sh.networkId("Oficina"), "segredo123\x00", &salt, &vbuf);
    var buf: [max_criacao]u8 = undefined;
    const com = struct {
        fn criar(nome: []const u8, id: u64, ctx: u32, verificador: []const u8, b: []u8) ErroEscrita![]u8 {
            return (Criacao{ .id = id, .contexto = ctx, .nome = nome, .tipo = .{ .privada = verificador } }).montar(b);
        }
    }.criar;
    try testing.expectError(error.CorrelacaoInvalida, com("Oficina", 0, 11, v, &buf));
    try testing.expectError(error.CorrelacaoInvalida, com("Oficina", 11, 0, v, &buf));
    try testing.expectError(error.NomeInvalido, com("\u{2003}", 11, 11, v, &buf));
    // Prefixo ≠ 32, curto demais, longo demais, v = 0 e v ≥ N.
    var ruim = vbuf;
    ruim[0] = 31;
    try testing.expectError(error.VerificadorInvalido, com("Oficina", 11, 11, ruim[0..v.len], &buf));
    try testing.expectError(error.VerificadorInvalido, com("Oficina", 11, 11, v[0..36], &buf));
    try testing.expectError(error.VerificadorInvalido, com("Oficina", 11, 11, &(vbuf ++ hex("00")), &buf));
    var zero = vbuf;
    @memset(zero[36..], 0);
    try testing.expectError(error.VerificadorInvalido, com("Oficina", 11, 11, &zero, &buf));
    var acima = vbuf;
    acima[36..].* = sh.prime;
    try testing.expectError(error.VerificadorInvalido, com("Oficina", 11, 11, &acima, &buf));
    try testing.expectError(error.WriteFailed, com("Oficina", 11, 11, v, buf[0..300]));
    // O maior pedido.
    const longo: [255]u8 = @splat('x');
    try testing.expectEqual(@as(usize, max_criacao), (try com(&longo, 1, 1, &vbuf, &buf)).len);

    // Pública: tipo 1 e sem verificador.
    const publica: Criacao = .{ .id = 5, .contexto = 6, .nome = "Oficina", .tipo = .publica };
    try testing.expectEqualSlices(u8, &hex("00000004" ++ "0100031f" ++ "00000034" ++
        "00000054" ++ "00001319" ++
        "00000004" ++ "0100030c" ++ "00000001" ++
        "00000008" ++ "02000340" ++ "0000000000000005" ++
        "00000004" ++ "0100034a" ++ "00000006" ++
        "00000024" ++ "00001314" ++
        "00000004" ++ "0b000308" ++ "00000001" ++
        "00000010" ++ "03000306" ++ oficina), try publica.montar(&buf));

    const criacao: Criacao = .{ .id = 11, .contexto = 11, .nome = "Oficina", .tipo = .{ .privada = v } };
    var mb: [256]u8 = undefined;
    const casos = [_]struct { id: u64, ctx: u32, nome: []const u8, erro: ?u32 }{
        .{ .id = 11, .ctx = 12, .nome = "Oficina", .erro = null },
        .{ .id = 11, .ctx = 11, .nome = "Oficina2", .erro = null },
        .{ .id = 11, .ctx = 11, .nome = "Oficina", .erro = 6 },
        .{ .id = 12, .ctx = 11, .nome = "Oficina", .erro = null },
    };
    for (casos, 0..) |caso, i| {
        var w: std.Io.Writer = .fixed(&mb);
        try escreverRespostaCriacao(&w, caso.id, caso.ctx, caso.nome, caso.erro);
        const r = try lerComo(RespostaRede, w.buffered());
        const d = r.conferirCriacao(criacao);
        switch (i) {
            0 => try testing.expectError(error.ContextoErrado, d),
            1 => try testing.expectError(error.RespostaIncoerente, d),
            2 => try testing.expectEqual(CodigoErro.nome_existe, (try d).?.recusada),
            else => try testing.expectEqual(@as(?Desfecho, null), try d),
        }
    }
    // A resposta de uma gestão com o mesmo ID não é a da criação.
    const sair = try lerComo(RespostaRede, &recusa_saida_hex);
    var mesma_id = criacao;
    mesma_id.id = 12;
    try testing.expectError(error.AcaoErrada, sair.conferirCriacao(mesma_id));
}

const sair_hex = hex("00000004" ++ "0100031f" ++ "00000034" ++ "00000040" ++ "00001319" ++
    "00000004" ++ "0100030c" ++ "00000003" ++ "00000008" ++ "02000340" ++ "000000000000000c" ++
    "00000004" ++ "0100034a" ++ "0000000c" ++ "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5");

const expulsar_hex = hex("00000004" ++ "0100031f" ++ "00000034" ++ "00000050" ++ "00001319" ++
    "00000004" ++ "0100030c" ++ "00000004" ++ "00000008" ++ "02000340" ++ "000000000000000d" ++
    "00000004" ++ "0100034a" ++ "0000000d" ++ "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef");

const recusa_saida_hex = hex("00000004" ++ "01000320" ++ "00000025" ++ "0000004c" ++ "0000131a" ++
    "00000004" ++ "0100030c" ++ "00000003" ++ "00000008" ++ "02000340" ++ "000000000000000c" ++
    "00000004" ++ "0100034a" ++ "0000000c" ++ "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000004" ++ "010001d2" ++ "00000013");

test "13.8: sair, expulsar e a recusa com erro 19" {
    var buf: [max_gestao]u8 = undefined;
    const sair: Gestao = .{ .id = 12, .contexto = 12, .nid = nid_oficina, .operacao = .sair };
    try testing.expectEqualSlices(u8, &sair_hex, try sair.montar(&buf));
    const expulsar: Gestao = .{ .id = 13, .contexto = 13, .nid = nid_oficina, .operacao = .{ .expulsar = 0x0000010000abcdef } };
    try testing.expectEqualSlices(u8, &expulsar_hex, try expulsar.montar(&buf));
    try testing.expectEqual(@as(usize, max_gestao), expulsar_hex.len);

    const r = try lerComo(RespostaRede, &recusa_saida_hex);
    try testing.expectEqual(Acao.sair, r.acao);
    try testing.expectEqual(@as(u64, 12), r.id);
    try testing.expectEqual(@as(?u32, 12), r.contexto);
    try testing.expectEqual(@as(?CodigoErro, .ultimo_admin), r.erro);
    try testing.expectEqual(@as(?[16]u8, nid_oficina), r.nid);
    try testing.expectEqual(@as(?u64, null), r.rid);
    const d = (try r.conferirGestao(sair)).?;
    try testing.expectEqual(CodigoErro.ultimo_admin, d.recusada);
    try testing.expectEqual(@as(u32, 19), @backingInt(d.recusada));
}

test "gestão: as outras ações, pedidos malformados e respostas que não fecham" {
    var buf: [max_gestao]u8 = undefined;
    const rid: u64 = 0x0000010000abcdef;
    const casos = [_]struct { op: Gestao.Operacao, acao: u32, alvo: ?u64 }{
        .{ .op = .sair, .acao = 3, .alvo = null },
        .{ .op = .{ .expulsar = rid }, .acao = 4, .alvo = rid },
        .{ .op = .excluir, .acao = 7, .alvo = null },
        .{ .op = .{ .conceder_admin = rid }, .acao = 8, .alvo = rid },
        .{ .op = .{ .revogar_admin = rid }, .acao = 9, .alvo = rid },
    };
    for (casos) |caso| {
        const g: Gestao = .{ .id = 20, .contexto = 21, .nid = nid_oficina, .operacao = caso.op };
        const m = try tlv.lerMensagem(try g.montar(&buf), .cliente);
        try testing.expectEqual(@as(u32, 52), m.op);
        const c = try (try m.raiz.obrigatorio(tag.gestao)).conteiner();
        try testing.expectEqual(caso.acao, try (try c.obrigatorio(tag.acao)).int32());
        try testing.expectEqual(@as(u64, 20), try (try c.obrigatorio(tag.id_requisicao)).int64());
        try testing.expectEqual(@as(u32, 21), try (try c.obrigatorio(tag.contexto)).int32());
        try testing.expectEqual(nid_oficina, try (try c.obrigatorio(tag.nid)).guid());
        const alvo: ?u64 = if (try c.um(tag.rid)) |x| try x.int64() else null;
        try testing.expectEqual(caso.alvo, alvo);
        try testing.expectEqual(caso.alvo, caso.op.alvo());

        // O sucesso de cada uma: NID e, nas ações 4, 8 e 9, o RID.
        var mb: [128]u8 = undefined;
        var w: std.Io.Writer = .fixed(&mb);
        var e = try tlv.Codificador.mensagem(&w, .servidor, 37);
        try e.abrir(tag.resposta_rede);
        try e.int32(tag.acao, caso.acao);
        try e.int64(tag.id_requisicao, 20);
        try e.int32(tag.contexto, 21);
        try e.guid(tag.nid, nid_oficina);
        if (caso.alvo) |x| try e.int64(tag.rid, x);
        e.fechar();
        const r = try lerComo(RespostaRede, w.buffered());
        try testing.expect((try r.conferirGestao(g)).? == .concluida);
        // Sem o RID, as ações com alvo não fecham.
        if (caso.alvo != null) {
            var sem_rid = r;
            sem_rid.rid = null;
            try testing.expectError(error.RespostaIncoerente, sem_rid.conferirGestao(g));
            var outro_rid = r;
            outro_rid.rid = rid + 1;
            try testing.expectError(error.RespostaIncoerente, outro_rid.conferirGestao(g));
        }
        var sem_nid = r;
        sem_nid.nid = null;
        try testing.expectError(error.RespostaIncoerente, sem_nid.conferirGestao(g));
        var sem_ctx = r;
        sem_ctx.contexto = null;
        try testing.expectError(error.ContextoErrado, sem_ctx.conferirGestao(g));
    }

    const com = struct {
        fn gerir(id: u64, ctx: u32, nid: [16]u8, op: Gestao.Operacao, b: []u8) ErroEscrita![]u8 {
            return (Gestao{ .id = id, .contexto = ctx, .nid = nid, .operacao = op }).montar(b);
        }
    }.gerir;
    try testing.expectError(error.CorrelacaoInvalida, com(0, 1, nid_oficina, .sair, &buf));
    try testing.expectError(error.CorrelacaoInvalida, com(1, 0, nid_oficina, .sair, &buf));
    try testing.expectError(error.ValorInvalido, com(1, 1, @splat(0), .excluir, &buf));
    try testing.expectError(error.ValorInvalido, com(1, 1, nid_oficina, .{ .expulsar = 0 }, &buf));
    try testing.expectError(error.ValorInvalido, com(1, 1, nid_oficina, .{ .revogar_admin = 0 }, &buf));
    try testing.expectError(error.WriteFailed, com(1, 1, nid_oficina, .{ .expulsar = rid }, buf[0 .. max_gestao - 1]));

    const sair: Gestao = .{ .id = 12, .contexto = 12, .nid = nid_oficina, .operacao = .sair };
    const r = try lerComo(RespostaRede, &recusa_saida_hex);
    try testing.expectError(error.AcaoErrada, r.conferirGestao(.{ .id = 12, .contexto = 12, .nid = nid_oficina, .operacao = .excluir }));
    try testing.expectError(error.ContextoErrado, r.conferirGestao(.{ .id = 12, .contexto = 13, .nid = nid_oficina, .operacao = .sair }));
    try testing.expectEqual(@as(?Desfecho, null), try r.conferirGestao(.{ .id = 13, .contexto = 12, .nid = nid_oficina, .operacao = .sair }));
    // Com o erro, NID e RID não são conferidos.
    const r_outro_nid = try lerComo(RespostaRede, &trocar(&recusa_saida_hex, &nid_oficina, &hex("00000000000000000000000000000001")));
    try testing.expect((try r_outro_nid.conferirGestao(sair)).? == .recusada);
    // Sem o erro, o NID tem de ser o pedido.
    var sucesso = r_outro_nid;
    sucesso.erro = null;
    try testing.expectError(error.RespostaIncoerente, sucesso.conferirGestao(sair));

    const adulteradas = [_]struct { err: ErroLeitura, msg: [recusa_saida_hex.len]u8 }{
        .{ .err = error.CorrelacaoInvalida, .msg = trocar(&recusa_saida_hex, &hex("0100034a0000000c"), &hex("0100034a00000000")) },
        .{ .err = error.ValorInvalido, .msg = trocar(&recusa_saida_hex, &nid_oficina, &@as([16]u8, @splat(0))) },
        // O erro repetido no lugar do contexto.
        .{ .err = error.Repetido, .msg = trocar(&recusa_saida_hex, &hex("0100034a"), &hex("010001d2")) },
        // O erro com 8 bytes: o tamanho não fecha com o do contêiner.
        .{ .err = error.ValorTruncado, .msg = trocar(&recusa_saida_hex, &hex("00000004010001d2"), &hex("00000008010001d2")) },
        .{ .err = error.OpErrado, .msg = trocar(&recusa_saida_hex, &hex("00000025"), &hex("00000026")) },
    };
    for (adulteradas) |a| try testing.expectError(a.err, lerComo(RespostaRede, &a.msg));
    // Um código desconhecido também é recusa, com o número.
    const desconhecido = try lerComo(RespostaRede, &trocar(&recusa_saida_hex, &hex("010001d200000013"), &hex("010001d2000000ff")));
    try testing.expectEqual(@as(u32, 0xff), @backingInt(desconhecido.erro.?));
}

test "gestão: o RID 0 na resposta vale como ausente" {
    var mb: [128]u8 = undefined;
    for ([_]struct { op: Gestao.Operacao, acao: u32 }{
        .{ .op = .sair, .acao = 3 },
        .{ .op = .{ .expulsar = 5000 }, .acao = 4 },
    }) |caso| {
        const g: Gestao = .{ .id = 20, .contexto = 21, .nid = nid_oficina, .operacao = caso.op };
        var w: std.Io.Writer = .fixed(&mb);
        var e = try tlv.Codificador.mensagem(&w, .servidor, 37);
        try e.abrir(tag.resposta_rede);
        try e.int32(tag.acao, caso.acao);
        try e.int64(tag.id_requisicao, 20);
        try e.int32(tag.contexto, 21);
        try e.guid(tag.nid, nid_oficina);
        try e.int64(tag.rid, 0);
        e.fechar();
        const r = try lerComo(RespostaRede, w.buffered());
        try testing.expectEqual(@as(?u64, null), r.rid);
        // A saída fecha (o RID não é conferido nela); a expulsão, sem o alvo, não.
        if (caso.op.alvo() == null) {
            try testing.expect((try r.conferirGestao(g)).? == .concluida);
        } else try testing.expectError(error.RespostaIncoerente, r.conferirGestao(g));
    }
}

const upsert_hex = hex("00000004" ++ "01000320" ++ "00000029" ++
    "00000090" ++ "0000131f" ++
    "00000088" ++ "0000131e" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5" ++
    "00000004" ++ "0100030a" ++ "00000001" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000014" ++ "03000304" ++ "004e" ++ "006f" ++ "0074" ++ "0065" ++ "0062" ++ "006f" ++ "006f" ++ "006b" ++ "0032" ++ "0001" ++
    "00000004" ++ "01000305" ++ "1a0a0b0c" ++
    "00000018" ++ "030001c9" ++ ip_203_0_113_4 ++
    "00000004" ++ "010003a0" ++ "00000001");

const offline_hex = hex("00000004" ++ "01000320" ++ "00000029" ++ "00000024" ++ "0000131f" ++
    "0000001c" ++ "00001366" ++ "00000008" ++ "020001e1" ++ "0000010000abcdef" ++ "00000004" ++ "010003a0" ++ "00000000");

const expulso_hex = hex("00000004" ++ "01000320" ++ "00000029" ++ "00000040" ++ "0000131f" ++
    "00000038" ++ "0000131d" ++ "00000008" ++ "020001e1" ++ "0000010000abcdef" ++ "00000008" ++ "020001e1" ++ "0000014a2b3c4d5e" ++
    "00000010" ++ "0d000309" ++ "5f3a9c10e2b74d0a8c6e11f0a2b3c4d5");

test "13.12: NetworksChanges (upsert, offline e expulsão)" {
    var nome: [64]u8 = undefined;
    var it = (try lerComo(NetworksChanges, &upsert_hex)).mudancas();
    const u = it.next().?.membro;
    try testing.expectEqual(nid_oficina, u.nid);
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), u.rid);
    try testing.expectEqual(@as(?Papel, .membro), u.papel);
    const peer = u.peer.?;
    try testing.expectEqualStrings("Notebook2", try peer.nome.utf8(&nome));
    try testing.expectEqual([4]u8{ 26, 10, 11, 12 }, peer.vip);
    try testing.expectEqual(@as(?[4]u8, .{ 203, 0, 113, 4 }), peer.servidor);
    try testing.expectEqual(Presenca.online, peer.presencaInicial());
    try testing.expectEqual(@as(?Mudanca, null), it.next());

    it = (try lerComo(NetworksChanges, &offline_hex)).mudancas();
    const off = it.next().?.presenca;
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), off.rid);
    try testing.expectEqual(Presenca.offline, off.presenca);
    try testing.expectEqual(@as(?Mudanca, null), it.next());

    it = (try lerComo(NetworksChanges, &expulso_hex)).mudancas();
    const rem = it.next().?.removido;
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), rem.alvo);
    try testing.expectEqual(@as(?u64, 0x0000014a2b3c4d5e), rem.autor);
    try testing.expectEqual(nid_oficina, rem.nid);
    try testing.expectEqual(@as(?Mudanca, null), it.next());

    // Sem o VIP, o upsert só aplica o papel.
    var so_papel = (try lerComo(NetworksChanges, &trocar(&upsert_hex, &hex("01000305"), &hex("01000399")))).mudancas();
    const sp = so_papel.next().?.membro;
    try testing.expectEqual(@as(?Peer, null), sp.peer);
    try testing.expectEqual(@as(?Papel, .membro), sp.papel);
    // Peer novo sem presença: online se veio o servidor, offline se não.
    var sem_presenca = (try lerComo(NetworksChanges, &trocar(&upsert_hex, &hex("010003a0"), &hex("010003a9")))).mudancas();
    const novo = sem_presenca.next().?.membro.peer.?;
    try testing.expectEqual(@as(?Presenca, null), novo.presenca);
    try testing.expectEqual(Presenca.online, novo.presencaInicial());
    var sem_servidor = novo;
    sem_servidor.servidor = null;
    try testing.expectEqual(Presenca.offline, sem_servidor.presencaInicial());
}

test "NetworksChanges: todas as variantes, na ordem, e as tags desconhecidas ignoradas" {
    var mb: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&mb);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 41);
    try e.abrir(tag.mudancas);
    try e.abrir(tag.rede_excluida);
    try e.guid(tag.nid, nid_oficina);
    e.fechar();
    try e.int32(0x01000399, 7); // desconhecida
    try e.abrir(tag.upsert_rede);
    try e.guid(tag.nid, nid_oficina);
    try e.texto(tag.nome_rede, "Oficina");
    e.fechar();
    try e.abrir(tag.associacao);
    try e.int64(tag.rid, 5000);
    try e.guid(tag.nid, nid_oficina);
    try e.int32(tag.papel, 2);
    e.fechar();
    try e.abrir(0x00001399); // contêiner desconhecido, nem aberto
    try e.int32(tag.papel, 0xffff);
    e.fechar();
    try e.abrir(tag.membro_removido);
    try e.guid(tag.nid, nid_oficina);
    try e.int64(tag.rid, 5000);
    e.fechar();
    try e.abrir(tag.upsert_membro);
    try e.guid(tag.nid, nid_oficina);
    try e.int64(tag.rid, 5001);
    try e.int32(tag.papel, 0);
    e.fechar();
    e.fechar();

    var it = (try lerComo(NetworksChanges, w.buffered())).mudancas();
    try testing.expectEqual(nid_oficina, it.next().?.rede_excluida);
    const rede = it.next().?.rede;
    try testing.expect(rede.nome.igual("Oficina"));
    try testing.expectEqual(@as(?Papel, null), rede.papel);
    const ev = it.next().?.papel;
    try testing.expectEqual(@as(u64, 5000), ev.alvo);
    try testing.expectEqual(@as(?u64, null), ev.autor);
    try testing.expectEqual(@as(?Papel, .administrador), ev.papel);
    const rem = it.next().?.removido;
    try testing.expectEqual(@as(?u64, null), rem.autor); // saída voluntária
    const m = it.next().?.membro;
    try testing.expectEqual(@as(?Papel, .pendente), m.papel);
    try testing.expectEqual(@as(?Peer, null), m.peer);
    try testing.expectEqual(@as(?Mudanca, null), it.next());

    // Lista vazia: nada muda.
    var vazia = (try lerComo(NetworksChanges, &hex("00000004" ++ "01000320" ++ "00000029" ++ "00000000" ++ "0000131f"))).mudancas();
    try testing.expectEqual(@as(?Mudanca, null), vazia.next());
}

/// Um 41 cuja única entrada é malformada: a mensagem vale, a entrada fica de fora com `err`.
fn esperarDescartada(err: ErroLeitura, bytes: []const u8) !void {
    const n = try lerComo(NetworksChanges, bytes);
    try testing.expectEqual(@as(usize, 1), n.descartadas);
    try testing.expectEqual(@as(?ErroLeitura, err), n.erro);
    var it = n.mudancas();
    try testing.expectEqual(@as(?Mudanca, null), it.next());
}

test "NetworksChanges malformado" {
    // A entrada malformada fica de fora sozinha, validada inteira antes de aplicar.
    const upserts = [_]struct { err: ErroLeitura, msg: [upsert_hex.len]u8 }{
        // Com o VIP, o nome é obrigatório.
        .{ .err = error.Ausente, .msg = trocar(&upsert_hex, &hex("03000304"), &hex("03000399")) },
        .{ .err = error.Ausente, .msg = trocar(&upsert_hex, &hex("0d000309"), &hex("0d000399")) },
        .{ .err = error.ValorInvalido, .msg = trocar(&upsert_hex, &nid_oficina, &@as([16]u8, @splat(0))) },
        .{ .err = error.RidInvalido, .msg = trocar(&upsert_hex, &hex("0000010000abcdef"), &hex("0000000000000000")) },
        .{ .err = error.IpInvalido, .msg = trocar(&upsert_hex, &hex("002e00340001"), &hex("002e00780001")) },
    };
    for (upserts) |a| try esperarDescartada(a.err, &a.msg);
    // O que não é de uma entrada invalida a mensagem: sem o 0x131F, uma entrada maior que a
    // lista, outro opcode.
    const mensagens = [_]struct { err: ErroLeitura, msg: [upsert_hex.len]u8 }{
        .{ .err = error.Ausente, .msg = trocar(&upsert_hex, &hex("0000131f"), &hex("00001399")) },
        .{ .err = error.ValorTruncado, .msg = trocar(&upsert_hex, &hex("000000880000131e"), &hex("000000890000131e")) },
        .{ .err = error.OpErrado, .msg = trocar(&upsert_hex, &hex("00000029"), &hex("0000002a")) },
    };
    for (mensagens) |a| try testing.expectError(a.err, lerComo(NetworksChanges, &a.msg));
    // Sem o VIP, o servidor malformado ainda descarta: a entrada é validada inteira.
    const sem_vip = comptime trocar(&upsert_hex, &hex("01000305"), &hex("01000399"));
    try esperarDescartada(error.IpInvalido, &trocar(&sem_vip, &hex("002e00340001"), &hex("002e00780001")));
    // O nome de um peer é de terceiros: torto, vira U+FFFD.
    var torto = (try lerComo(NetworksChanges, &trocar(&upsert_hex, &hex("004e006f"), &hex("d800006f")))).mudancas();
    var nome: [64]u8 = undefined;
    try testing.expectEqualStrings("\u{FFFD}otebook2", try torto.next().?.membro.peer.?.nome.utf8(&nome));

    try esperarDescartada(error.Ausente, &trocar(&offline_hex, &hex("010003a0"), &hex("010003a9")));
    try esperarDescartada(error.Ausente, &trocar(&offline_hex, &hex("020001e1"), &hex("020001e9")));
    try esperarDescartada(error.Ausente, &trocar(&expulso_hex, &hex("0d000309"), &hex("0d000399")));
    try esperarDescartada(error.RidInvalido, &trocar(&expulso_hex, &hex("0000014a2b3c4d5e"), &hex("0000000000000000")));

    // Três RIDs num evento de papel ou numa remoção; NID zero na rede excluída; papel sem NID.
    var mb: [256]u8 = undefined;
    for ([_]struct { err: ErroLeitura, entrada: u32, rids: usize, nid: [16]u8 }{
        .{ .err = error.Repetido, .entrada = tag.associacao, .rids = 3, .nid = nid_oficina },
        .{ .err = error.Repetido, .entrada = tag.membro_removido, .rids = 3, .nid = nid_oficina },
        .{ .err = error.Ausente, .entrada = tag.membro_removido, .rids = 0, .nid = nid_oficina },
        .{ .err = error.ValorInvalido, .entrada = tag.rede_excluida, .rids = 0, .nid = @splat(0) },
        .{ .err = error.ValorInvalido, .entrada = tag.upsert_rede, .rids = 0, .nid = @splat(0) },
    }) |caso| {
        var w: std.Io.Writer = .fixed(&mb);
        var e = try tlv.Codificador.mensagem(&w, .servidor, 41);
        try e.abrir(tag.mudancas);
        try e.abrir(caso.entrada);
        for (0..caso.rids) |i| try e.int64(tag.rid, 5000 + i);
        try e.guid(tag.nid, caso.nid);
        try e.texto(tag.nome_rede, "Oficina");
        e.fechar();
        e.fechar();
        try esperarDescartada(caso.err, w.buffered());
    }
}

test "NetworksChanges: a entrada malformada entre duas válidas fica de fora sozinha" {
    var mb: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&mb);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 41);
    try e.abrir(tag.mudancas);
    try e.abrir(tag.mudanca_presenca);
    try e.int64(tag.rid, 5000);
    try e.int32(tag.presenca, 1);
    e.fechar();
    // A remoção com o RID 0: não identifica ninguém.
    try e.abrir(tag.membro_removido);
    try e.int64(tag.rid, 0);
    try e.guid(tag.nid, nid_oficina);
    e.fechar();
    try e.abrir(tag.mudanca_presenca);
    try e.int64(tag.rid, 5001);
    try e.int32(tag.presenca, 0);
    e.fechar();
    e.fechar();

    const n = try lerComo(NetworksChanges, w.buffered());
    try testing.expectEqual(@as(usize, 1), n.descartadas);
    try testing.expectEqual(@as(?ErroLeitura, error.RidInvalido), n.erro);
    var it = n.mudancas();
    try testing.expectEqual(@as(u64, 5000), it.next().?.presenca.rid);
    const off = it.next().?.presenca;
    try testing.expectEqual(@as(u64, 5001), off.rid);
    try testing.expectEqual(Presenca.offline, off.presenca);
    try testing.expectEqual(@as(?Mudanca, null), it.next());
}

test "13.10: recusa (44)" {
    const bytes = comptime hex("00000004" ++ "01000320" ++ "0000002c" ++ "00000008" ++ "020001e1" ++ "0000010000abcdef");
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), (try lerComo(Recusa, &bytes)).alvo);
    try testing.expectError(error.RidInvalido, lerComo(Recusa, &trocar(&bytes, &hex("0000010000abcdef"), &hex("0000000000000000"))));
    try testing.expectError(error.Ausente, lerComo(Recusa, &hex("00000004" ++ "01000320" ++ "0000002c")));
    try testing.expectError(error.TamanhoErrado, lerComo(Recusa, &hex("00000004" ++ "01000320" ++ "0000002c" ++ "00000004" ++ "020001e1" ++ "00abcdef")));
    try testing.expectError(error.OpErrado, lerComo(Recusa, &trocar(&bytes, &hex("0000002c"), &hex("0000002d"))));
}

test "contador de correlação" {
    var c: Contador = .{};
    try testing.expectEqual(@as(u32, 1), c.proximo());
    try testing.expectEqual(@as(u32, 2), c.proximo());
    c.ultimo = std.math.maxInt(u32) - 1;
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), c.proximo());
    try testing.expectEqual(@as(u32, 1), c.proximo());
}

test "lerDoServidor despacha as operações de rede" {
    try testing.expect(try lerDoServidor(&public_networks_hex) == .public_networks);
    try testing.expect(try lerDoServidor(&resposta_entrada_hex) == .resposta_rede);
    try testing.expect(try lerDoServidor(&join_approved_hex) == .join_approved);
    try testing.expect(try lerDoServidor(&senha_errada_hex) == .passo_entrada);
    try testing.expect(try lerDoServidor(&upsert_hex) == .networks_changes);
    try testing.expectEqual(@as(u64, 12), (try lerDoServidor(&recusa_saida_hex)).resposta_rede.id);
    // Uma operação de rede malformada invalida a mensagem, como as outras.
    try testing.expectError(error.Ausente, lerDoServidor(&trocar(&upsert_hex, &hex("0000131f"), &hex("00001399"))));
}

// --- Testes do broker (spec 02, §8 e §13.13) ------------------------------------------------

const cid_teste: u64 = 0x1122334455667788;
const ip_192_168_15_20 = "0031" ++ "0039" ++ "0032" ++ "002e" ++ "0031" ++ "0036" ++ "0038" ++ "002e" ++ "0031" ++ "0035" ++ "002e" ++ "0032" ++ "0030" ++ "0001";
const ip_198_51_100_77 = "0031" ++ "0039" ++ "0038" ++ "002e" ++ "0035" ++ "0031" ++ "002e" ++ "0031" ++ "0030" ++ "0030" ++ "002e" ++ "0037" ++ "0037" ++ "0001";

fn ip4Teste(a: u8, b: u8, c: u8, d: u8, porta: u16) IpAddress {
    return .{ .ip4 = .{ .bytes = .{ a, b, c, d }, .port = porta } };
}

const new_connection_hex = hex("00000004" ++ "01000320" ++ "0000000b" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
    "00000038" ++ "00001235" ++
    "00000008" ++ "020001e1" ++ "0000010000abcdef" ++
    "00000020" ++ "0a0001cd" ++ "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
const candidatos_tcp_hex = hex("00000004" ++ "01000320" ++ "00000006" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
    "00000070" ++ "00001236" ++
    "00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_192_168_15_20 ++ "00000004" ++ "010001c3" ++ "00009cbb" ++
    "00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_198_51_100_77 ++ "00000004" ++ "010001c3" ++ "00009cbb");
const oferta_relay_hex = hex("00000004" ++ "01000320" ++ "00000017" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
    "00000134" ++ "0000123f" ++
    "00000018" ++ "030001cb" ++ ip_203_0_113_4 ++
    "00000004" ++ "010001cc" ++ "00004396" ++
    "00000100" ++ "090001ca") ++ @as([tamanho_ticket]u8, @splat(0x5a));

test "13.13: o que o cliente manda ao broker (2, 28, 3 e 22)" {
    var buf: [max_broker]u8 = undefined;
    try testing.expectEqualSlices(u8, &hex("00000004" ++ "0100031f" ++ "00000002" ++ "00000008" ++ "020001c1" ++ "1122334455667788"), try (PedidoTcp{ .cid = cid_teste }).montar(&buf));

    const anuncio = hex("00000004" ++ "0100031f" ++ "00000002" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
        "00000038" ++ "00001230" ++
        "00000030" ++ "0000127d" ++
        "0000001c" ++ "030001c2" ++ ip_192_168_15_20 ++
        "00000004" ++ "010001c3" ++ "00009cbb");
    try testing.expectEqualSlices(u8, &anuncio, try (PedidoTcp{ .cid = cid_teste, .listeners = &.{ip4Teste(192, 168, 15, 20, 40123)} }).montar(&buf));

    const udp = hex("00000004" ++ "0100031f" ++ "0000001c" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
        "00000044" ++ "0000127b" ++
        "00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_192_168_15_20 ++ "00000004" ++ "010001c3" ++ "0000c738" ++
        "00000004" ++ "0100020a" ++ "00002b67");
    try testing.expectEqualSlices(u8, &udp, try (AnuncioUdp{ .cid = cid_teste, .locais = &.{ip4Teste(192, 168, 15, 20, 51000)}, .nonce = 0x2b67 }).montar(&buf));
    // O iniciador não manda o nonce.
    const sem_nonce = hex("00000004" ++ "0100031f" ++ "0000001c" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
        "00000038" ++ "0000127b" ++
        "00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_192_168_15_20 ++ "00000004" ++ "010001c3" ++ "0000c738");
    try testing.expectEqualSlices(u8, &sem_nonce, try (AnuncioUdp{ .cid = cid_teste, .locais = &.{ip4Teste(192, 168, 15, 20, 51000)} }).montar(&buf));

    const mapeado_hex = hex("00000004" ++ "0100031f" ++ "00000003" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
        "00000054" ++ "00001231" ++
        "0000001c" ++ "030001c4" ++ ip_198_51_100_77 ++
        "00000004" ++ "010001c5" ++ "0000ee49" ++
        "00000004" ++ "0b0001dc" ++ "00000000" ++
        "00000004" ++ "0b0001db" ++ "00000000" ++
        "00000004" ++ "0100020a" ++ "00002b67");
    try testing.expectEqualSlices(u8, &mapeado_hex, try (AnuncioMapeado{ .cid = cid_teste, .ip = .{ 198, 51, 100, 77 }, .porta = 61001, .nonce = 0x2b67 }).montar(&buf));

    try testing.expectEqualSlices(u8, &hex("00000004" ++ "0100031f" ++ "00000016" ++ "00000008" ++ "020001c1" ++ "1122334455667788"), try (PedidoRelay{ .cid = cid_teste }).montar(&buf));
}

test "13.13: o que o broker manda ao cliente (11, 6 e 23)" {
    const nc = (try lerDoServidor(&new_connection_hex)).new_connection;
    try testing.expectEqual(cid_teste, nc.cid);
    try testing.expectEqual(@as(u64, 0x0000010000abcdef), nc.rid);
    try testing.expectEqualSlices(u8, &hex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"), nc.segredo);

    const tcp = (try lerDoServidor(&candidatos_tcp_hex)).candidatos_tcp;
    try testing.expectEqual(cid_teste, tcp.cid);
    try testing.expectEqual(@as(usize, 2), tcp.candidatos.lista().len);
    try testing.expect(tcp.candidatos.lista()[0].eql(&ip4Teste(192, 168, 15, 20, 40123)));
    try testing.expect(tcp.candidatos.lista()[1].eql(&ip4Teste(198, 51, 100, 77, 40123)));

    try testing.expectEqual(@as(usize, 344), oferta_relay_hex.len);
    const d = try lerDoServidor(&oferta_relay_hex);
    try testing.expectEqual(@as(?u64, cid_teste), d.cidBroker());
    const of = d.oferta_relay;
    try testing.expectEqual([4]u8{ 203, 0, 113, 4 }, of.host);
    try testing.expectEqual(@as(u16, 17302), of.porta);
    try testing.expectEqual(@as([tamanho_ticket]u8, @splat(0x5a)), of.ticket);
    try testing.expect(of.destino().eql(&ip4Teste(203, 0, 113, 4, 17302)));
    try testing.expectEqual(@as(?u64, null), (try lerDoServidor(&lc_hex)).cidBroker());
}

test "broker: 11 e 23 malformados" {
    const casos11 = [_]struct { err: ErroLeitura, msg: []const u8 }{
        .{ .err = error.ValorInvalido, .msg = &trocar(&new_connection_hex, &hex("1122334455667788"), &hex("0000000000000000")) },
        .{ .err = error.RidInvalido, .msg = &trocar(&new_connection_hex, &hex("0000010000abcdef"), &hex("0000000000000000")) },
        .{ .err = error.Ausente, .msg = &trocar(&new_connection_hex, &hex("00001235"), &hex("00001299")) },
        .{ .err = error.Ausente, .msg = &trocar(&new_connection_hex, &hex("020001c1"), &hex("020001c9")) },
        .{ .err = error.Ausente, .msg = &trocar(&new_connection_hex, &hex("0a0001cd"), &hex("0a0001ce")) },
    };
    for (casos11) |c| try testing.expectError(c.err, lerComo(NewConnection, c.msg));

    // Segredo de 5 e de 1025 bytes; 6 e 1024 passam.
    var buf: [1200]u8 = undefined;
    for ([_]struct { n: usize, ok: bool }{ .{ .n = 5, .ok = false }, .{ .n = 6, .ok = true }, .{ .n = 1024, .ok = true }, .{ .n = 1025, .ok = false } }) |caso| {
        var w: std.Io.Writer = .fixed(&buf);
        var e = try tlv.Codificador.mensagem(&w, .servidor, 11);
        try e.int64(tag.cid, cid_teste);
        try e.abrir(tag.oferta_conexao);
        try e.int64(tag.rid, 0x0000010000abcdef);
        const segredo: [1025]u8 = @splat(0x33);
        try e.blob(tag.segredo, segredo[0..caso.n]);
        e.fechar();
        if (caso.ok) {
            try testing.expectEqual(caso.n, (try lerComo(NewConnection, w.buffered())).segredo.len);
        } else try testing.expectError(error.SegredoInvalido, lerComo(NewConnection, w.buffered()));
    }

    try testing.expectError(error.ValorInvalido, lerComo(OfertaRelay, &trocar(&oferta_relay_hex, &hex("010001cc" ++ "00004396"), &hex("010001cc" ++ "00000000"))));
    try testing.expectError(error.ValorInvalido, lerComo(OfertaRelay, &trocar(&oferta_relay_hex, &hex("010001cc" ++ "00004396"), &hex("010001cc" ++ "00010000"))));
    try testing.expectError(error.IpInvalido, lerComo(OfertaRelay, &trocar(&oferta_relay_hex, &hex("0032" ++ "0030" ++ "0033"), &hex("0032" ++ "0030" ++ "0078"))));
    try testing.expectError(error.Ausente, lerComo(OfertaRelay, &trocar(&oferta_relay_hex, &hex("0000123f"), &hex("00001299"))));
    try testing.expectError(error.Ausente, lerComo(OfertaRelay, &trocar(&oferta_relay_hex, &hex("090001ca"), &hex("090001cb"))));
    try testing.expectError(error.OpErrado, lerComo(OfertaRelay, &new_connection_hex));
    // Ticket de 255 bytes.
    var w: std.Io.Writer = .fixed(&buf);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 23);
    try e.int64(tag.cid, cid_teste);
    try e.abrir(tag.oferta_relay);
    try e.texto(tag.host_relay, "203.0.113.4");
    try e.int32(tag.porta_relay, 17302);
    try e.binario(tag.ticket, &@as([255]u8, @splat(0x5a)));
    e.fechar();
    try testing.expectError(error.TamanhoErrado, lerComo(OfertaRelay, w.buffered()));
}

/// Um 6 com as entradas dadas, cada uma `{ IP em texto, porta }` (texto `null` omite o IP, porta
/// `null` omite a porta).
const EntradaTeste = struct { ip: ?[]const u8, porta: ?u32 };

fn escreverCandidatosTcp(w: *std.Io.Writer, entradas: []const EntradaTeste) !void {
    var e = try tlv.Codificador.mensagem(w, .servidor, 6);
    try e.int64(tag.cid, cid_teste);
    try e.abrir(tag.candidatos_tcp);
    for (entradas) |x| {
        try e.abrir(tag.candidato);
        if (x.ip) |ip| try e.texto(tag.ip_candidato, ip);
        if (x.porta) |p| try e.int32(tag.porta_candidato, p);
        try e.flag(tag.marca_candidato, true);
        e.fechar();
    }
    e.fechar();
}

test "broker: candidatos filtrados um a um (§8.6), IPv6 e loopback" {
    var buf: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try escreverCandidatosTcp(&w, &.{
        .{ .ip = "192.0.2.1", .porta = 1 },
        .{ .ip = "192.0.2.1", .porta = 1 }, // repetido
        .{ .ip = "2001:db8::1", .porta = 65535 },
        .{ .ip = "2001:DB8::2", .porta = 2 }, // fora da forma do RFC 5952
        .{ .ip = "2001:0db8::3", .porta = 2 }, // idem
        .{ .ip = "::ffff:198.51.100.7", .porta = 3 }, // mapeado: vira IPv4
        .{ .ip = "fe80::1", .porta = 4 }, // link-local
        .{ .ip = "fe80::1%eth0", .porta = 4 }, // com zona
        .{ .ip = "ff02::1", .porta = 4 }, // multicast
        .{ .ip = "::", .porta = 4 }, // não especificado
        .{ .ip = "0.1.2.3", .porta = 4 }, // 0.0.0.0/8
        .{ .ip = "224.0.0.251", .porta = 4 },
        .{ .ip = "255.255.255.255", .porta = 4 },
        .{ .ip = "::ffff:224.0.0.1", .porta = 4 },
        .{ .ip = "192.0.2.010", .porta = 4 }, // zero à esquerda
        .{ .ip = "exemplo.com", .porta = 4 },
        .{ .ip = "192.0.2.2", .porta = 0 },
        .{ .ip = "192.0.2.2", .porta = 65536 },
        .{ .ip = null, .porta = 5 },
        .{ .ip = "192.0.2.3", .porta = null },
        .{ .ip = "127.0.0.1", .porta = 6 },
        .{ .ip = "::1", .porta = 7 },
    });
    const c = (try lerDoServidor(w.buffered())).candidatos_tcp.candidatos;
    const v6 = try std.Io.net.Ip6Address.parse("2001:db8::1", 65535);
    const esperado = [_]IpAddress{ ip4Teste(192, 0, 2, 1, 1), .{ .ip6 = v6 }, ip4Teste(198, 51, 100, 7, 3), ip4Teste(127, 0, 0, 1, 6), .{ .ip6 = .loopback(7) } };
    try testing.expectEqual(esperado.len, c.lista().len);
    for (esperado, c.lista()) |a, b| try testing.expect(a.eql(&b));
    const sem = c.semLoopback();
    try testing.expectEqual(@as(usize, 3), sem.lista().len);
    try testing.expect(!ehLoopback(sem.lista()[2]));

    // O 6 sem o 0x1236 é uma lista vazia.
    const vazio = (try lerDoServidor(&hex("00000004" ++ "01000320" ++ "00000006" ++ "00000008" ++ "020001c1" ++ "1122334455667788"))).candidatos_tcp;
    try testing.expectEqual(@as(usize, 0), vazio.candidatos.lista().len);

    // 32 entradas passam; 33 invalidam a mensagem.
    var muitas: [33]EntradaTeste = undefined;
    for (&muitas, 1..) |*x, i| x.* = .{ .ip = "192.0.2.9", .porta = @intCast(i) };
    w = .fixed(&buf);
    try escreverCandidatosTcp(&w, muitas[0..32]);
    try testing.expectEqual(@as(usize, 32), (try lerComo(CandidatosTcp, w.buffered())).candidatos.lista().len);
    w = .fixed(&buf);
    try escreverCandidatosTcp(&w, &muitas);
    try testing.expectError(error.ValorInvalido, lerComo(CandidatosTcp, w.buffered()));

    // Um campo fora do formato TLV descarta só a entrada (§8.6): texto sem terminador, IP
    // repetido na mesma entrada, marca fora de {0, 1}, porta de 2 bytes.
    const base = comptime hex("00000004" ++ "01000320" ++ "00000006" ++ "00000008" ++ "020001c1" ++ "1122334455667788" ++
        "00000038" ++ "00001236" ++ "00000030" ++ "0000127d" ++ "0000001c" ++ "030001c2" ++ ip_192_168_15_20 ++ "00000004" ++ "010001c3" ++ "00009cbb");
    try testing.expect((try lerComo(CandidatosTcp, &base)).candidatos.lista().len == 1);
    for ([_][base.len]u8{
        trocar(&base, &hex("00300001"), &hex("00300000")),
        trocar(&base, &hex("010001c3"), &hex("030001c2")),
        trocar(&base, &hex("010001c3" ++ "00009cbb"), &hex("0b000360" ++ "00000002")),
    }) |m| try testing.expectEqual(@as(usize, 0), (try lerComo(CandidatosTcp, &m)).candidatos.lista().len);
    w = .fixed(&buf);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 6);
    try e.int64(tag.cid, cid_teste);
    try e.abrir(tag.candidatos_tcp);
    try e.abrir(tag.candidato);
    try e.texto(tag.ip_candidato, "192.0.2.1");
    try e.registro(tag.porta_candidato, &.{ 0x9c, 0xbb });
    e.fechar();
    try e.abrir(tag.candidato);
    try e.texto(tag.ip_candidato, "192.0.2.2");
    try e.int32(tag.porta_candidato, 40123);
    try e.flag(tag.marca_candidato, false);
    e.fechar();
    e.fechar();
    const um = (try lerComo(CandidatosTcp, w.buffered())).candidatos;
    try testing.expectEqual(@as(usize, 1), um.lista().len);
    try testing.expect(um.lista()[0].eql(&ip4Teste(192, 0, 2, 2, 40123)));
    // Já uma entrada maior que a lista quebra o contêiner: invalida a mensagem.
    try testing.expectError(error.ValorTruncado, lerComo(CandidatosTcp, &trocar(&base, &hex("00000030" ++ "0000127d"), &hex("00000031" ++ "0000127d"))));
}

test "broker: 7 e 29, com o nonce do aceitante" {
    var buf: [1024]u8 = undefined;
    for ([_]struct { nonce: ?u32, esperado: ?u16 }{
        .{ .nonce = 0x2b67, .esperado = 0x2b67 },
        .{ .nonce = null, .esperado = null },
        .{ .nonce = 0, .esperado = null },
        .{ .nonce = 65536, .esperado = null },
    }) |caso| {
        var w: std.Io.Writer = .fixed(&buf);
        var e = try tlv.Codificador.mensagem(&w, .servidor, 7);
        try e.int64(tag.cid, cid_teste);
        try e.abrir(tag.endpoint_remoto);
        try e.texto(tag.ip_mapeado, "198.51.100.77");
        try e.int32(tag.porta_mapeada, 61001);
        if (caso.nonce) |n| try e.int32(tag.nonce, n);
        e.fechar();
        const m = (try lerDoServidor(w.buffered())).endpoint_mapeado;
        try testing.expectEqual(cid_teste, m.cid);
        try testing.expect(m.endpoint.?.eql(&ip4Teste(198, 51, 100, 77, 61001)));
        try testing.expectEqual(caso.esperado, m.nonce);
    }
    // Endpoint de classe proibida: descartado, a mensagem fica.
    var w: std.Io.Writer = .fixed(&buf);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 7);
    try e.int64(tag.cid, cid_teste);
    try e.abrir(tag.endpoint_remoto);
    try e.texto(tag.ip_mapeado, "0.0.0.0");
    try e.int32(tag.porta_mapeada, 61001);
    e.fechar();
    try testing.expectEqual(@as(?IpAddress, null), (try lerComo(EndpointMapeado, w.buffered())).endpoint);
    // O IP fora da leitura estrita também só descarta o endpoint; o nonce fica.
    w = .fixed(&buf);
    e = try tlv.Codificador.mensagem(&w, .servidor, 7);
    try e.int64(tag.cid, cid_teste);
    try e.abrir(tag.endpoint_remoto);
    try e.registro(tag.ip_mapeado, &hex("00310032"));
    try e.int32(tag.porta_mapeada, 61001);
    try e.int32(tag.nonce, 0x2b67);
    e.fechar();
    const torto = try lerComo(EndpointMapeado, w.buffered());
    try testing.expectEqual(@as(?IpAddress, null), torto.endpoint);
    try testing.expectEqual(@as(?u16, 0x2b67), torto.nonce);
    // O 7 sem o 0x1237, como o 6 sem o 0x1236: sem candidato.
    const sem = try lerComo(EndpointMapeado, &hex("00000004" ++ "01000320" ++ "00000007" ++ "00000008" ++ "020001c1" ++ "1122334455667788"));
    try testing.expectEqual(cid_teste, sem.cid);
    try testing.expectEqual(@as(?IpAddress, null), sem.endpoint);
    try testing.expectEqual(@as(?u16, null), sem.nonce);

    // O 29 é a cópia do 0x127B do outro lado: o mesmo corpo que o 28 do aceitante.
    var b28: [max_broker]u8 = undefined;
    const m28 = try (AnuncioUdp{ .cid = cid_teste, .locais = &.{ ip4Teste(192, 168, 15, 20, 51000), ip4Teste(198, 51, 100, 77, 51000) }, .nonce = 0x2b67 }).montar(&b28);
    const corpo = (try (try (try tlv.lerMensagem(m28, .cliente)).raiz.obrigatorio(tag.candidatos_udp)).conteiner()).bytes;
    w = .fixed(&buf);
    e = try tlv.Codificador.mensagem(&w, .servidor, 29);
    try e.int64(tag.cid, cid_teste);
    try e.registro(tag.candidatos_udp_remotos, corpo);
    const u = (try lerDoServidor(w.buffered())).candidatos_udp;
    try testing.expectEqual(@as(?u16, 0x2b67), u.nonce);
    try testing.expectEqual(@as(usize, 2), u.candidatos.lista().len);
    try testing.expect(u.candidatos.lista()[1].eql(&ip4Teste(198, 51, 100, 77, 51000)));
    // Sem o CID, ou com o CID 0, a mensagem é inválida.
    try testing.expectError(error.Ausente, lerComo(CandidatosUdp, &hex("00000004" ++ "01000320" ++ "0000001d")));
    try testing.expectError(error.ValorInvalido, lerComo(CandidatosUdp, &hex("00000004" ++ "01000320" ++ "0000001d" ++ "00000008" ++ "020001c1" ++ "0000000000000000")));
}

test "broker: o 29 do servidor oficial, só com o opcode e o CID" {
    const d = try lerDoServidor(&hex("00000004" ++ "01000320" ++ "0000001d" ++ "00000008" ++ "020001c1" ++ "1122334455667788"));
    try testing.expectEqual(@as(?u64, cid_teste), d.cidBroker());
    const u = d.candidatos_udp;
    try testing.expectEqual(@as(usize, 0), u.candidatos.lista().len);
    try testing.expectEqual(@as(?u16, null), u.nonce);
}

test "broker: pedidos malformados e o maior pedido" {
    var buf: [max_broker]u8 = undefined;
    const ok = ip4Teste(192, 0, 2, 1, 1000);
    try testing.expectError(error.ValorInvalido, (PedidoTcp{ .cid = 0 }).montar(&buf));
    try testing.expectError(error.ValorInvalido, (PedidoRelay{ .cid = 0 }).montar(&buf));
    try testing.expectError(error.ValorInvalido, (AnuncioUdp{ .cid = 1, .locais = &.{ok}, .nonce = 0 }).montar(&buf));
    try testing.expectError(error.ValorInvalido, (AnuncioMapeado{ .cid = 1, .ip = .{ 192, 0, 2, 1 }, .porta = 1, .nonce = 0 }).montar(&buf));
    try testing.expectError(error.CandidatoInvalido, (AnuncioMapeado{ .cid = 1, .ip = .{ 192, 0, 2, 1 }, .porta = 0 }).montar(&buf));
    try testing.expectError(error.CandidatoInvalido, (AnuncioUdp{ .cid = 1, .locais = &.{} }).montar(&buf));
    try testing.expectError(error.CandidatoInvalido, (PedidoTcp{ .cid = 1, .listeners = &.{ip4Teste(192, 0, 2, 1, 0)} }).montar(&buf));
    try testing.expectError(error.CandidatoInvalido, (PedidoTcp{ .cid = 1, .listeners = &.{ip4Teste(224, 0, 0, 1, 9)} }).montar(&buf));
    try testing.expectError(error.CandidatoInvalido, (PedidoTcp{ .cid = 1, .listeners = &.{.{ .ip6 = .unspecified(9) }} }).montar(&buf));
    var zona: std.Io.net.Ip6Address = try .parse("2001:db8::1", 9);
    zona.interface = .{ .index = 2 };
    try testing.expectError(error.CandidatoInvalido, (PedidoTcp{ .cid = 1, .listeners = &.{.{ .ip6 = zona }} }).montar(&buf));
    const muitos: [33]IpAddress = @splat(ok);
    try testing.expectError(error.CandidatoInvalido, (PedidoTcp{ .cid = 1, .listeners = &muitos }).montar(&buf));

    // 32 IPv6 com os oito grupos e o nonce: o maior pedido cabe em `max_broker`, e volta igual.
    var cheio: std.Io.net.Ip6Address = try .parse("2001:db81:1111:2222:3333:4444:5555:6666", 65535);
    var v6: [32]IpAddress = undefined;
    for (&v6, 0..) |*x, i| {
        cheio.bytes[15] = @intCast(0x10 + i);
        x.* = .{ .ip6 = cheio };
    }
    const m = try (AnuncioUdp{ .cid = 1, .locais = &v6, .nonce = 65535 }).montar(&buf);
    try testing.expectEqual(@as(usize, max_broker), m.len);
    // O servidor encaminha o corpo como 29; o cliente lê os mesmos 32.
    const corpo = (try (try (try tlv.lerMensagem(m, .cliente)).raiz.obrigatorio(tag.candidatos_udp)).conteiner()).bytes;
    var b29: [max_broker + 64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&b29);
    var e = try tlv.Codificador.mensagem(&w, .servidor, 29);
    try e.int64(tag.cid, 1);
    try e.registro(tag.candidatos_udp_remotos, corpo);
    const u = try lerComo(CandidatosUdp, w.buffered());
    try testing.expectEqual(@as(usize, 32), u.candidatos.lista().len);
    for (v6, u.candidatos.lista()) |a, b| try testing.expect(a.eql(&b));
}
