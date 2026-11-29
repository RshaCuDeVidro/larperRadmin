//! O motor do larperRadmin: o protocolo do Radmin VPN, sem janela e sem privilégio.
const std = @import("std");

/// O canal cifrado (CChannel) e os frames TCP.
pub const channel = @import("channel.zig");
/// A troca SH (SRP-6a) e o verificador de rede privada.
pub const sh = @import("sh.zig");
/// O bootstrap RSA da sessão de controle.
pub const rsa = @import("rsa.zig");
pub const md4 = @import("md4.zig");
/// O formato TLV das mensagens de controle.
pub const tlv = @import("tlv.zig");
/// As mensagens de controle (Login, Registered, redes, heartbeat...).
pub const controle = @import("controle.zig");
/// A sessão de controle: bootstrap RSA, SH e troca de chave, dos dois lados.
pub const sessao = @import("sessao.zig");
/// Os fluxos do cliente: registro, identidade e Login da anexação.
pub const cliente = @import("cliente.zig");
/// A sessão de anexação: online, heartbeat e o modelo das redes.
pub const anexacao = @import("anexacao.zig");
/// O que o daemon e a janela trocam pelo socket local.
pub const ipc = @import("ipc.zig");
/// A camada de dados: quadros Ethernet, ARP, IPv4 e os destinatários de cada quadro.
pub const ethernet = @import("ethernet.zig");
/// A interface de rede virtual: TAP no Linux, Wintun no Windows.
pub const tap = @import("tap.zig");
/// O relay TCP (porta 17302): hello com o ticket e o pareamento.
pub const relay = @import("relay.zig");
/// O canal de peer: o handshake e as mensagens da fase de dados.
pub const peer = @import("peer.zig");
/// O broker de peers (propósito 5): o pedido de conexão e a oferta de relay.
pub const broker = @import("broker.zig");
/// O checksum do rendezvous TCP direto e do datagrama ENET.
pub const crc = @import("crc.zig");
/// O TCP direto entre peers: escuta, candidatos, trilhas e o preâmbulo de rendezvous.
pub const tcpdireto = @import("tcpdireto.zig");
/// A descoberta do endpoint mapeado (UES), para o op 3.
pub const ues = @import("ues.zig");
/// O UDP direto: candidatos locais, nonce, punch e a tentativa com o ENET por cima.
pub const udp = @import("udp.zig");
/// A variante de ENET que leva o canal de peer sobre UDP.
pub const enet = @import("enet.zig");
/// A malha: os canais com os peers e o caminho dos quadros entre eles e a interface.
pub const malha = @import("malha.zig");
/// O cofre da identidade: exportar e importar o `identidade.txt` protegido por senha.
pub const cofre = @import("cofre.zig");
/// O envio de arquivos entre dois larperRadmin pelo canal de peer: oferta, aceite e recibo.
pub const transferencia = @import("transferencia.zig");
/// O gerador de QR do convite de rede.
pub const qr = @import("qr.zig");
/// Prioridade no roteador (DSCP / QoS) para os sockets de túnel.
pub const qos = @import("qos.zig");
/// DNS mágico (`.larper`) no Linux e no Windows.
pub const dns = @import("dns.zig");
/// Painel Web local para acompanhar pelo celular.
pub const web = @import("web.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("teste_sessao.zig");
}
