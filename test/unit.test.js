// Testes unitários: código, senhas (sessão e acesso automático),
// limite de tentativas e normalização de coordenadas.
'use strict';
const assert = require('assert');
const lib = require('../src/lib');
const auth = require('../src/auth');
const vault = require('../src/vault');

// Código: formato, validade e ID do PeerJS
let seed = 0.123456;
const rng = () => { seed = (seed * 9301 + 49297) % 233280; return seed / 233280; };
for (let i = 0; i < 200; i++) {
  const code = lib.generateCode(rng);
  assert.match(code, /^[1-9]\d{8}$/);
  assert.strictEqual(lib.normalizeCode(lib.formatCode(code)), code);
}
assert.strictEqual(lib.formatCode('123456789'), '123 456 789');
assert.strictEqual(lib.peerIdForCode('123 456 789'), 'acesso-remoto-on-123456789');
assert.ok(lib.isValidCode('123 456 789'));
assert.ok(!lib.isValidCode('012345678'));
assert.ok(!lib.isValidCode('12345'));

// SHA-256 conhecido e prova da senha de sessão
assert.strictEqual(
  lib.sha256('abc'),
  'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
);
const proof = lib.sessionProof('nonce-de-teste', 'senha-certa');
assert.ok(lib.timingSafeEqualStr(proof, lib.sessionProof('nonce-de-teste', 'senha-certa')));
assert.ok(!lib.timingSafeEqualStr(proof, lib.sessionProof('nonce-de-teste', 'senha-errada')));
assert.ok(!lib.timingSafeEqualStr(proof, lib.sessionProof('outro-nonce', 'senha-certa')));

// Acesso automático: desligado por padrão, sem senha de fábrica
const config = auth.defaultConfig();
assert.strictEqual(config.unattendedEnabled, false);
assert.strictEqual(config.unattendedHash, null);
assert.strictEqual(auth.verifyUnattendedPassword(config, 'qualquer-coisa'), false);

// Senha definida pelo dono: guardada só como hash scrypt + salt
auth.setUnattendedPassword(config, 'minha-senha-forte');
assert.ok(config.unattendedSalt && config.unattendedHash);
assert.ok(!JSON.stringify(config).includes('minha-senha-forte'));
// Mesmo com senha definida, desligado continua recusando
assert.strictEqual(auth.verifyUnattendedPassword(config, 'minha-senha-forte'), false);
config.unattendedEnabled = true;
assert.strictEqual(auth.verifyUnattendedPassword(config, 'minha-senha-forte'), true);
assert.strictEqual(auth.verifyUnattendedPassword(config, 'senha-errada'), false);
assert.throws(() => auth.setUnattendedPassword(auth.defaultConfig(), 'curta'));

// Limite de tentativas: não pode bloquear o dono legítimo.
// 1 tentativa por pedido (attemptId), por código, expira e zera no sucesso.
let now = 1000000;
const limiter = new auth.AttemptLimiter({ now: () => now, maxAttempts: 5 });
// Reenvios/reconexões do MESMO pedido não contam de novo
limiter.registerFailure('123456789', 'pedido-1');
const dup = limiter.registerFailure('123456789', 'pedido-1');
assert.strictEqual(dup.duplicate, true);
assert.strictEqual(dup.failures, 1);
assert.strictEqual(dup.attemptsLeft, 4);
limiter.registerFailure('123456789', 'pedido-1');
assert.strictEqual(limiter.check('123456789').failures, 1);
// Outro código tem contador próprio (não bloqueia o dono)
assert.strictEqual(limiter.check('987654321').failures, 0);
assert.strictEqual(limiter.check('987654321').allowed, true);
// Sucesso zera o contador na hora
limiter.registerSuccess('123456789');
assert.strictEqual(limiter.check('123456789').failures, 0);
// Só bloqueia após 5 senhas erradas de pedidos diferentes
for (let i = 1; i <= 4; i++) {
  const r = limiter.registerFailure('123456789', 'pedido-errado-' + i);
  assert.strictEqual(r.retryAfterMs, 0);
  assert.strictEqual(r.attemptsLeft, 5 - i);
}
const fifth = limiter.registerFailure('123456789', 'pedido-errado-5');
assert.ok(fifth.retryAfterMs >= 30000);
assert.strictEqual(limiter.check('123456789').allowed, false);
// Passada a espera, pode tentar; falhas antigas expiram na janela
now += fifth.retryAfterMs + 1;
assert.strictEqual(limiter.check('123456789').allowed, true);
now += 16 * 60 * 1000;
assert.strictEqual(limiter.check('123456789').failures, 0);
// Erro de digitação isolado nunca bloqueia
limiter.registerFailure('123456789', 'typo-1');
assert.strictEqual(limiter.check('123456789').allowed, true);
limiter.registerSuccess('123456789');
assert.strictEqual(limiter.check('123456789').failures, 0);

// Favoritos: salvar, clicar e conectar; senha só se marcar salvar
let favs = lib.upsertFavorite([], {
  name: 'PC do escritório', code: '123 456 789', mode: 'unattended',
  savePassword: true, password: 'senha-do-favorito'
});
assert.strictEqual(favs.length, 1);
assert.deepStrictEqual(lib.favoriteConnectPlan(favs[0]), {
  action: 'connect', code: '123456789', mode: 'unattended', password: 'senha-do-favorito'
});
favs = lib.upsertFavorite(favs, { name: 'Casa', code: '987654321', mode: 'session' });
assert.strictEqual(favs.length, 2);
assert.deepStrictEqual(lib.favoriteConnectPlan(favs[0]),
  { action: 'ask-password', code: '987654321', mode: 'session' });
assert.ok(!('password' in favs[0])); // sem marcar salvar, nenhuma senha guardada
// Editar o mesmo código substitui, não duplica; excluir remove
favs = lib.upsertFavorite(favs, { id: favs[1].id, name: 'Escritório novo', code: '123456789' });
assert.strictEqual(favs.filter(f => f.code === '123456789').length, 1);
favs = lib.removeFavorite(favs, favs[0].id);
assert.strictEqual(favs.length, 1);
assert.strictEqual(lib.normalizeFavorite({ code: '123' }), null);

// Criptografia dos dados de conexão (fallback AES-256-GCM): ida e volta
const vaultKey = vault.generateVaultKey();
const secretState = {
  identity: { code: '123456789', sessionPassword: 'sessao-secreta' },
  favorites: [{ name: 'PC', code: '987654321', mode: 'unattended', savePassword: true, password: 'senha-salva' }]
};
const envelope = vault.encryptJsonAesGcm(secretState, vaultKey);
assert.ok(vault.isEncryptedEnvelope(envelope));
assert.ok(!JSON.stringify(envelope).includes('senha-salva'));
assert.ok(!JSON.stringify(envelope).includes('sessao-secreta'));
assert.deepStrictEqual(vault.decryptJsonAesGcm(envelope, vaultKey), secretState);
assert.throws(() => vault.decryptJsonAesGcm(envelope, vault.generateVaultKey()));
const tampered = Object.assign({}, envelope, { data: Buffer.from('adulterado').toString('base64') });
assert.throws(() => vault.decryptJsonAesGcm(tampered, vaultKey));
assert.ok(vault.keyFromStored(vaultKey.toString('base64')).equals(vaultKey));
// Migração: config antiga em texto puro é lida e marcada para regravar
const legacy = vault.parseStoredConfig(
  JSON.stringify({ unattendedEnabled: false, favorites: [] }),
  () => { throw new Error('não deveria descriptografar texto puro'); });
assert.strictEqual(legacy.migrated, true);
assert.strictEqual(legacy.encrypted, false);
const migrated = vault.parseStoredConfig(JSON.stringify(envelope),
  (env) => vault.decryptJsonAesGcm(env, vaultKey));
assert.strictEqual(migrated.migrated, false);
assert.deepStrictEqual(migrated.config, secretState);

// Coordenadas: centro do vídeo 16:9 dentro de área 4:3 (faixas pretas)
const rect = { left: 0, top: 0, width: 800, height: 600 };
const center = lib.normalizePoint(400, 300, rect, 1920, 1080);
assert.ok(Math.abs(center.x - 0.5) < 0.001 && Math.abs(center.y - 0.5) < 0.001);
assert.strictEqual(lib.normalizePoint(400, 10, rect, 1920, 1080), null); // faixa preta
const px = lib.denormalizePoint({ x: 0.5, y: 0.5 }, { x: 1920, y: 0, width: 1920, height: 1080 }, 1.25);
assert.deepStrictEqual(px, { x: Math.round(2880 * 1.25), y: Math.round(540 * 1.25) });


// Transferência de arquivos: limite de 1 GB por arquivo
assert.strictEqual(lib.MAX_FILE_BYTES, 1024 * 1024 * 1024);
assert.ok(lib.isFileSizeAllowed(0));
assert.ok(lib.isFileSizeAllowed(lib.MAX_FILE_BYTES));
assert.ok(!lib.isFileSizeAllowed(lib.MAX_FILE_BYTES + 1));
assert.ok(!lib.isFileSizeAllowed(-1));
assert.ok(!lib.isFileSizeAllowed('abc'));
assert.strictEqual(lib.formatBytes(512), '512 B');
assert.strictEqual(lib.formatBytes(1536), '1,5 KB');
assert.strictEqual(lib.formatBytes(lib.MAX_FILE_BYTES), '1,0 GB');

// Fatiamento: 1 GB em pedaços de 64 KB, sem sobra nem falta
const plan = lib.chunkPlan(lib.MAX_FILE_BYTES, lib.FILE_CHUNK_BYTES);
assert.strictEqual(plan.count, 16384);
assert.strictEqual(plan.lastChunkBytes, lib.FILE_CHUNK_BYTES);
const odd = lib.chunkPlan(100000, 65536);
assert.strictEqual(odd.count, 2);
assert.strictEqual(odd.lastChunkBytes, 34464);
assert.deepStrictEqual(lib.chunkRange(100000, 1, 65536), { start: 65536, end: 100000, length: 34464 });
assert.strictEqual(lib.chunkPlan(0).count, 0);

// Progresso, velocidade e tempo restante
const prog = lib.transferProgress(50 * 1024 * 1024, 100 * 1024 * 1024, 0, 10000);
assert.strictEqual(prog.percent, 50);
assert.ok(Math.abs(prog.speedBps - 5 * 1024 * 1024) < 1);
assert.ok(Math.abs(prog.etaSec - 10) < 0.01);
assert.strictEqual(lib.transferProgress(10, 10, 0, 1000).etaSec, 0);
assert.strictEqual(lib.formatEta(45), '45s');
assert.strictEqual(lib.formatEta(125), '2min 5s');
assert.strictEqual(lib.formatEta(null), '—');

// Nome seguro para salvar no Windows
assert.strictEqual(lib.sanitizeFileName('C:\\pasta\\relatorio.pdf'), 'relatorio.pdf');
assert.strictEqual(lib.sanitizeFileName('../../segredo.txt'), 'segredo.txt');
assert.strictEqual(lib.sanitizeFileName('a<b>c:d.txt'), 'a_b_c_d.txt');
assert.strictEqual(lib.sanitizeFileName(''), 'arquivo');

// Nome único sem sobrescrever (transferência automática em segundo plano)
assert.strictEqual(lib.uniqueFileName('relatorio.pdf', () => false), 'relatorio.pdf');
assert.strictEqual(
  lib.uniqueFileName('relatorio.pdf', n => ['relatorio.pdf', 'relatorio (1).pdf'].includes(n)),
  'relatorio (2).pdf');
assert.strictEqual(lib.uniqueFileName('sem-extensao', n => n === 'sem-extensao'), 'sem-extensao (1)');
assert.strictEqual(lib.uniqueFileName('C:\\pasta\\a.txt', () => false), 'a.txt');

// ---- Qualidade 480p/720p e controle de fluxo adaptativo ----
assert.strictEqual(lib.normalizeQuality('480p'), '480p');
assert.strictEqual(lib.normalizeQuality('720p'), '720p');
assert.strictEqual(lib.normalizeQuality('auto'), 'auto');
assert.strictEqual(lib.normalizeQuality('fast'), '480p'); // migração 1.3.0
assert.strictEqual(lib.normalizeQuality('high'), '720p');
assert.strictEqual(lib.normalizeQuality('balanced'), '720p');
assert.strictEqual(lib.normalizeQuality('qualquer'), 'auto');
assert.strictEqual(lib.QUALITY_PROFILES['480p'].width, 854);
assert.strictEqual(lib.QUALITY_PROFILES['480p'].height, 480);
assert.ok(lib.QUALITY_PROFILES['480p'].maxBitrate <= 900000);
assert.strictEqual(lib.QUALITY_PROFILES['720p'].width, 1280);
assert.strictEqual(lib.QUALITY_PROFILES['720p'].height, 720);
assert.ok(lib.QUALITY_PROFILES['720p'].maxBitrate <= 2000000);
assert.strictEqual(lib.scaleResolutionDownBy(1920, 1080, lib.QUALITY_PROFILES['720p']), 1.5);
assert.strictEqual(lib.scaleResolutionDownBy(1920, 1080, lib.QUALITY_PROFILES['480p']), 2.25);
assert.strictEqual(lib.scaleResolutionDownBy(800, 600, lib.QUALITY_PROFILES['720p']), 1);

// 1.6.4: começa no piso (480p leve), nunca no teto — começar em
// 720p30/2,5 Mbps enchia a fila do uplink e o ping explodia.
let flow = lib.createAdaptiveState('auto', 0);
assert.strictEqual(flow.level, 0);
assert.strictEqual(lib.ADAPTIVE_LADDER[flow.level].label, '480p');
assert.ok(lib.ADAPTIVE_LADDER[0].maxBitrate <= 400000);
assert.ok(lib.ADAPTIVE_LADDER[3].maxBitrate <= 2000000);
// Rede boa sustentada sobe um degrau por vez, sem pular para o teto.
let step;
for (let t = 0; t <= 4000; t += 500) {
  step = lib.adaptiveStep(flow, { lossRatio: 0, rttMs: 50, jitterMs: 5, availableBitrateBps: 8000000 }, t);
}
assert.strictEqual(step.level, 1);
for (let t = 4500; t <= 30000; t += 500) {
  step = lib.adaptiveStep(flow, { lossRatio: 0, rttMs: 50, jitterMs: 5, availableBitrateBps: 8000000 }, t);
}
assert.strictEqual(step.level, 3); // chegou ao teto só com rede provada
assert.strictEqual(step.profile.label, '720p');
// Ping subindo rápido (tendência) corta antes de explodir.
step = lib.adaptiveStep(flow, { lossRatio: 0, rttMs: 320, availableBitrateBps: 8000000 }, 30500);
assert.ok(step.level <= 1, 'tendência de ping desce rápido');
assert.ok(step.bitrate <= 700000);
// Crítico volta ao piso na hora, sem esperar anti-oscilação.
flow = lib.createAdaptiveState('auto', 0);
flow.level = 3;
step = lib.adaptiveStep(flow, { lossRatio: 0.25, rttMs: 900 }, 1000);
assert.strictEqual(step.level, 0);
assert.ok(step.bitrate <= 200000);
// Bitrate usa no máximo 70% da banda medida (margem p/ mouse/arquivos).
flow = lib.createAdaptiveState('720p', 0);
flow.level = 3; flow.bitrate = 2000000;
step = lib.adaptiveStep(flow, { availableBitrateBps: 1000000, rttMs: 80 }, 10000);
assert.ok(step.bitrate <= 700000);
// Subida de bitrate limitada a +25% por amostra; descida é imediata.
flow = lib.createAdaptiveState('auto', 0);
step = lib.adaptiveStep(flow, { rttMs: 40, availableBitrateBps: 10000000 }, 500);
assert.ok(step.bitrate <= 350000 * 1.25);
// Uma amostra ruim no meio zera a sequência de recuperação.
flow = lib.createAdaptiveState('auto', 0);
for (let t = 0; t <= 3000; t += 500) {
  lib.adaptiveStep(flow, { lossRatio: 0, rttMs: 50, jitterMs: 5, availableBitrateBps: 8000000 }, t);
}
lib.adaptiveStep(flow, { lossRatio: 0.04, rttMs: 300 }, 3500); // ruim: zera
step = lib.adaptiveStep(flow, { lossRatio: 0, rttMs: 50, jitterMs: 5, availableBitrateBps: 8000000 }, 4000);
assert.strictEqual(step.level, 0);
// 480p fixo nunca passa do teto 480p; 720p fixo desce para 480p na crise.
flow = lib.createAdaptiveState('480p', 0);
for (let t = 0; t <= 60000; t += 500) {
  step = lib.adaptiveStep(flow, { lossRatio: 0, rttMs: 40, jitterMs: 2, availableBitrateBps: 8000000 }, t);
  assert.ok(step.profile.height <= 480);
}
assert.strictEqual(step.level, 1);
flow = lib.createAdaptiveState('720p', 0);
flow.level = 3;
step = lib.adaptiveStep(flow, { availableBitrateBps: 500000, rttMs: 500 }, 10000);
assert.ok(step.bitrate <= 350000);
assert.ok(step.bitrate >= 150000);

// Simulação da fila do uplink (o sintoma: tela aparece, trava, ping
// explode). Com a lógica nova o ping fica estável em uplink fraco e
// a qualidade sobe sozinha em uplink bom.
function simulateQueue(uplinkBps, seconds) {
  const f = lib.createAdaptiveState('auto', 0);
  let queueBits = 0, maxRtt = 0, last = null;
  for (let t = 0; t <= seconds * 1000; t += 500) {
    const rttSample = 40 + (queueBits / uplinkBps) * 1000;
    const d = lib.adaptiveStep(f, { rttMs: rttSample, availableBitrateBps: uplinkBps }, t);
    queueBits = Math.max(0, queueBits + (d.bitrate - uplinkBps) * 0.5);
    maxRtt = Math.max(maxRtt, 40 + (queueBits / uplinkBps) * 1000);
    last = d;
  }
  return { maxRtt, last };
}
let sim = simulateQueue(1000000, 20); // uplink fraco de 1 Mbps
assert.ok(sim.maxRtt < 200, 'ping estável em 1 Mbps: ' + sim.maxRtt);
assert.strictEqual(sim.last.profile.label, '480p');
sim = simulateQueue(500000, 20); // uplink muito fraco
assert.ok(sim.maxRtt < 200, 'ping estável em 500 kbps: ' + sim.maxRtt);
sim = simulateQueue(10000000, 40); // uplink bom: sobe até 720p30
assert.ok(sim.maxRtt < 200);
assert.strictEqual(sim.last.level, 3);
assert.strictEqual(sim.last.profile.fps, 30);

// ---- Minimizar no PC controlado (1.6.4) ----
assert.strictEqual(lib.normalizeMinimizeOnConnect(undefined), true);
assert.strictEqual(lib.normalizeMinimizeOnConnect(true), true);
assert.strictEqual(lib.normalizeMinimizeOnConnect(false), false);
assert.strictEqual(lib.hostWindowPlan(
  { role: 'host', event: 'session-accepted', minimizeOnConnect: true }), 'minimize');
assert.strictEqual(lib.hostWindowPlan(
  { role: 'host', event: 'session-accepted', minimizeOnConnect: false }), 'none');
assert.strictEqual(lib.hostWindowPlan(
  { role: 'viewer', event: 'session-accepted', minimizeOnConnect: true }), 'none');
assert.strictEqual(lib.hostWindowPlan(
  { role: 'host', event: 'session-ended', wasMinimizedByApp: true }), 'restore');
assert.strictEqual(lib.hostWindowPlan(
  { role: 'host', event: 'session-ended', wasMinimizedByApp: false }), 'none');
assert.strictEqual(lib.hostWindowPlan(
  { role: 'viewer', event: 'session-ended', wasMinimizedByApp: true }), 'none');
assert.strictEqual(lib.hostWindowPlan(
  { role: 'host', event: 'option-off', wasMinimizedByApp: true }), 'restore');
assert.strictEqual(lib.hostWindowPlan(
  { role: 'host', event: 'option-on', minimizeOnConnect: true }), 'minimize');
// Limitador de taxa do mouse: 30/s, excedente espera o próximo slot.
const rate = lib.createRateLimiter(33);
assert.strictEqual(rate.allow(1000), true);
assert.strictEqual(rate.allow(1010), false);
assert.ok(rate.waitMs(1010) > 0 && rate.waitMs(1010) <= 33);
assert.strictEqual(rate.allow(1033), true);
rate.reset();
assert.strictEqual(rate.allow(1034), true);

// ---- Mouse rápido: coalescência e descarte de movimento velho ----
const coalescer = lib.createMouseCoalescer();
coalescer.offer(1, 0.1, 0.1);
coalescer.offer(2, 0.2, 0.2);
coalescer.offer(3, 0.3, 0.3);
const taken = coalescer.take();
assert.strictEqual(taken.seq, 3); // só a posição mais recente
assert.strictEqual(coalescer.take(), null); // sem fila de eventos velhos
assert.strictEqual(coalescer.offer(2, 0.9, 0.9), false); // velho não entra
coalescer.offer(4, 0.4, 0.4);
coalescer.barrier(5); // clique confiável invalida movimento anterior
assert.strictEqual(coalescer.take(), null);
assert.strictEqual(coalescer.acceptRemote(4), false); // atrasado pós-clique
assert.strictEqual(coalescer.acceptRemote(6), true);
assert.strictEqual(coalescer.acceptRemote(6), false); // duplicado


// ---- Gerenciador de arquivos: pastas dos dois computadores ----
// Caminhos Windows: normaliza, resolve ".." sem escapar da unidade e
// recusa relativo, curinga, UNC e dispositivo.
assert.strictEqual(lib.normalizeWindowsPath('c:/Users/Luis/Downloads'), 'C:\\Users\\Luis\\Downloads');
assert.strictEqual(lib.normalizeWindowsPath('C:\\Users\\Luis\\..\\Downloads'), 'C:\\Users\\Downloads');
assert.strictEqual(lib.normalizeWindowsPath('C:\\..\\..\\Windows'), 'C:\\Windows');
assert.strictEqual(lib.normalizeWindowsPath('C:'), 'C:\\');
assert.strictEqual(lib.normalizeWindowsPath('Users\\Luis'), null);
assert.strictEqual(lib.normalizeWindowsPath('..\\etc\\passwd'), null);
assert.strictEqual(lib.normalizeWindowsPath('\\\\servidor\\compartilhado'), null);
assert.strictEqual(lib.normalizeWindowsPath('\\\\.\\C:'), null);
assert.strictEqual(lib.normalizeWindowsPath('C:\\Temp\\*.txt'), null);
assert.strictEqual(lib.normalizeWindowsPath('C:\\Temp\\a:b.txt'), null);
assert.strictEqual(lib.normalizeWindowsPath(''), null);
assert.strictEqual(lib.normalizeWindowsPath(null), null);
// Navegação: subir nível até as unidades
assert.strictEqual(lib.parentWindowsPath('C:\\Users\\Luis'), 'C:\\Users');
assert.strictEqual(lib.parentWindowsPath('C:\\Users'), 'C:\\');
assert.strictEqual(lib.parentWindowsPath('C:\\'), null);
assert.strictEqual(lib.isDriveRoot('D:\\'), true);
assert.strictEqual(lib.joinWindowsPath('C:\\Temp', 'arquivo.txt'), 'C:\\Temp\\arquivo.txt');
assert.strictEqual(lib.joinWindowsPath('C:\\', 'arquivo.txt'), 'C:\\arquivo.txt');
assert.strictEqual(lib.joinWindowsPath('C:\\Temp', '../fora.txt'), null);
assert.strictEqual(lib.joinWindowsPath('C:\\Temp', 'sub/arquivo.txt'), null);
assert.ok(lib.joinWindowsPath('C:\\Temp', 'n'.repeat(200) + '.txt').length > 200);
assert.strictEqual(lib.isPathInsideFolder('C:\\Temp', 'C:\\Temp\\a.txt'), true);
assert.strictEqual(lib.isPathInsideFolder('C:\\Temp', 'C:\\Temp2\\a.txt'), false);
assert.strictEqual(lib.isPathInsideFolder('C:\\Temp', 'C:\\Windows\\a.txt'), false);
// Pedido de listagem: unidades, paginação limitada, inválido recusado
assert.deepStrictEqual(lib.validateListRequest({}),
  { path: null, offset: 0, limit: lib.DIR_PAGE_SIZE });
assert.deepStrictEqual(lib.validateListRequest({ path: 'drives', offset: -5, limit: 99999 }),
  { path: null, offset: 0, limit: lib.DIR_PAGE_MAX });
assert.deepStrictEqual(lib.validateListRequest({ path: 'd:/Dados', offset: 200, limit: 50 }),
  { path: 'D:\\Dados', offset: 200, limit: 50 });
assert.strictEqual(lib.validateListRequest({ path: '..\\segredo' }), null);
assert.strictEqual(lib.validateListRequest({ path: '\\\\servidor\\x' }), null);
// Ordenação: pastas primeiro, nome natural (2 antes de 10)
const sorted = lib.sortDirEntries([
  { name: 'arquivo10.txt', type: 'file' },
  { name: 'Pasta B', type: 'dir' },
  { name: 'arquivo2.txt', type: 'file' },
  { name: 'Pasta A', type: 'dir' }
]);
assert.deepStrictEqual(sorted.map(e => e.name),
  ['Pasta A', 'Pasta B', 'arquivo2.txt', 'arquivo10.txt']);
// Paginação de pasta enorme
const many = Array.from({ length: 1000 }, (_, i) => ({ name: 'f' + i, type: 'file' }));
let page = lib.paginateEntries(many, 0, 200);
assert.strictEqual(page.entries.length, 200);
assert.strictEqual(page.total, 1000);
assert.strictEqual(page.hasMore, true);
page = lib.paginateEntries(many, 800, 200);
assert.strictEqual(page.entries.length, 200);
assert.strictEqual(page.hasMore, false);
page = lib.paginateEntries(many, 5000, 200);
assert.strictEqual(page.entries.length, 0);
assert.strictEqual(page.hasMore, false);
// Entrada da listagem: só caminho válido entra no painel
assert.strictEqual(lib.normalizeDirEntry({ name: 'x', path: '..\\x', type: 'file' }), null);
assert.deepStrictEqual(
  lib.normalizeDirEntry({ name: 'a.txt', path: 'C:\\Temp\\a.txt', type: 'file', size: 5, mtime: 9 }),
  { name: 'a.txt', path: 'C:\\Temp\\a.txt', type: 'file', size: 5, mtime: 9 });


// ---- Encerramento sincronizado nos dois PCs ----
// Ligado por padrão: só desliga com false explícito.
assert.strictEqual(lib.normalizeEndBothSides(undefined), true);
assert.strictEqual(lib.normalizeEndBothSides(true), true);
assert.strictEqual(lib.normalizeEndBothSides(false), false);
// Clique local com a opção ligada: avisa, espera confirmação, limpa tudo.
let endPlan = lib.planSessionEnd({ source: 'local', endBothSides: true });
assert.strictEqual(endPlan.notifyPeer, true);
assert.strictEqual(endPlan.awaitAck, true);
assert.strictEqual(endPlan.cleanupLocal, true);
assert.strictEqual(endPlan.cancelTransfers, true);
assert.strictEqual(endPlan.returnHome, true);
assert.ok(endPlan.logMessage.includes('também no outro PC'));
// Opção desligada: fecha só aqui, sem aviso sincronizado.
endPlan = lib.planSessionEnd({ source: 'local', endBothSides: false });
assert.strictEqual(endPlan.notifyPeer, false);
assert.strictEqual(endPlan.awaitAck, false);
assert.strictEqual(endPlan.cleanupLocal, true);
// Aviso do parceiro: confirma e encerra também neste PC.
endPlan = lib.planSessionEnd({ source: 'remote', endBothSides: true });
assert.strictEqual(endPlan.sendAck, true);
assert.strictEqual(endPlan.notifyPeer, false);
assert.ok(endPlan.logMessage.includes('também neste PC'));
// Queda/fechamento do outro lado: limpa localmente do mesmo jeito.
endPlan = lib.planSessionEnd({ source: 'peer-drop' });
assert.strictEqual(endPlan.cleanupLocal, true);
assert.strictEqual(endPlan.cancelTransfers, true);
assert.ok(endPlan.logMessage.includes('caiu'));
// Mensagens do protocolo (inclui o 'disconnect' antigo).
assert.strictEqual(lib.isSessionEndMessage({ type: 'session-end', endId: 'x' }), true);
assert.strictEqual(lib.isSessionEndMessage({ type: 'disconnect' }), true);
assert.strictEqual(lib.isSessionEndMessage({ type: 'chat' }), false);
assert.strictEqual(lib.isSessionEndAck({ type: 'session-end-ack', endId: 'x' }, 'x'), true);
assert.strictEqual(lib.isSessionEndAck({ type: 'session-end-ack', endId: 'y' }, 'x'), false);
// Coordenador idempotente: clique repetido/ack atrasado não reencerra.
const endCoord = lib.createSessionEndCoordinator();
assert.strictEqual(endCoord.beginLocal('e1'), true);
assert.strictEqual(endCoord.beginLocal('e2'), false);
assert.strictEqual(endCoord.acceptAck({ type: 'session-end-ack', endId: 'e2' }), false);
assert.strictEqual(endCoord.acceptAck({ type: 'session-end-ack', endId: 'e1' }), true);
assert.strictEqual(endCoord.finish(), true);
assert.strictEqual(endCoord.finish(), false);
assert.strictEqual(endCoord.beginRemote('e3'), false);
endCoord.reset(); // pronto para a próxima sessão
assert.strictEqual(endCoord.beginRemote('e3'), true);
assert.strictEqual(endCoord.finish(), true);

console.log('Todos os testes passaram.');

// ---- Correção da tela escura (1.6.1) ----
// Corrida accepted x chamada: chamada antes do aceite é guardada, não fechada.
assert.strictEqual(lib.incomingCallDecision(
  { role: null, hasDataConn: true, samePeer: true, connecting: true }), 'queue');
assert.strictEqual(lib.incomingCallDecision(
  { role: 'viewer', hasDataConn: true, samePeer: true, connecting: false }), 'answer');
assert.strictEqual(lib.incomingCallDecision(
  { role: null, hasDataConn: false, samePeer: false, connecting: false }), 'reject');
assert.strictEqual(lib.incomingCallDecision(
  { role: 'viewer', hasDataConn: true, samePeer: false, connecting: false }), 'reject');
assert.strictEqual(lib.incomingCallDecision(
  { role: 'host', hasDataConn: true, samePeer: true, connecting: false }), 'reject');
// Auditoria 1.6.2: sem forçar codec/SDP (funções removidas).
assert.strictEqual(lib.orderVideoCodecs, undefined);
assert.strictEqual(lib.preferCodecsInSdp, undefined);
// 1.6.3: sem config ICE própria — passar `config` substitui o padrão
// inteiro do PeerJS (STUN + TURN/relay + unified-plan). As opções só
// apontam o broker; o relay é o padrão da biblioteca.
assert.strictEqual(lib.ICE_SERVERS, undefined);
assert.strictEqual(lib.PEERJS_OPTIONS.config, undefined);
assert.strictEqual(lib.PEERJS_OPTIONS.iceServers, undefined);
assert.strictEqual(lib.PEERJS_OPTIONS.host, '0.peerjs.com');
assert.strictEqual(lib.PEERJS_OPTIONS.secure, true);
// Conexão por etapas: nada de timeout único de 30s cobrindo o aceite
// de 60s do host (era o "sem resposta do parceiro" com o pedido vivo).
const ch1 = lib.connectStagePlan('channel', 'session', 1);
assert.strictEqual(ch1.retry, true);
const ch2 = lib.connectStagePlan('channel', 'session', 2);
assert.strictEqual(ch2.retry, false);
assert.ok(ch2.timeoutMs >= 45000);
assert.ok(/ICE\/relay/.test(ch2.message));
assert.ok(lib.connectStagePlan('challenge', 'session', 1).timeoutMs >= 15000);
const consentPlan = lib.connectStagePlan('consent', 'session', 1);
assert.ok(consentPlan.timeoutMs > 60000,
  'visualizador espera mais que os 60s de aceite do host');
assert.ok(/aceitou|aceite/.test(consentPlan.message));
assert.ok(lib.connectStagePlan('consent', 'unattended', 1).timeoutMs >= 30000);
// Mensagens de cada etapa são distintas (nada de genérico único).
const stageMessages = [ch2.message,
  lib.connectStagePlan('challenge', 'session', 1).message,
  consentPlan.message];
assert.strictEqual(new Set(stageMessages).size, 3);
assert.ok(stageMessages.every(m => !/Sem resposta do parceiro/.test(m)));
// Código a partir do peer ID (log do host).
assert.strictEqual(lib.codeFromPeerId(lib.peerIdForCode('123456789')), '123456789');
assert.strictEqual(lib.codeFromPeerId('outra-coisa'), null);
assert.strictEqual(lib.codeFromPeerId(null), null);
// Sender: sem encodings não aplica (falha no Electron 22); com
// encodings, o teto baixo entra ANTES dos primeiros frames para o
// encoder livre não encher a fila do uplink (ping explodindo, 1.6.4).
const prof720 = lib.ADAPTIVE_LADDER[3];
assert.strictEqual(lib.senderQualityPlan(
  { connected: false, framesEncoded: 0, profile: prof720 }), null);
assert.strictEqual(lib.senderQualityPlan(
  { connected: true, framesEncoded: 0, profile: prof720 }), null);
const earlyPlan = lib.senderQualityPlan({
  connected: false, framesEncoded: 0, encodingsReady: true,
  profile: lib.ADAPTIVE_LADDER[0], sourceWidth: 1280, sourceHeight: 720
});
assert.strictEqual(earlyPlan.maxBitrate, 350000);
assert.strictEqual(earlyPlan.maxFramerate, 15);
assert.strictEqual(earlyPlan.degradationPreference, 'maintain-framerate');
assert.deepStrictEqual(lib.senderQualityPlan({
  connected: true, framesEncoded: 50, profile: prof720,
  bitrate: 2000000, sourceWidth: 1280, sourceHeight: 720
}), { maxBitrate: 2000000, maxFramerate: 30, scaleResolutionDownBy: 1,
     degradationPreference: 'maintain-framerate' });
assert.strictEqual(lib.senderQualityPlan({
  connected: true, framesEncoded: 50,
  profile: lib.ADAPTIVE_LADDER[1], sourceWidth: 1280, sourceHeight: 720
}).scaleResolutionDownBy, 1.5);
// Mouse com fallback: sem imagem, usa o tamanho do monitor remoto.
const fallbackPoint = lib.pointForVideo(640, 360,
  { left: 0, top: 0, width: 1280, height: 720 }, 0, 0,
  { width: 1920, height: 1080 });
assert.ok(fallbackPoint && Math.abs(fallbackPoint.x - 0.5) < 0.01);
assert.strictEqual(lib.pointForVideo(640, 360,
  { left: 0, top: 0, width: 1280, height: 720 }, 0, 0, null), null);
// Vigia de mídia: sem frames pede recuperação, com limite.
assert.strictEqual(lib.mediaWatchdogDecision(
  { elapsedMs: 1000, framesDecoded: 0, videoWidth: 0, retries: 0 }), 'wait');
assert.strictEqual(lib.mediaWatchdogDecision(
  { elapsedMs: 7000, framesDecoded: 0, videoWidth: 0, retries: 0 }), 'restart');
assert.strictEqual(lib.mediaWatchdogDecision(
  { elapsedMs: 7000, framesDecoded: 0, videoWidth: 0, retries: 2 }), 'give-up');
assert.strictEqual(lib.mediaWatchdogDecision(
  { elapsedMs: 7000, framesDecoded: 120, videoWidth: 1280, retries: 0 }), 'ok');
// UI honesta: só "live" com dados abertos E mídia fluindo.
assert.strictEqual(lib.sessionUiState({ hasSession: false }), 'idle');
assert.strictEqual(lib.sessionUiState(
  { hasSession: true, dataOpen: true, mediaFlowing: false }), 'connecting');
assert.strictEqual(lib.sessionUiState(
  { hasSession: true, dataOpen: true, mediaFlowing: true }), 'live');
assert.strictEqual(lib.sessionUiState(
  { hasSession: true, dataOpen: true, mediaFlowing: false, mediaFailed: true }),
  'media-failed');
// Sem frames e sem fallback, normalizePoint continua nulo.
assert.strictEqual(lib.normalizePoint(100, 100,
  { left: 0, top: 0, width: 1280, height: 720 }, 0, 0), null);
