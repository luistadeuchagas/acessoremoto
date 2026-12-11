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

console.log('Todos os testes unitários passaram.');
