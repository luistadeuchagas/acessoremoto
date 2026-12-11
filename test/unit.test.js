// Testes unitários: código, senhas (sessão e acesso automático),
// limite de tentativas e normalização de coordenadas.
'use strict';
const assert = require('assert');
const lib = require('../src/lib');
const auth = require('../src/auth');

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

// Limite de tentativas com espera progressiva (relógio falso)
let now = 1000000;
const limiter = new auth.AttemptLimiter(() => now);
assert.strictEqual(limiter.check().allowed, true);
limiter.registerFailure();
limiter.registerFailure();
const third = limiter.registerFailure();
assert.ok(third.retryAfterMs >= 5000);
assert.strictEqual(limiter.check().allowed, false);
now += third.retryAfterMs + 1;
assert.strictEqual(limiter.check().allowed, true);
limiter.registerSuccess();
assert.strictEqual(limiter.failures, 0);

// Coordenadas: centro do vídeo 16:9 dentro de área 4:3 (faixas pretas)
const rect = { left: 0, top: 0, width: 800, height: 600 };
const center = lib.normalizePoint(400, 300, rect, 1920, 1080);
assert.ok(Math.abs(center.x - 0.5) < 0.001 && Math.abs(center.y - 0.5) < 0.001);
assert.strictEqual(lib.normalizePoint(400, 10, rect, 1920, 1080), null); // faixa preta
const px = lib.denormalizePoint({ x: 0.5, y: 0.5 }, { x: 1920, y: 0, width: 1920, height: 1080 }, 1.25);
assert.deepStrictEqual(px, { x: Math.round(2880 * 1.25), y: Math.round(540 * 1.25) });

console.log('Todos os testes unitários passaram.');
