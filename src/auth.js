// Autenticação do acesso automático (processo principal + testes Node).
// A senha definida pelo dono é guardada SOMENTE como hash scrypt com salt.
// Recurso DESLIGADO por padrão e sem nenhuma senha de fábrica.
'use strict';
const crypto = require('crypto');

function defaultConfig() {
  return {
    unattendedEnabled: false,
    unattendedSalt: null,
    unattendedHash: null,
    connectionLog: []
  };
}

function hashUnattendedPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 });
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}

function setUnattendedPassword(config, password) {
  if (!password || String(password).length < 8) {
    throw new Error('A senha de acesso automático precisa de pelo menos 8 caracteres.');
  }
  const { salt, hash } = hashUnattendedPassword(password);
  config.unattendedSalt = salt;
  config.unattendedHash = hash;
  return config;
}

function verifyUnattendedPassword(config, password) {
  if (!config || !config.unattendedEnabled) return false;
  if (!config.unattendedSalt || !config.unattendedHash || !password) return false;
  const { hash } = hashUnattendedPassword(password, config.unattendedSalt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(config.unattendedHash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Limite de tentativas com espera progressiva: 5s, 15s, 45s, 120s, 300s...
class AttemptLimiter {
  constructor(nowFn) {
    this.now = nowFn || (() => Date.now());
    this.failures = 0;
    this.lockedUntil = 0;
  }
  check() {
    const remaining = this.lockedUntil - this.now();
    return remaining > 0 ? { allowed: false, retryAfterMs: remaining } : { allowed: true, retryAfterMs: 0 };
  }
  registerFailure() {
    this.failures += 1;
    const waits = [0, 0, 5000, 15000, 45000, 120000, 300000];
    const wait = waits[Math.min(this.failures, waits.length - 1)] || 300000;
    if (wait > 0) this.lockedUntil = this.now() + wait;
    return { failures: this.failures, retryAfterMs: wait };
  }
  registerSuccess() {
    this.failures = 0;
    this.lockedUntil = 0;
  }
}

module.exports = {
  defaultConfig,
  hashUnattendedPassword,
  setUnattendedPassword,
  verifyUnattendedPassword,
  AttemptLimiter
};
