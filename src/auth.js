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
    connectionLog: [],
    transferLog: [], // [{at,name,size,direction,remoteCode,status}]
    // Dados de conexão do usuário (criptografados em repouso pelo main):
    identity: null,      // {code, sessionPassword}
    settings: null,      // permissões/qualidade
    favorites: [],       // [{id,name,code,mode,password?}] password só se o usuário marcar salvar
    recents: []          // [{code, at}]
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

function hasUnattendedPassword(config) {
  return !!(config && config.unattendedSalt && config.unattendedHash);
}

function verifyUnattendedPassword(config, password) {
  if (!config || !config.unattendedEnabled) return false;
  if (!hasUnattendedPassword(config) || !password) return false;
  const { hash } = hashUnattendedPassword(password, config.unattendedSalt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(config.unattendedHash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Limite de tentativas pensado para NÃO bloquear o dono legítimo:
// - conta 1 tentativa por PEDIDO de conexão (attemptId): reenvios do mesmo
//   handshake, reconexões automáticas e cliques repetidos do mesmo pedido
//   não contam de novo;
// - contador separado por código de quem pede (+ um teto global mais alto
//   contra força bruta trocando de código);
// - falhas antigas expiram (janela deslizante): erro de digitação de ontem
//   não soma com o de hoje;
// - sucesso zera o contador na hora;
// - só bloqueia depois de `maxAttempts` senhas erradas na janela, com
//   espera progressiva (30s, 60s, 120s, até 5min).
class AttemptLimiter {
  constructor(options) {
    const opts = typeof options === 'function' ? { now: options } : (options || {});
    this.now = opts.now || (() => Date.now());
    this.maxAttempts = opts.maxAttempts || 5;
    this.windowMs = opts.windowMs || 15 * 60 * 1000;
    this.buckets = new Map(); // key -> {failures:[ts], lockedUntil, seen:Map attemptId->ts}
  }

  _bucket(key) {
    const k = String(key || 'global');
    if (!this.buckets.has(k)) {
      this.buckets.set(k, { failures: [], lockedUntil: 0, seen: new Map() });
    }
    return this.buckets.get(k);
  }

  _prune(bucket) {
    const cutoff = this.now() - this.windowMs;
    bucket.failures = bucket.failures.filter(ts => ts > cutoff);
    for (const [id, ts] of bucket.seen) {
      if (ts <= cutoff) bucket.seen.delete(id);
    }
    if (bucket.lockedUntil && bucket.lockedUntil <= this.now() &&
        bucket.failures.length < this.maxAttempts) {
      bucket.lockedUntil = 0;
    }
  }

  _info(bucket, duplicate) {
    const failures = bucket.failures.length;
    const remaining = Math.max(0, bucket.lockedUntil - this.now());
    return {
      allowed: remaining <= 0,
      failures,
      maxAttempts: this.maxAttempts,
      attemptsLeft: Math.max(0, this.maxAttempts - failures),
      retryAfterMs: remaining,
      duplicate: !!duplicate
    };
  }

  check(key) {
    const bucket = this._bucket(key);
    this._prune(bucket);
    return this._info(bucket, false);
  }

  // Registra UMA falha por attemptId. Reenvio do mesmo pedido retorna
  // duplicate:true sem contar de novo.
  registerFailure(key, attemptId) {
    const bucket = this._bucket(key);
    this._prune(bucket);
    const id = attemptId ? String(attemptId) : null;
    if (id && bucket.seen.has(id)) return this._info(bucket, true);
    if (id) bucket.seen.set(id, this.now());
    bucket.failures.push(this.now());
    const excess = bucket.failures.length - this.maxAttempts;
    if (excess >= 0) {
      const waits = [30000, 60000, 120000, 300000];
      const wait = waits[Math.min(excess, waits.length - 1)];
      bucket.lockedUntil = this.now() + wait;
    }
    return this._info(bucket, false);
  }

  registerSuccess(key) {
    const bucket = this._bucket(key);
    bucket.failures = [];
    bucket.lockedUntil = 0;
    // Mantém os attemptIds vistos: reenvio do handshake que deu certo
    // continua não contando como tentativa nova.
    return this._info(bucket, false);
  }

  // Compatibilidade com a API antiga (testes/uso simples sem chave).
  get failures() {
    const bucket = this._bucket('global');
    this._prune(bucket);
    return bucket.failures.length;
  }
}

module.exports = {
  defaultConfig,
  hashUnattendedPassword,
  setUnattendedPassword,
  hasUnattendedPassword,
  verifyUnattendedPassword,
  AttemptLimiter
};
