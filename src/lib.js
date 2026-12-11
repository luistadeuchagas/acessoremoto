// Utilidades compartilhadas (renderer + testes Node). Sem segredos fixos.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.RemoteLib = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function randomDigit(rng) { return Math.floor((rng || Math.random)() * 10); }

  // Código permanente da instalação: 9 dígitos, primeiro diferente de zero.
  function generateCode(rng) {
    var digits = String(1 + Math.floor((rng || Math.random)() * 9));
    for (var i = 0; i < 8; i++) digits += String(randomDigit(rng));
    return digits;
  }

  function formatCode(code) {
    var d = String(code || '').replace(/\D/g, '');
    return d.replace(/(\d{3})(?=\d)/g, '$1 ').trim();
  }

  function normalizeCode(code) { return String(code || '').replace(/\D/g, ''); }
  function isValidCode(code) { return /^[1-9]\d{8}$/.test(normalizeCode(code)); }
  function peerIdForCode(code) { return 'acesso-remoto-on-' + normalizeCode(code); }

  // Senha de sessão temporária (exibida ao dono, renovável).
  function generateSessionPassword(rng) {
    var alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
    var out = '';
    for (var i = 0; i < 8; i++) out += alphabet[Math.floor((rng || Math.random)() * alphabet.length)];
    return out;
  }

  function randomNonce(rng) {
    var out = '';
    for (var i = 0; i < 32; i++) out += '0123456789abcdef'[Math.floor((rng || Math.random)() * 16)];
    return out;
  }

  // SHA-256 (ASCII/UTF-8) — usado só no desafio da senha de sessão:
  // o visualizador envia sha256(nonce + ':' + senha); a senha não trafega.
  function sha256(ascii) {
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var mathPow = Math.pow, maxWord = mathPow(2, 32), result = '';
    var words = [], asciiBitLength = ascii.length * 8;
    var hash = sha256.h = sha256.h || [], k = sha256.k = sha256.k || [];
    var primeCounter = k.length, isComposite = {};
    for (var candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (var i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    ascii += '\x80';
    while (ascii.length % 64 - 56) ascii += '\x00';
    for (i = 0; i < ascii.length; i++) {
      var j = ascii.charCodeAt(i);
      if (j >> 8) { /* entrada deve ser convertida antes (utf8) */ }
      words[i >> 2] |= j << ((3 - i) % 4) * 8;
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16), oldHash = hash;
      hash = hash.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2];
        var a = hash[0], e = hash[4];
        var temp1 = hash[7]
          + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25))
          + ((e & hash[5]) ^ ((~e) & hash[6]))
          + k[i]
          + (w[i] = (i < 16) ? w[i] : (
              w[i - 16]
              + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3))
              + w[i - 7]
              + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))
            ) | 0);
        var temp2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22))
          + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += (b < 16 ? '0' : '') + b.toString(16);
      }
    }
    return result;
  }

  function utf8(str) { return unescape(encodeURIComponent(String(str))); }
  function sessionProof(nonce, password) { return sha256(utf8(String(nonce) + ':' + String(password))); }

  function timingSafeEqualStr(a, b) {
    a = String(a); b = String(b);
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  // Coordenadas do clique no elemento de vídeo -> 0..1 na tela do host,
  // descontando as faixas pretas do object-fit: contain.
  function normalizePoint(clientX, clientY, rect, videoWidth, videoHeight) {
    if (!rect || !rect.width || !rect.height || !videoWidth || !videoHeight) return null;
    var scale = Math.min(rect.width / videoWidth, rect.height / videoHeight);
    var contentW = videoWidth * scale, contentH = videoHeight * scale;
    var offsetX = rect.left + (rect.width - contentW) / 2;
    var offsetY = rect.top + (rect.height - contentH) / 2;
    var nx = (clientX - offsetX) / contentW;
    var ny = (clientY - offsetY) / contentH;
    if (nx < 0 || nx > 1 || ny < 0 || ny > 1) return null;
    return { x: nx, y: ny };
  }

  // 0..1 -> pixels no monitor do host (bounds em DIP + escala/DPI).
  function denormalizePoint(point, bounds, scaleFactor) {
    var scale = scaleFactor || 1;
    return {
      x: Math.round((bounds.x + point.x * bounds.width) * scale),
      y: Math.round((bounds.y + point.y * bounds.height) * scale)
    };
  }

  // ---- Transferência de arquivos (até 1 GB por arquivo) ----
  var MAX_FILE_BYTES = 1024 * 1024 * 1024; // 1 GB
  var FILE_CHUNK_BYTES = 64 * 1024;

  function isFileSizeAllowed(size) {
    var n = Number(size);
    return isFinite(n) && n >= 0 && n <= MAX_FILE_BYTES;
  }

  function formatBytes(bytes) {
    var n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    var units = ['KB', 'MB', 'GB'];
    var value = n;
    for (var i = 0; i < units.length; i++) {
      value /= 1024;
      if (value < 1024 || i === units.length - 1) {
        return (value >= 100 ? value.toFixed(0) : value.toFixed(1)).replace('.', ',') + ' ' + units[i];
      }
    }
    return n + ' B';
  }

  // Plano de fatiamento sem carregar o arquivo inteiro na memória.
  function chunkPlan(size, chunkBytes) {
    var total = Math.max(0, Number(size) || 0);
    var chunk = Math.max(1, Number(chunkBytes) || FILE_CHUNK_BYTES);
    var count = total === 0 ? 0 : Math.ceil(total / chunk);
    return {
      chunkBytes: chunk,
      count: count,
      lastChunkBytes: count === 0 ? 0 : total - (count - 1) * chunk
    };
  }

  function chunkRange(size, index, chunkBytes) {
    var chunk = Math.max(1, Number(chunkBytes) || FILE_CHUNK_BYTES);
    var start = index * chunk;
    var end = Math.min(Number(size) || 0, start + chunk);
    return { start: start, end: end, length: Math.max(0, end - start) };
  }

  // Progresso, velocidade média e tempo restante estimado.
  function transferProgress(doneBytes, totalBytes, startedAtMs, nowMs) {
    var done = Math.max(0, Number(doneBytes) || 0);
    var total = Math.max(0, Number(totalBytes) || 0);
    var elapsedSec = Math.max(0.001, ((Number(nowMs) || 0) - (Number(startedAtMs) || 0)) / 1000);
    var speedBps = done / elapsedSec;
    var remaining = Math.max(0, total - done);
    return {
      percent: total === 0 ? 100 : Math.min(100, Math.floor(done / total * 100)),
      speedBps: speedBps,
      etaSec: remaining === 0 ? 0 : (speedBps > 0 ? remaining / speedBps : null)
    };
  }

  function formatEta(etaSec) {
    if (etaSec === null || etaSec === undefined || !isFinite(etaSec)) return '—';
    var s = Math.ceil(etaSec);
    if (s < 60) return s + 's';
    var m = Math.floor(s / 60);
    if (m < 60) return m + 'min ' + (s % 60) + 's';
    return Math.floor(m / 60) + 'h ' + (m % 60) + 'min';
  }

  // Nome seguro para salvar (sem caminho, sem caracteres inválidos no Windows).
  function sanitizeFileName(name) {
    var base = String(name || 'arquivo').split(/[\\/]/).pop()
      .replace(/[<>:"|?*\u0000-\u001f]/g, '_').trim();
    if (!base || base === '.' || base === '..') base = 'arquivo';
    return base.slice(0, 180);
  }

  // ---- Favoritos (nome + código; senha só se o usuário marcar salvar) ----
  function normalizeFavorite(item) {
    if (!item || !isValidCode(item.code)) return null;
    var mode = item.mode === 'unattended' ? 'unattended' : 'session';
    var fav = {
      id: String(item.id || normalizeCode(item.code)),
      name: String(item.name || '').trim().slice(0, 60),
      code: normalizeCode(item.code),
      mode: mode
    };
    // Senha somente quando o usuário pediu para salvar (savePassword).
    if (item.savePassword && item.password) {
      fav.savePassword = true;
      fav.password = String(item.password);
    }
    return fav;
  }

  function upsertFavorite(list, item) {
    var fav = normalizeFavorite(item);
    if (!fav) return (list || []).slice();
    var rest = (list || []).map(normalizeFavorite).filter(Boolean)
      .filter(function (f) { return f.id !== fav.id && f.code !== fav.code; });
    return [fav].concat(rest).slice(0, 24);
  }

  function removeFavorite(list, id) {
    return (list || []).map(normalizeFavorite).filter(Boolean)
      .filter(function (f) { return f.id !== String(id); });
  }

  // O que acontece ao clicar num favorito: conectar direto (com senha
  // salva) ou pedir a senha num modal rápido.
  function favoriteConnectPlan(item) {
    var fav = normalizeFavorite(item);
    if (!fav) return { action: 'invalid' };
    if (fav.savePassword && fav.password) {
      return { action: 'connect', code: fav.code, mode: fav.mode, password: fav.password };
    }
    return { action: 'ask-password', code: fav.code, mode: fav.mode };
  }


  // Nome que não sobrescreve existente: "arquivo.pdf" -> "arquivo (1).pdf"
  function uniqueFileName(name, exists) {
    var clean = sanitizeFileName(name);
    if (!exists(clean)) return clean;
    var dot = clean.lastIndexOf('.');
    var base = dot > 0 ? clean.slice(0, dot) : clean;
    var ext = dot > 0 ? clean.slice(dot) : '';
    for (var i = 1; i < 10000; i++) {
      var candidate = base + ' (' + i + ')' + ext;
      if (!exists(candidate)) return candidate;
    }
    return base + ' (' + Date.now() + ')' + ext;
  }


  // ---- Qualidade de vídeo e controle de fluxo adaptativo ----
  // Tetos pedidos: 480p (854x480, ~1 Mbps) e 720p (1280x720, ~2,2 Mbps),
  // 30 fps alvo caindo para 20-24 fps em rede ruim para manter a fluidez.
  var QUALITY_PROFILES = {
    '480p': { width: 854, height: 480, fps: 30, maxBitrate: 1200000, targetBitrate: 1000000 },
    '720p': { width: 1280, height: 720, fps: 30, maxBitrate: 2500000, targetBitrate: 2200000 }
  };
  // Escada adaptativa (do mais leve ao mais pesado). O Automático sobe e
  // desce por ela; 480p/720p fixos usam a mesma escada até o seu teto.
  var ADAPTIVE_LADDER = [
    { label: '480p', width: 854, height: 480, fps: 20, maxBitrate: 600000 },
    { label: '480p', width: 854, height: 480, fps: 30, maxBitrate: 1200000 },
    { label: '720p', width: 1280, height: 720, fps: 24, maxBitrate: 1600000 },
    { label: '720p', width: 1280, height: 720, fps: 30, maxBitrate: 2500000 }
  ];

  function normalizeQuality(value) {
    if (value === '480p' || value === '720p' || value === 'auto') return value;
    // Migração das opções antigas (1.3.0 e anteriores).
    if (value === 'fast') return '480p';
    if (value === 'balanced' || value === 'high') return '720p';
    return 'auto';
  }

  function qualityCapLevel(mode) {
    return normalizeQuality(mode) === '480p' ? 1 : ADAPTIVE_LADDER.length - 1;
  }

  function createAdaptiveState(mode) {
    var cap = qualityCapLevel(mode);
    return {
      mode: normalizeQuality(mode),
      // Começa no teto do modo e desce rápido se a rede não aguentar;
      // subir de volta é gradual (histerese abaixo).
      level: cap,
      goodStreak: 0,
      lastChangeAt: 0,
      lastSampleAt: 0
    };
  }

  // Um passo do controle de fluxo. sample (tudo opcional, medido de
  // verdade via getStats): { lossRatio 0..1, rttMs, jitterMs,
  // availableBitrateBps, droppedRatio 0..1, qualityLimitedByBandwidth }
  function adaptiveStep(state, sample, nowMs) {
    var now = Number(nowMs) || 0;
    var cap = qualityCapLevel(state.mode);
    if (state.level > cap) state.level = cap;
    if (state.level < 0) state.level = 0;
    var current = ADAPTIVE_LADDER[state.level];
    var s = sample || {};
    var loss = Number(s.lossRatio) || 0;
    var rtt = Number(s.rttMs) || 0;
    var jitter = Number(s.jitterMs) || 0;
    var dropped = Number(s.droppedRatio) || 0;
    var available = Number(s.availableBitrateBps) || 0;

    var severe = loss > 0.12 || rtt > 600 || dropped > 0.25 ||
      (available > 0 && available < current.maxBitrate * 0.45);
    var bad = severe || loss > 0.05 || rtt > 350 || jitter > 60 ||
      dropped > 0.10 || !!s.qualityLimitedByBandwidth ||
      (available > 0 && available < current.maxBitrate * 0.8);
    var next = ADAPTIVE_LADDER[Math.min(cap, state.level + 1)];
    var good = !bad && loss < 0.01 && rtt > 0 && rtt < 180 && jitter < 25 &&
      dropped < 0.02 &&
      (available === 0 || available > next.maxBitrate * 1.25);

    var changed = false, reason = 'mantém';
    if (bad && state.level > 0 && now - state.lastChangeAt >= 1500) {
      // Desce rápido (2 degraus se estiver muito ruim) antes de travar.
      state.level = Math.max(0, state.level - (severe ? 2 : 1));
      state.goodStreak = 0;
      state.lastChangeAt = now;
      changed = true;
      reason = severe ? 'rede muito ruim: reduz rápido' : 'rede oscilando: reduz qualidade';
    } else if (good && state.level < cap) {
      state.goodStreak += 1;
      // Histerese: só sobe com rede boa sustentada e tempo desde a
      // última troca, um degrau por vez — sem ficar oscilando.
      if (state.goodStreak >= 5 && now - state.lastChangeAt >= 8000) {
        state.level += 1;
        state.goodStreak = 0;
        state.lastChangeAt = now;
        changed = true;
        reason = 'rede boa sustentada: sobe um degrau';
      }
    } else if (!good) {
      state.goodStreak = 0;
    }
    state.lastSampleAt = now;
    var profile = ADAPTIVE_LADDER[state.level];
    // Bitrate efetivo acompanha a banda disponível sem passar do teto
    // do degrau nem cair abaixo de um piso que ainda mantém o vídeo.
    var bitrate = profile.maxBitrate;
    if (available > 0) {
      bitrate = Math.round(Math.min(profile.maxBitrate,
        Math.max(300000, available * 0.85)));
    }
    return {
      level: state.level, profile: profile, bitrate: bitrate,
      changed: changed, reason: reason
    };
  }

  // Quanto reduzir a captura para caber no teto do perfil (nunca amplia).
  function scaleResolutionDownBy(sourceWidth, sourceHeight, profile) {
    if (!sourceWidth || !sourceHeight || !profile) return 1;
    var scale = Math.max(sourceWidth / profile.width, sourceHeight / profile.height);
    return Math.max(1, Math.round(scale * 100) / 100);
  }

  // ---- Mouse rápido: coalescência e descarte de movimento velho ----
  // Só a posição mais recente importa; movimento com sequência menor ou
  // igual à última aplicada (ou à de um clique) é velho e é descartado.
  function createMouseCoalescer() {
    var pending = null;
    var lastSeq = 0;
    return {
      offer: function (seq, x, y) {
        if (seq <= lastSeq) return false;
        pending = { seq: seq, x: x, y: y }; // substitui: sem fila de velhos
        return true;
      },
      take: function () {
        var item = pending;
        pending = null;
        if (item) lastSeq = Math.max(lastSeq, item.seq);
        return item;
      },
      // Clique/roda/tecla confiável: invalida movimentos anteriores.
      barrier: function (seq) {
        if (seq > lastSeq) lastSeq = seq;
        if (pending && pending.seq <= seq) pending = null;
      },
      acceptRemote: function (seq) {
        if (seq <= lastSeq) return false;
        lastSeq = seq;
        return true;
      },
      lastSeq: function () { return lastSeq; },
      hasPending: function () { return !!pending; }
    };
  }


  return {
    QUALITY_PROFILES: QUALITY_PROFILES,
    ADAPTIVE_LADDER: ADAPTIVE_LADDER,
    normalizeQuality: normalizeQuality,
    qualityCapLevel: qualityCapLevel,
    createAdaptiveState: createAdaptiveState,
    adaptiveStep: adaptiveStep,
    scaleResolutionDownBy: scaleResolutionDownBy,
    createMouseCoalescer: createMouseCoalescer,
    uniqueFileName: uniqueFileName,
    normalizeFavorite: normalizeFavorite,
    upsertFavorite: upsertFavorite,
    removeFavorite: removeFavorite,
    favoriteConnectPlan: favoriteConnectPlan,
    MAX_FILE_BYTES: MAX_FILE_BYTES,
    FILE_CHUNK_BYTES: FILE_CHUNK_BYTES,
    isFileSizeAllowed: isFileSizeAllowed,
    formatBytes: formatBytes,
    chunkPlan: chunkPlan,
    chunkRange: chunkRange,
    transferProgress: transferProgress,
    formatEta: formatEta,
    sanitizeFileName: sanitizeFileName,
    generateCode: generateCode,
    formatCode: formatCode,
    normalizeCode: normalizeCode,
    isValidCode: isValidCode,
    peerIdForCode: peerIdForCode,
    generateSessionPassword: generateSessionPassword,
    randomNonce: randomNonce,
    sha256: function (s) { return sha256(utf8(s)); },
    sessionProof: sessionProof,
    timingSafeEqualStr: timingSafeEqualStr,
    normalizePoint: normalizePoint,
    denormalizePoint: denormalizePoint
  };
});
