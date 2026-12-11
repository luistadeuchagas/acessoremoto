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

  return {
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
