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


  // ---- PeerJS: usar o padrão da biblioteca, sem sobrescrever ----
  // 1.6.3: NÃO passar `config`/`iceServers` próprios. Passar config
  // substitui o padrão inteiro do PeerJS (STUN + TURN públicos +
  // sdpSemantics unified-plan). A config manual da 1.6.2 tinha o TURN
  // no formato certo, mas qualquer divergência futura derrubaria o
  // relay em silêncio; o padrão da biblioteca é o caminho provado.
  var PEERJS_OPTIONS = {
    host: '0.peerjs.com',
    port: 443,
    path: '/',
    secure: true
    // sem `config`: vale o defaultConfig do PeerJS (com TURN/relay)
  };

  function codeFromPeerId(peerId) {
    var m = /^acesso-remoto-on-([1-9]\d{8})$/.exec(String(peerId || ''));
    return m ? m[1] : null;
  }

  // ---- Conexão por etapas (correção do "sem resposta do parceiro") ----
  // Antes havia UM timeout de 30s cobrindo tudo até o aceite, mas o
  // host dá 60s para o dono aceitar: canal lento (relay/TURN) +
  // aceite normal estourava os 30s, o visualizador fechava a conexão
  // e mostrava um genérico "sem resposta". Agora cada etapa tem o
  // seu prazo, a sua mensagem e registro na Atividade; se o canal de
  // dados não abrir na 1ª tentativa, tenta uma 2ª (ICE novo) antes
  // de desistir — ainda sem senha enviada, sem contar tentativa.
  function connectStagePlan(stage, mode, attempt) {
    var n = attempt || 1;
    if (stage === 'channel') {
      return n < 2
        ? { timeoutMs: 20000, retry: true,
            status: 'Abrindo o canal com o parceiro (tentativa 1 de 2)…' }
        : { timeoutMs: 45000, retry: false,
            status: 'Abrindo o canal com o parceiro (tentativa 2 de 2)…',
            message: 'O canal de dados com o parceiro não abriu (ICE/relay ' +
              'não fechou). Confira se o app está aberto lá, se os dois ' +
              'PCs têm internet e tente de novo; em rede muito fechada, ' +
              'teste com os dois na mesma rede.' };
    }
    if (stage === 'challenge') {
      return { timeoutMs: 15000, retry: false,
        status: 'Canal aberto. Aguardando a resposta do parceiro…',
        message: 'O canal abriu, mas o parceiro não respondeu ao pedido ' +
          'de acesso. Peça para fechar e reabrir o app lá e tente de novo.' };
    }
    if (mode === 'unattended') {
      return { timeoutMs: 30000, retry: false,
        status: 'Conferindo a senha de acesso automático…',
        message: 'O parceiro não confirmou o acesso automático a tempo. ' +
          'Confira se o acesso automático está ligado lá e tente de novo.' };
    }
    // 'consent': host aguarda o aceite por 60s; o visualizador espera
    // mais que isso (aceite + captura da tela) antes de desistir.
    return { timeoutMs: 75000, retry: false,
      status: 'Senha conferida. Aguardando o parceiro aceitar na tela dele…',
      message: 'O parceiro não aceitou o acesso a tempo (o pedido expira ' +
        'em 60 segundos na tela dele). Tente de novo e aceite lá.' };
  }

  // Plano de parâmetros do sender. 1.6.2 só aplicava depois de
  // conectado + frames; na 1.6.3 a tela apareceu mas travou com o ping
  // explodindo: sem teto nos primeiros segundos, o encoder livre em
  // 720p30 enche a fila do uplink/relay e a navegação morre. Agora o
  // teto baixo entra assim que os encodings existem (encodingsReady,
  // conferido no sender real) — setParameters com encodings vazios
  // continua proibido (falha no Electron 22). degradationPreference
  // 'maintain-framerate': na dúvida, fluidez antes de resolução.
  function senderQualityPlan(ctx) {
    var c = ctx || {};
    if (!c.profile) return null;
    var flowing = c.connected && c.framesEncoded > 0;
    if (!flowing && !c.encodingsReady) return null;
    return {
      maxBitrate: c.bitrate || c.profile.maxBitrate,
      maxFramerate: c.profile.fps,
      scaleResolutionDownBy: scaleResolutionDownBy(
        c.sourceWidth, c.sourceHeight, c.profile),
      degradationPreference: 'maintain-framerate'
    };
  }

  // Ponto do mouse mesmo sem imagem: se o vídeo ainda não tem
  // dimensões (tela preta), usa o tamanho do monitor remoto informado
  // no aceite, para o controle não morrer junto com o vídeo.
  function pointForVideo(clientX, clientY, rect, videoWidth, videoHeight, fallback) {
    var w = videoWidth || (fallback && fallback.width) || 0;
    var h = videoHeight || (fallback && fallback.height) || 0;
    if (!w || !h) return null;
    return normalizePoint(clientX, clientY, rect, w, h);
  }

  // ---- Qualidade de vídeo e controle de fluxo adaptativo ----
  // 1.6.4 (tela aparecia, travava e o ping explodia): a sessão NÃO
  // começa mais no teto. Começa no degrau mais leve (480p, poucos fps,
  // bitrate conservador) e só sobe com ping/perda bons sustentados.
  // Tetos também menores: o relay e o canal de dados/mouse/arquivos
  // dividem o mesmo uplink do PC controlado.
  var QUALITY_PROFILES = {
    '480p': { width: 854, height: 480, fps: 24, maxBitrate: 900000, targetBitrate: 700000 },
    '720p': { width: 1280, height: 720, fps: 30, maxBitrate: 2000000, targetBitrate: 1600000 }
  };
  // Escada adaptativa (do mais leve ao mais pesado). O Automático sobe e
  // desce por ela; 480p/720p fixos usam a mesma escada até o seu teto.
  var ADAPTIVE_LADDER = [
    { label: '480p', width: 854, height: 480, fps: 15, maxBitrate: 350000 },
    { label: '480p', width: 854, height: 480, fps: 24, maxBitrate: 700000 },
    { label: '720p', width: 1280, height: 720, fps: 24, maxBitrate: 1200000 },
    { label: '720p', width: 1280, height: 720, fps: 30, maxBitrate: 2000000 }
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

  function createAdaptiveState(mode, nowMs) {
    return {
      mode: normalizeQuality(mode),
      // Começa SEMPRE no degrau mais leve: primeiro navegação e ping
      // estáveis; a qualidade sobe sozinha se a rede provar que aguenta.
      level: 0,
      goodStreak: 0,
      climbs: 0,
      lastChangeAt: Number(nowMs) || 0,
      lastSampleAt: 0,
      lastRttMs: 0,
      bitrate: ADAPTIVE_LADDER[0].maxBitrate
    };
  }

  // Um passo do controle de fluxo. sample (tudo opcional, medido de
  // verdade via getStats): { lossRatio 0..1, rttMs, jitterMs,
  // availableBitrateBps, droppedRatio 0..1, qualityLimitedByBandwidth }
  // 1.6.4: limiares mais cedo (cortar ANTES de o ping explodir),
  // tendência de RTT conta como fila enchendo, descida severa é
  // imediata e o bitrate usa no máximo 70% da banda medida — o resto
  // é margem para mouse/teclado/arquivos no mesmo uplink.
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
    var prevRtt = Number(state.lastRttMs) || 0;
    // Ping subindo rápido = fila enchendo no uplink, mesmo que o valor
    // absoluto ainda pareça aceitável.
    var rttRising = rtt > 180 && prevRtt > 0 && rtt > prevRtt * 1.5 + 50;

    var critical = loss > 0.2 || rtt > 800 || dropped > 0.35;
    var severe = critical || loss > 0.08 || rtt > 450 || rttRising ||
      dropped > 0.15 ||
      (available > 0 && available < current.maxBitrate * 0.5);
    var bad = severe || loss > 0.03 || rtt > 250 || jitter > 40 ||
      dropped > 0.05 || !!s.qualityLimitedByBandwidth ||
      (available > 0 && available < current.maxBitrate * 0.9);
    var next = ADAPTIVE_LADDER[Math.min(cap, state.level + 1)];
    var good = !bad && loss < 0.01 && rtt > 0 && rtt < 150 && jitter < 20 &&
      dropped < 0.02 &&
      (available === 0 || available > next.maxBitrate * 1.4);

    var changed = false, reason = 'mantém';
    if (bad && state.level > 0 &&
        (severe || now - state.lastChangeAt >= 1000)) {
      // Desce já: crítico volta ao piso, severo desce 2, ruim desce 1.
      state.level = critical ? 0
        : Math.max(0, state.level - (severe ? 2 : 1));
      state.goodStreak = 0;
      state.lastChangeAt = now;
      changed = true;
      reason = critical ? 'ping/perda críticos: volta ao mínimo'
        : severe ? 'rede muito ruim: reduz rápido'
        : 'rede oscilando: reduz qualidade';
    } else if (good && state.level < cap) {
      state.goodStreak += 1;
      // Histerese: primeira subida é um pouco mais rápida (sair do
      // piso), as seguintes exigem rede boa sustentada por mais tempo.
      var needStreak = state.climbs === 0 ? 3 : 6;
      var needWait = state.climbs === 0 ? 4000 : 10000;
      if (state.goodStreak >= needStreak &&
          now - state.lastChangeAt >= needWait) {
        state.level += 1;
        state.climbs += 1;
        state.goodStreak = 0;
        state.lastChangeAt = now;
        changed = true;
        reason = 'rede boa sustentada: sobe um degrau';
      }
    } else if (!good) {
      state.goodStreak = 0;
    }
    state.lastSampleAt = now;
    if (rtt > 0) state.lastRttMs = rtt;
    var profile = ADAPTIVE_LADDER[state.level];
    // Bitrate efetivo: teto do degrau, no máximo 70% da banda medida,
    // corte extra com ping alto e subida limitada a +25% por amostra
    // (descida é imediata). Piso baixo para a fila drenar de verdade.
    var bitrate = profile.maxBitrate;
    if (available > 0) {
      bitrate = Math.min(bitrate, Math.max(200000, available * 0.7));
    }
    if (rtt > 450) bitrate = Math.min(bitrate, profile.maxBitrate * 0.5);
    else if (rtt > 250) bitrate = Math.min(bitrate, profile.maxBitrate * 0.7);
    bitrate = Math.round(Math.max(150000, bitrate));
    if (state.bitrate > 0 && bitrate > state.bitrate * 1.25) {
      bitrate = Math.round(state.bitrate * 1.25);
    }
    state.bitrate = bitrate;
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


  // ---- Correção da tela escura (1.6.1) ----
  // Causa reproduzida em simulação: o host enviava 'accepted' pelo canal
  // de dados e chamava a mídia pela sinalização PeerJS; são canais
  // diferentes e a chamada podia chegar ANTES do 'accepted', quando o
  // visualizador ainda não tinha papel 'viewer' — a chamada era fechada
  // e sobrava a tela escura (com videoWidth=0, o mouse também não era
  // enviado). A auditoria 1.6.2 manteve esta fila, mas removeu o
  // forçamento de codec/SDP e restaurou o TURN (ver PEERJS_OPTIONS).
  // Decisão sobre uma chamada de mídia que chegou:
  //  'answer' = sessão já aceita deste parceiro;
  //  'queue'  = parceiro com quem estamos conectando (accepted a caminho):
  //             guardar e responder quando o aceite chegar;
  //  'reject' = qualquer outro caso (sem sessão autorizada, não atende).
  function incomingCallDecision(ctx) {
    var c = ctx || {};
    if (!c.samePeer || !c.hasDataConn) return 'reject';
    if (c.role === 'viewer') return 'answer';
    if (!c.role && c.connecting) return 'queue';
    return 'reject';
  }

  // AUDITORIA 1.6.2: removidas a reordenação de codecs
  // (setCodecPreferences) e a reescrita do SDP (sdpTransform) das
  // versões 1.4.0/1.6.1. Elas forçavam VP9/H264 na frente do VP8
  // padrão do Chromium; negociação simples, como na v1, é o caminho
  // provado para captura de tela. Não reintroduzir sem fallback.

  // Vigia da mídia no visualizador: sem frames decodificados depois do
  // prazo, pede recuperação ao host (nova captura/chamada) em vez de
  // ficar na tela preta silenciosa. Limite de tentativas evita loop.
  function mediaWatchdogDecision(ctx) {
    var c = ctx || {};
    if ((c.framesDecoded || 0) > 0 && (c.videoWidth || 0) > 0) return 'ok';
    if ((c.elapsedMs || 0) < (c.timeoutMs || 6000)) return 'wait';
    if ((c.retries || 0) < (c.maxRetries == null ? 2 : c.maxRetries)) return 'restart';
    return 'give-up';
  }

  // Estado honesto da sessão para a UI: só é "conectado/AO VIVO" quando
  // o canal de dados está aberto E a mídia está fluindo (frames reais).
  // Antes disso é "conectando" — nunca parecer conectado sem estar.
  function sessionUiState(ctx) {
    var c = ctx || {};
    if (!c.hasSession) return 'idle';
    if (c.dataOpen && c.mediaFlowing) return 'live';
    if (c.dataOpen && c.mediaFailed) return 'media-failed';
    return 'connecting';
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


  // ---- Gerenciador de arquivos: pastas dos dois computadores ----
  // Caminhos Windows absolutos ("C:\Users\..."). Pedidos de listagem e
  // de transferência vindos do parceiro passam por esta validação:
  // nada de caminho relativo, curinga, dispositivo (\\.\...) ou rede
  // UNC (\\servidor\...) — só pastas/arquivos locais do próprio PC,
  // dentro da sessão já autorizada e com a permissão de arquivos ligada.
  var DIR_PAGE_SIZE = 200;
  var DIR_PAGE_MAX = 500;

  function normalizeWindowsPath(value) {
    if (value === null || value === undefined) return null;
    var raw = String(value).trim();
    if (!raw || raw.length > 1024) return null;
    if (/[\u0000-\u001f<>"|?*]/.test(raw)) return null;
    var p = raw.replace(/\//g, '\\');
    if (p.indexOf('\\\\') === 0) return null; // UNC/dispositivo: fora
    var drive = /^([A-Za-z]):\\?(.*)$/.exec(p);
    if (!drive) return null; // relativo ou sem unidade: fora
    var rest = drive[2] || '';
    if (rest.indexOf(':') >= 0) return null;
    var parts = rest.split('\\').filter(function (part) { return part && part !== '.'; });
    // ".." é resolvido aqui, sem deixar o caminho escapar da unidade.
    var resolved = [];
    for (var i = 0; i < parts.length; i++) {
      if (parts[i] === '..') resolved.pop();
      else resolved.push(parts[i]);
    }
    var root = drive[1].toUpperCase() + ':\\';
    return resolved.length ? root + resolved.join('\\') : root;
  }

  function isDriveRoot(p) { return /^[A-Za-z]:\\$/.test(String(p || '')); }

  // Pasta acima; na raiz da unidade, volta para a lista de unidades (null).
  function parentWindowsPath(value) {
    var p = normalizeWindowsPath(value);
    if (!p || isDriveRoot(p)) return null;
    var cut = p.lastIndexOf('\\');
    if (cut <= 2) return p.slice(0, 3);
    return p.slice(0, cut);
  }

  function joinWindowsPath(folder, name) {
    var base = normalizeWindowsPath(folder);
    var clean = String(name || '');
    if (!base || !clean || clean === '.' || clean === '..' ||
        /[\\/:*?"<>|\u0000-\u001f]/.test(clean)) return null;
    return (isDriveRoot(base) ? base : base + '\\') + clean;
  }

  // O caminho final está dentro da pasta pedida (sem travessia)?
  function isPathInsideFolder(folder, candidate) {
    var base = normalizeWindowsPath(folder);
    var target = normalizeWindowsPath(candidate);
    if (!base || !target) return false;
    if (target === base) return true;
    var prefix = isDriveRoot(base) ? base : base + '\\';
    return target.toLowerCase().indexOf(prefix.toLowerCase()) === 0;
  }

  // Valida um pedido de listagem (local ou vindo do parceiro).
  // path vazio/null = lista de unidades. Retorna null se inválido.
  function validateListRequest(request) {
    var req = request || {};
    var offset = Math.max(0, Math.floor(Number(req.offset) || 0));
    var limit = Math.floor(Number(req.limit) || DIR_PAGE_SIZE);
    if (limit < 1) limit = DIR_PAGE_SIZE;
    if (limit > DIR_PAGE_MAX) limit = DIR_PAGE_MAX;
    if (req.path === null || req.path === undefined || req.path === '' ||
        req.path === 'drives') {
      return { path: null, offset: offset, limit: limit };
    }
    var p = normalizeWindowsPath(req.path);
    if (!p) return null;
    return { path: p, offset: offset, limit: limit };
  }

  // Pastas primeiro, depois arquivos; nome em ordem natural (pt-BR).
  function sortDirEntries(entries) {
    return (entries || []).slice().sort(function (a, b) {
      var da = a && a.type === 'dir' ? 0 : 1;
      var db = b && b.type === 'dir' ? 0 : 1;
      if (da !== db) return da - db;
      return String((a && a.name) || '').localeCompare(
        String((b && b.name) || ''), 'pt-BR', { numeric: true, sensitivity: 'base' });
    });
  }

  // Uma página da listagem (pasta enorme não trava nem estoura o canal).
  function paginateEntries(entries, offset, limit) {
    var all = entries || [];
    var start = Math.min(Math.max(0, Math.floor(Number(offset) || 0)), all.length);
    var size = Math.min(Math.max(1, Math.floor(Number(limit) || DIR_PAGE_SIZE)), DIR_PAGE_MAX);
    var page = all.slice(start, start + size);
    return {
      entries: page,
      total: all.length,
      offset: start,
      limit: size,
      hasMore: start + page.length < all.length
    };
  }

  // Entrada segura para mostrar/transferir (nome limpo, tipo conhecido).
  function normalizeDirEntry(entry) {
    if (!entry || !entry.name) return null;
    var type = entry.type === 'dir' ? 'dir' : 'file';
    var path = entry.path ? normalizeWindowsPath(entry.path) : null;
    if (!path) return null;
    return {
      name: String(entry.name).slice(0, 255),
      path: path,
      type: type,
      size: type === 'file' ? Math.max(0, Number(entry.size) || 0) : 0,
      mtime: Number(entry.mtime) || 0
    };
  }

  // ---- Minimizar no PC controlado (1.6.4) ----
  // Ligado por padrão: só desliga com false explícito nas Permissões.
  function normalizeMinimizeOnConnect(value) { return value !== false; }

  // Decisão pura da janela. event: 'session-accepted' (host aceitou e
  // vai compartilhar), 'session-ended' (limpeza), 'option-off' /
  // 'option-on' (usuário mexeu na permissão durante a sessão).
  // wasMinimizedByApp: só restaura o que o próprio app minimizou —
  // nunca traz a janela à frente se quem minimizou foi o usuário, e o
  // visualizador nunca minimiza.
  function hostWindowPlan(ctx) {
    var c = ctx || {};
    var enabled = normalizeMinimizeOnConnect(c.minimizeOnConnect);
    if (c.role !== 'host') return 'none';
    if (c.event === 'session-accepted') return enabled ? 'minimize' : 'none';
    if (c.event === 'option-on') return enabled ? 'minimize' : 'none';
    if (c.event === 'session-ended' || c.event === 'option-off') {
      return c.wasMinimizedByApp ? 'restore' : 'none';
    }
    return 'none';
  }

  // Limitador de taxa simples (mouse): no máximo 1 envio por
  // intervalo; o excedente é coalescido, não enfileirado.
  function createRateLimiter(minIntervalMs) {
    var interval = Math.max(0, Number(minIntervalMs) || 0);
    var lastAt = -Infinity;
    return {
      allow: function (nowMs) {
        var now = Number(nowMs) || 0;
        if (now - lastAt >= interval) { lastAt = now; return true; }
        return false;
      },
      waitMs: function (nowMs) {
        var now = Number(nowMs) || 0;
        return Math.max(0, interval - (now - lastAt));
      },
      reset: function () { lastAt = -Infinity; }
    };
  }

  // ---- Encerramento sincronizado nos dois PCs ----
  // Ligado por padrão: só fica desligado se o usuário desmarcar (false).
  function normalizeEndBothSides(value) { return value !== false; }

  // Plano puro do encerramento. source: 'local' (clique aqui),
  // 'remote' (mensagem explícita do parceiro) ou 'peer-drop'
  // (queda/fechamento do outro lado). Idempotente via coordenador abaixo.
  function planSessionEnd(options) {
    var opts = options || {};
    var source = ['local', 'remote', 'peer-drop'].indexOf(opts.source) >= 0
      ? opts.source : 'local';
    var endBoth = normalizeEndBothSides(opts.endBothSides);
    return {
      source: source,
      endBothSides: endBoth,
      // Só o clique local avisa o parceiro, e só com a opção ligada.
      notifyPeer: source === 'local' && endBoth,
      awaitAck: source === 'local' && endBoth,
      // Quem recebe o aviso confirma antes de limpar, para o outro lado
      // saber que o encerramento chegou (timeout curto cobre a falha).
      sendAck: source === 'remote',
      cleanupLocal: true,
      cancelTransfers: true,
      returnHome: true,
      logMessage: source === 'remote'
        ? 'O parceiro encerrou a conexão. Sessão encerrada também neste PC.'
        : source === 'peer-drop'
          ? 'A conexão com o parceiro caiu ou o programa dele foi fechado. Sessão encerrada neste PC.'
          : endBoth
            ? 'Você encerrou a conexão. Sessão encerrada também no outro PC.'
            : 'Você encerrou a conexão neste PC.'
    };
  }

  function isSessionEndMessage(msg) {
    return !!msg && (msg.type === 'session-end' || msg.type === 'disconnect');
  }
  function isSessionEndAck(msg, endId) {
    return !!msg && msg.type === 'session-end-ack' &&
      (!endId || String(msg.endId || '') === String(endId));
  }

  // Máquina de estados: uma sessão só encerra uma vez, mesmo com
  // clique repetido, ack atrasado e fechamento dos canais ao mesmo tempo.
  function createSessionEndCoordinator() {
    var phase = 'active'; // active | ending | ended
    var endId = null;
    return {
      beginLocal: function (id) {
        if (phase !== 'active') return false;
        phase = 'ending'; endId = id || null; return true;
      },
      beginRemote: function (id) {
        if (phase !== 'active') return false;
        phase = 'ending'; endId = id || null; return true;
      },
      acceptAck: function (msg) {
        return phase === 'ending' && isSessionEndAck(msg, endId);
      },
      finish: function () {
        if (phase === 'ended') return false;
        phase = 'ended'; return true;
      },
      reset: function () { phase = 'active'; endId = null; },
      phase: function () { return phase; },
      endId: function () { return endId; }
    };
  }

  return {
    normalizeMinimizeOnConnect: normalizeMinimizeOnConnect,
    hostWindowPlan: hostWindowPlan,
    createRateLimiter: createRateLimiter,
    normalizeEndBothSides: normalizeEndBothSides,
    planSessionEnd: planSessionEnd,
    isSessionEndMessage: isSessionEndMessage,
    isSessionEndAck: isSessionEndAck,
    createSessionEndCoordinator: createSessionEndCoordinator,
    DIR_PAGE_SIZE: DIR_PAGE_SIZE,
    DIR_PAGE_MAX: DIR_PAGE_MAX,
    normalizeWindowsPath: normalizeWindowsPath,
    isDriveRoot: isDriveRoot,
    parentWindowsPath: parentWindowsPath,
    joinWindowsPath: joinWindowsPath,
    isPathInsideFolder: isPathInsideFolder,
    validateListRequest: validateListRequest,
    sortDirEntries: sortDirEntries,
    paginateEntries: paginateEntries,
    normalizeDirEntry: normalizeDirEntry,
    QUALITY_PROFILES: QUALITY_PROFILES,
    ADAPTIVE_LADDER: ADAPTIVE_LADDER,
    normalizeQuality: normalizeQuality,
    qualityCapLevel: qualityCapLevel,
    createAdaptiveState: createAdaptiveState,
    adaptiveStep: adaptiveStep,
    scaleResolutionDownBy: scaleResolutionDownBy,
    incomingCallDecision: incomingCallDecision,
    PEERJS_OPTIONS: PEERJS_OPTIONS,
    codeFromPeerId: codeFromPeerId,
    connectStagePlan: connectStagePlan,
    senderQualityPlan: senderQualityPlan,
    pointForVideo: pointForVideo,
    mediaWatchdogDecision: mediaWatchdogDecision,
    sessionUiState: sessionUiState,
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
