// Acesso Remoto ON — interface e sessão WebRTC (PeerJS).
// Segurança: sessão só com aceite manual (senha de sessão, desafio com hash)
// ou senha de acesso automático definida pelo dono (conferida no processo
// principal contra hash scrypt). Sem modo oculto: faixa visível, aviso e
// botão Desconectar sempre acessíveis nos dois lados.
'use strict';
const lib = window.RemoteLib;
const api = window.remoteApi || null;
const $ = (id) => document.getElementById(id);

// Sem config ICE própria: vale o padrão do PeerJS (STUN + TURN/relay
// + unified-plan). Sobrescrever a config já removeu o TURN uma vez
// (tela preta) — ver PEERJS_OPTIONS em lib.js.
// Qualidades: Automático adaptativo, 480p e 720p (tetos em lib.js).
// A captura é feita no máximo em 720p30 — teto maior só gastaria CPU e
// banda sem melhorar a fluidez; o controle de fluxo reduz daí para baixo.
const CAPTURE_MAX = { width: 1280, height: 720, fps: 30 };
const MAX_FILE_BYTES = lib.MAX_FILE_BYTES; // 1 GB por arquivo
const FILE_CHUNK_BYTES = lib.FILE_CHUNK_BYTES; // 64 KB por pedaço
const FILE_WINDOW_BYTES = 16 * 1024 * 1024; // janela de fluxo (backpressure)
const FILE_BUFFER_LIMIT = 8 * 1024 * 1024; // teto do buffer do canal de dados

// ---------- Identidade e dados de conexão (criptografados) ----------
// Código/senha de sessão, configurações, favoritos e recentes vivem no
// processo principal, gravados criptografados (safeStorage/DPAPI no
// Windows, fallback AES-256-GCM). Nada sensível fica em localStorage:
// valores antigos de lá são migrados uma vez e apagados.
let identity = { code: lib.generateCode(), sessionPassword: lib.generateSessionPassword() };
let settings = { quality: 'auto', allowControl: true, allowFiles: true, allowClipboard: true, endBothSides: true, downloadFolder: null };
let favorites = [];
let recents = [];
let encryptionMethod = '';

function persistConnectionState() {
  if (api && api.vaultSave) {
    api.vaultSave({ identity, settings, favorites, recents })
      .then(state => { encryptionMethod = state.encryption || encryptionMethod; })
      .catch(() => toast('Não foi possível salvar os dados criptografados.'));
  }
}

async function loadConnectionState() {
  const legacy = {};
  try {
    for (const key of ['identity', 'settings', 'favorites', 'recents']) {
      const raw = localStorage.getItem('acessoRemotoOn.' + key);
      if (raw) legacy[key] = JSON.parse(raw);
    }
  } catch (_) { /* sem legado legível */ }

  if (api && api.vaultLoad) {
    try {
      const stored = await api.vaultLoad();
      encryptionMethod = stored.encryption || '';
      const hasStored = stored.identity || stored.settings ||
        (stored.favorites || []).length || (stored.recents || []).length;
      const source = hasStored ? stored : legacy; // migração do texto puro
      if (source.identity && lib.isValidCode(source.identity.code) && source.identity.sessionPassword) {
        identity = {
          code: lib.normalizeCode(source.identity.code),
          sessionPassword: String(source.identity.sessionPassword)
        };
      }
      settings = Object.assign(settings, source.settings || {});
      settings.quality = lib.normalizeQuality(settings.quality);
      settings.endBothSides = lib.normalizeEndBothSides(settings.endBothSides);
      favorites = (source.favorites || []).map(f => lib.normalizeFavorite(f)).filter(Boolean);
      recents = (source.recents || []).filter(r => r && lib.isValidCode(r.code));
      persistConnectionState(); // grava (ou regrava migrado) criptografado
    } catch (_) {
      toast('Não foi possível ler os dados de conexão salvos.');
    }
  } else if (legacy.identity) {
    identity = legacy.identity;
    settings = Object.assign(settings, legacy.settings || {});
    settings.endBothSides = lib.normalizeEndBothSides(settings.endBothSides);
    favorites = (legacy.favorites || []).map(f => lib.normalizeFavorite(f)).filter(Boolean);
    recents = legacy.recents || [];
  }
  // Apaga qualquer resíduo em texto puro do navegador.
  try {
    for (const key of ['identity', 'settings', 'favorites', 'recents']) {
      localStorage.removeItem('acessoRemotoOn.' + key);
    }
  } catch (_) {}
}

// ---------- Estado da sessão ----------
const state = {
  peer: null,
  peerReady: false,
  role: null, // 'host' | 'viewer'
  dataConn: null,
  mediaConn: null,
  localStream: null,
  remoteCode: null,
  mode: null, // 'session' | 'unattended'
  monitors: [],
  selectedMonitorIndex: 0,
  hostBounds: null,
  hostScale: 1,
  pendingConsent: null,
  consentTimer: null,
  statsTimer: null,
  lastStats: null,
  confirmResolver: null,
  connecting: false,
  connectFail: null, // encerra a tentativa atual (ex.: peer-unavailable)
  pendingIncoming: null, // pedido recebido ainda sem aceite (host)
  editingFavoriteId: null,
  pendingFavorite: null,
  remotePermissions: null,
  mouseConn: null, // canal sem ordem só para movimentos do mouse
  adaptive: null, // estado do controle de fluxo (host)
  flowTimer: null,
  lastFlowStats: null,
  appliedFlowKey: '',
  pendingCall: null, // chamada de mídia que chegou antes do 'accepted'
  pendingCallTimer: null,
  mediaReadyTimer: null, // host aguardando o visualizador ficar pronto
  mediaRestarting: false,
  mediaRetries: 0,
  mediaStartedAt: 0,
  mediaFlowing: false,
  hostFramesEncoded: 0,
  remoteMonitorSize: null,
  sessionStartedAt: 0,
  diagCodecLogged: false,
  endCoordinator: lib.createSessionEndCoordinator(),
  endAckResolve: null,
  endAckTimer: null
};

function toast(message) {
  const el = $('toast');
  el.textContent = message;
  el.classList.remove('hidden');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => el.classList.add('hidden'), 5200);
}

function activity(message) {
  const li = document.createElement('li');
  li.textContent = new Date().toLocaleTimeString('pt-BR') + ' — ' + message;
  const list = $('activity-log');
  list.prepend(li);
  while (list.children.length > 40) list.lastChild.remove();
}

// Diagnóstico da mídia com tempo decorrido da sessão: no próximo
// teste, a Atividade mostra exatamente em que etapa a tela parou.
function diag(message) {
  const elapsed = state.sessionStartedAt
    ? ' (+' + ((Date.now() - state.sessionStartedAt) / 1000).toFixed(1) + 's)' : '';
  activity('[mídia' + elapsed + '] ' + message);
}

function setPill(text, kind) {
  const pill = $('connection-pill');
  pill.textContent = '● ' + text;
  pill.className = 'pill ' + (kind === 'on' ? 'pill-on' : kind === 'wait' ? 'pill-wait' : 'pill-off');
}

function sendData(message) {
  if (state.dataConn && state.dataConn.open) state.dataConn.send(message);
}

// ---------- PeerJS: registro com o próprio código ----------
function startPeer() {
  if (typeof Peer === 'undefined') {
    setPill('PeerJS não carregou', 'off');
    toast('Biblioteca de conexão não carregou. Reinstale o aplicativo.');
    return;
  }
  // Sem `config`: o PeerJS usa o padrão dele (STUN + TURN/relay).
  const peer = new Peer(lib.peerIdForCode(identity.code),
    Object.assign({}, lib.PEERJS_OPTIONS));
  state.peer = peer;

  peer.on('open', () => {
    state.peerReady = true;
    setPill('Pronto para receber e conectar', 'on');
    activity('Online com o código ' + lib.formatCode(identity.code) + '.');
  });
  peer.on('error', (err) => {
    console.error('PeerJS:', err.type);
    activity('[conexão] Erro do servidor de sinalização: ' + err.type + '.');
    if (err.type === 'unavailable-id') {
      setPill('Código em uso em outra janela', 'off');
      toast('Este código já está aberto em outra janela/PC. Feche a outra cópia do app.');
    } else if (err.type === 'peer-unavailable') {
      // Código offline/errado: encerra a tentativa NA HORA e cancela
      // os timers dela (antes o timeout antigo disparava depois e
      // trocava esta mensagem pelo genérico "sem resposta").
      const message = 'Parceiro não encontrado (código offline ou ' +
        'errado). Confira o código e se o app está aberto lá.';
      if (state.connectFail) state.connectFail(message);
      else { $('connect-status').textContent = message; endSession(false); }
    } else if (err.type === 'network' || err.type === 'server-error' || err.type === 'socket-error') {
      setPill('Sem conexão com o servidor de sinalização', 'off');
      if (state.connectFail) {
        state.connectFail('Sem conexão com o servidor de sinalização. ' +
          'Confira a internet deste PC e tente de novo.');
      }
    }
  });
  peer.on('disconnected', () => {
    state.peerReady = false;
    setPill('Reconectando…', 'wait');
    setTimeout(() => { try { peer.reconnect(); } catch (_) {} }, 2000);
  });
  peer.on('close', () => { if (state.role) cleanupSession('peer-drop'); });
  peer.on('connection', (conn) => handleIncomingConnection(conn));
  peer.on('call', (call) => handleIncomingCall(call));
}

// ---------- Host: pedido de acesso ----------
function handleIncomingConnection(conn) {
  // Canal rápido de movimentos: só de quem já está na sessão autorizada.
  if (conn.metadata && conn.metadata.kind === 'mouse-move') {
    if (state.role === 'host' && state.dataConn && conn.peer === state.dataConn.peer) {
      state.mouseConn = conn;
      conn.on('data', (msg) => handleMouseMoveMessage(msg));
      conn.on('close', () => { if (state.mouseConn === conn) state.mouseConn = null; });
    } else {
      conn.on('open', () => conn.close());
    }
    return;
  }
  if (state.role) {
    conn.on('open', () => {
      conn.send({ type: 'rejected', reason: 'busy' });
      setTimeout(() => conn.close(), 300);
    });
    return;
  }
  const nonce = lib.randomNonce();
  let hello = null;
  let settled = false;
  const incomingCode = lib.codeFromPeerId(conn.peer);
  activity('[conexão] Pedido de conexão recebido' +
    (incomingCode ? ' do código ' + lib.formatCode(incomingCode) : '') +
    '; abrindo o canal de dados…');
  // Nova tentativa do mesmo parceiro (retry do visualizador quando o
  // canal não abriu): descarta a anterior ainda sem aceite.
  if (state.pendingIncoming && state.pendingIncoming !== conn &&
      state.pendingIncoming.peer === conn.peer && !state.pendingConsent) {
    state.pendingIncoming._superseded = true;
    try { state.pendingIncoming.close(); } catch (_) {}
  }
  state.pendingIncoming = conn;
  conn.on('open', () => activity('[conexão] Canal de dados aberto com o parceiro.'));
  conn.on('iceStateChanged', (iceState) =>
    activity('[conexão] ICE do canal de dados (host): ' + iceState + '.'));
  conn.on('error', (err) => {
    if (!settled) activity('[conexão] Erro no canal de dados do pedido: ' +
      ((err && (err.type || err.message)) || err) + '.');
  });
  conn.on('close', () => {
    if (state.pendingIncoming === conn) state.pendingIncoming = null;
    if (state.pendingConsent && state.pendingConsent.conn === conn) {
      // Visualizador desistiu/caiu enquanto aguardava o aceite:
      // fecha o pedido aqui também, sem modal fantasma.
      clearInterval(state.consentTimer);
      state.pendingConsent = null;
      $('consent-modal').classList.add('hidden');
      activity('[conexão] O parceiro desconectou antes do aceite; pedido cancelado.');
    } else if (!settled && !state.role && !conn._superseded) {
      activity('[conexão] Canal do pedido fechou antes do aceite (ICE/relay ou desistência).');
    }
  });

  conn.on('data', async (msg) => {
    if (!msg || typeof msg.type !== 'string') return;
    if (msg.type === 'hello' && !hello) {
      hello = msg;
      activity('[conexão] Pedido identificado (código ' +
        lib.formatCode(lib.normalizeCode(msg.fromCode)) + ', modo ' +
        (msg.mode === 'unattended' ? 'automático' : 'senha de sessão') +
        '); conferindo a senha…');
      conn.send({ type: 'challenge', nonce, mode: msg.mode });
      return;
    }
    if (msg.type !== 'auth' || settled || !hello) return;
    settled = true;
    const remoteCode = lib.normalizeCode(hello.fromCode);
    const mode = hello.mode === 'unattended' ? 'unattended' : 'session';

    if (mode === 'session') {
      const expected = lib.sessionProof(nonce, identity.sessionPassword);
      const ok = lib.timingSafeEqualStr(String(msg.proof || ''), expected);
      let attempt = null;
      if (api) {
        attempt = await api.sessionAttempt(ok, msg.attemptId || nonce, remoteCode);
      }
      if (!ok) {
        activity('Tentativa com senha de sessão errada do código ' + lib.formatCode(remoteCode) + '.');
        conn.send({
          type: 'rejected',
          reason: attempt && attempt.retryAfterMs > 0 ? 'locked' : 'wrong-password',
          retryAfterMs: attempt ? attempt.retryAfterMs : 0,
          failures: attempt ? attempt.failures : undefined,
          maxAttempts: attempt ? attempt.maxAttempts : undefined,
          attemptsLeft: attempt ? attempt.attemptsLeft : undefined
        });
        return closeConnSoon(conn);
      }
      // Senha certa: ainda precisa do aceite manual do dono.
      askConsent(conn, remoteCode);
      return;
    }

    // Acesso automático: senha conferida no processo principal (scrypt).
    if (!api) {
      conn.send({ type: 'rejected', reason: 'unattended-unavailable' });
      return closeConnSoon(conn);
    }
    const result = await api.unattendedVerify(
      String(msg.secret || ''), msg.attemptId || nonce, remoteCode);
    if (!result.ok) {
      activity('Tentativa de acesso automático recusada do código ' + lib.formatCode(remoteCode) + '.');
      conn.send({
        type: 'rejected', reason: result.reason || 'wrong-password',
        retryAfterMs: result.retryAfterMs || 0,
        failures: result.failures, maxAttempts: result.maxAttempts,
        attemptsLeft: result.attemptsLeft
      });
      return closeConnSoon(conn);
    }
    await acceptSession(conn, remoteCode, 'unattended');
  });
}

function closeConnSoon(conn) {
  setTimeout(() => { try { conn.close(); } catch (_) {} }, 350);
}

function askConsent(conn, remoteCode) {
  state.pendingConsent = { conn, remoteCode };
  $('consent-code').textContent = lib.formatCode(remoteCode);
  $('consent-modal').classList.remove('hidden');
  let remaining = 60;
  $('consent-countdown').textContent = String(remaining);
  clearInterval(state.consentTimer);
  state.consentTimer = setInterval(() => {
    remaining -= 1;
    $('consent-countdown').textContent = String(Math.max(0, remaining));
    if (remaining <= 0) resolveConsent(false, 'timeout');
  }, 1000);
  activity('Pedido de acesso do código ' + lib.formatCode(remoteCode) + ' aguardando seu aceite.');
}

async function resolveConsent(accepted, reason) {
  clearInterval(state.consentTimer);
  $('consent-modal').classList.add('hidden');
  const pending = state.pendingConsent;
  state.pendingConsent = null;
  if (!pending) return;
  if (!accepted) {
    pending.conn.send({ type: 'rejected', reason: reason || 'declined' });
    closeConnSoon(pending.conn);
    activity('Pedido de acesso recusado.');
    return;
  }
  await acceptSession(pending.conn, pending.remoteCode, 'session');
}

// Prévia local no PC controlado: prova visual de que a captura está
// viva e mantém o track sendo consumido mesmo com a janela coberta.
function attachLocalPreview(stream) {
  const preview = $('local-preview');
  if (!preview) return;
  preview.muted = true;
  preview.srcObject = stream;
  preview.classList.remove('hidden');
  const p = preview.play();
  if (p) p.catch(() => {});
}
function detachLocalPreview() {
  const preview = $('local-preview');
  if (!preview) return;
  preview.srcObject = null;
  preview.classList.add('hidden');
}

async function captureMonitor(index) {
  const monitor = state.monitors[index] || state.monitors[0];
  if (!monitor) throw new Error('Nenhum monitor encontrado para compartilhar.');
  const grab = (capped) => navigator.mediaDevices.getUserMedia({
    audio: false,
    video: {
      mandatory: Object.assign({
        chromeMediaSource: 'desktop',
        chromeMediaSourceId: monitor.sourceId
      }, capped ? {
        maxWidth: CAPTURE_MAX.width,
        maxHeight: CAPTURE_MAX.height,
        maxFrameRate: CAPTURE_MAX.fps
      } : {})
    }
  });
  let stream = await grab(true);
  let track = stream.getVideoTracks()[0];
  // Track muda/encerrada = tela preta no outro lado. Espera um instante
  // (a captura desktop pode nascer 'muted') e, se continuar assim,
  // tenta de novo sem o teto de resolução.
  if (!track || track.readyState !== 'live' || track.muted) {
    await new Promise(r => setTimeout(r, 800));
    if (!track || track.readyState !== 'live' || track.muted) {
      activity('Captura de tela veio muda; tentando de novo sem limite de resolução.');
      stream.getTracks().forEach(t => t.stop());
      stream = await grab(false);
      track = stream.getVideoTracks()[0];
    }
  }
  if (!track || track.readyState !== 'live') {
    stream.getTracks().forEach(t => t.stop());
    throw new Error('A captura da tela não iniciou (track encerrada).');
  }
  track.onended = () => {
    if (state.role === 'host') {
      activity('A captura da tela foi encerrada pelo sistema.');
      toast('A captura da tela foi encerrada pelo sistema.');
    }
  };
  state.selectedMonitorIndex = index;
  state.hostBounds = monitor.bounds;
  state.hostScale = monitor.scaleFactor || 1;
  const ts = track.getSettings ? track.getSettings() : {};
  diag('Captura iniciada: ' + (ts.width || '?') + '×' + (ts.height || '?') +
    ' @' + (ts.frameRate || '?') + 'fps, track ' + track.readyState +
    (track.muted ? ' (muda!)' : '') + ', monitor "' + monitor.name + '".');
  track.onmute = () => diag('Track de captura ficou muda (sem frames na origem).');
  track.onunmute = () => diag('Track de captura voltou a fluir.');
  attachLocalPreview(stream);
  return stream;
}

async function acceptSession(conn, remoteCode, mode) {
  state.sessionStartedAt = Date.now();
  try {
    state.localStream = await captureMonitor(state.selectedMonitorIndex);
  } catch (err) {
    if (conn.open) conn.send({ type: 'rejected', reason: 'capture-failed' });
    closeConnSoon(conn);
    toast('Não foi possível capturar a tela: ' + err.message);
    return;
  }
  if (!conn.open) {
    // O visualizador desistiu/caiu durante a captura: não entra em
    // sessão fantasma compartilhando tela para ninguém.
    activity('[conexão] Parceiro desconectou antes do aceite ser enviado; sessão cancelada.');
    if (state.localStream) state.localStream.getTracks().forEach(t => t.stop());
    state.localStream = null;
    detachLocalPreview();
    state.sessionStartedAt = 0;
    return;
  }
  state.pendingIncoming = null;
  state.role = 'host';
  state.hostFramesEncoded = 0;
  state.diagCodecLogged = false;
  state.dataConn = conn;
  state.remoteCode = remoteCode;
  state.mode = mode;
  wireDataConnection(conn);

  conn.send({
    type: 'accepted',
    mode,
    monitors: state.monitors.map(m => m.name),
    monitorSizes: state.monitors.map(m => ({
      width: m.bounds ? m.bounds.width : 0,
      height: m.bounds ? m.bounds.height : 0
    })),
    selectedMonitor: state.selectedMonitorIndex,
    permissions: {
      control: settings.allowControl,
      files: settings.allowFiles,
      clipboard: settings.allowClipboard,
      endBothSides: settings.endBothSides
    }
  });
  activity('[conexão] Aceite enviado ao parceiro; aguardando ele pedir a mídia.');

  // Não chama a mídia no mesmo instante do 'accepted': são canais
  // diferentes e a chamada podia chegar antes de o visualizador estar
  // pronto, sendo fechada lá (tela escura). Espera o 'ready-for-media'
  // dele, com prazo de segurança para versões antigas.
  resetAdaptiveFlow();
  clearTimeout(state.mediaReadyTimer);
  state.mediaReadyTimer = setTimeout(() => startHostCall(), 2500);

  showSessionUi('host');
  if (api) {
    await api.connectionLogAdd({ remoteCode, mode });
    await api.notifySession({ remoteCode, mode });
    refreshConnectionLog();
  }
  activity('Sessão ' + (mode === 'unattended' ? 'automática' : 'manual') +
    ' iniciada com ' + lib.formatCode(remoteCode) + '.');
  toast('Sessão remota ativa com ' + lib.formatCode(remoteCode) + '.');
}

// Inicia (ou reinicia) a chamada de mídia do host para o visualizador.
function startHostCall() {
  if (state.role !== 'host' || !state.dataConn || !state.localStream) return;
  clearTimeout(state.mediaReadyTimer);
  if (state.mediaConn) {
    state.mediaRestarting = true;
    try { state.mediaConn.close(); } catch (_) {}
    state.mediaConn = null;
    state.mediaRestarting = false;
  }
  // Chamada simples, como na v1: sem sdpTransform e sem forçar codec
  // (auditoria 1.6.2 — VP8 padrão do Chromium para captura de tela).
  const call = state.peer.call(state.dataConn.peer, state.localStream, {
    metadata: { fromCode: identity.code }
  });
  state.mediaConn = call;
  state.appliedFlowKey = '';
  diag('Chamada de mídia criada para o visualizador.');
  call.on('error', (err) => diag('Erro na chamada de mídia: ' + (err && err.message || err)));
  const pc = call.peerConnection;
  if (pc) {
    pc.addEventListener('iceconnectionstatechange', () => {
      diag('ICE da mídia (host): ' + pc.iceConnectionState + '.');
    });
    pc.addEventListener('connectionstatechange', () => {
      diag('Canal de mídia (host): ' + pc.connectionState + '.');
      if (pc.connectionState === 'connected') {
        state.appliedFlowKey = '';
        applySenderQuality(call);
      } else if (pc.connectionState === 'failed' && state.role === 'host') {
        activity('Canal de mídia falhou; tentando nova chamada.');
        setTimeout(() => startHostCall(), 800);
      }
    });
  }
  call.on('close', () => {
    if (state.role === 'host' && !state.mediaRestarting && state.mediaConn === call) {
      activity('Chamada de mídia fechou; tentando reconectar a tela.');
      setTimeout(() => startHostCall(), 800);
    }
  });
  startAdaptiveFlow();
}

function resetAdaptiveFlow() {
  state.adaptive = lib.createAdaptiveState(settings.quality);
  state.lastFlowStats = null;
  state.appliedFlowKey = '';
}

// Aplica o degrau atual da escada adaptativa no sender de vídeo.
// Auditoria 1.6.2: só depois que a mídia já flui (conectado + frames
// codificados) e só com campos mínimos (bitrate/fps/escala). Antes
// disso setParameters falha no Electron 22 e otimização nenhuma pode
// derrubar a imagem que ainda nem chegou.
function applySenderQuality(call, decision) {
  const pc = (call || state.mediaConn) && (call || state.mediaConn).peerConnection;
  if (!pc) return;
  if (!state.adaptive) resetAdaptiveFlow();
  const profile = decision ? decision.profile
    : lib.ADAPTIVE_LADDER[state.adaptive.level];
  const bitrate = decision ? decision.bitrate : profile.maxBitrate;
  const track = state.localStream && state.localStream.getVideoTracks()[0];
  const trackSettings = track && track.getSettings ? track.getSettings() : {};
  const plan = lib.senderQualityPlan({
    connected: pc.connectionState === 'connected',
    framesEncoded: state.hostFramesEncoded,
    profile,
    bitrate,
    sourceWidth: trackSettings.width || CAPTURE_MAX.width,
    sourceHeight: trackSettings.height || CAPTURE_MAX.height
  });
  if (!plan) return;
  const key = [profile.label, plan.maxFramerate, plan.maxBitrate,
    plan.scaleResolutionDownBy].join('|');
  if (key === state.appliedFlowKey) return;
  state.appliedFlowKey = key;
  pc.getSenders().forEach(sender => {
    if (!sender.track || sender.track.kind !== 'video') return;
    const params = sender.getParameters();
    if (!params.encodings || !params.encodings.length) return;
    params.encodings[0].maxBitrate = plan.maxBitrate;
    params.encodings[0].maxFramerate = plan.maxFramerate;
    params.encodings[0].scaleResolutionDownBy = plan.scaleResolutionDownBy;
    sender.setParameters(params).catch(err => {
      state.appliedFlowKey = '';
      diag('setParameters recusado: ' + err.message);
    });
  });
}

// Controle de fluxo: lê getStats a cada segundo e ajusta a escada
// adaptativa (desce rápido na oscilação, sobe devagar com histerese).
function startAdaptiveFlow() {
  clearInterval(state.flowTimer);
  state.flowTimer = setInterval(async () => {
    if (state.role !== 'host' || !state.mediaConn) return;
    const pc = state.mediaConn.peerConnection;
    if (!pc) return;
    try {
      const stats = await pc.getStats();
      const sample = {};
      let outbound = null, remoteInbound = null, pair = null;
      stats.forEach(report => {
        if (report.type === 'outbound-rtp' && report.kind === 'video') outbound = report;
        if (report.type === 'remote-inbound-rtp' && report.kind === 'video') remoteInbound = report;
        if (report.type === 'candidate-pair' && report.state === 'succeeded') pair = report;
      });
      const now = Date.now();
      const prev = state.lastFlowStats;
      let sentBitrateKbps = 0;
      if (outbound && prev && now > prev.at) {
        const dt = (now - prev.at) / 1000;
        sentBitrateKbps = Math.round(
          Math.max(0, (outbound.bytesSent || 0) - prev.bytesSent) * 8 / dt / 1000);
        const sentDelta = Math.max(0, (outbound.packetsSent || 0) - prev.packetsSent);
        const lostDelta = remoteInbound
          ? Math.max(0, (remoteInbound.packetsLost || 0) - prev.packetsLost) : 0;
        if (sentDelta + lostDelta > 0) sample.lossRatio = lostDelta / (sentDelta + lostDelta);
        const encodedDelta = Math.max(0, (outbound.framesEncoded || 0) - prev.framesEncoded);
        const droppedDelta = Math.max(0,
          (outbound.framesDiscardedOnSend || 0) - prev.framesDiscardedOnSend);
        if (encodedDelta + droppedDelta > 0) {
          sample.droppedRatio = droppedDelta / (encodedDelta + droppedDelta);
        }
      }
      if (outbound) {
        state.hostFramesEncoded = outbound.framesEncoded || 0;
        if (!state.diagCodecLogged && outbound.framesEncoded > 0) {
          state.diagCodecLogged = true;
          let codecName = '', pairType = '';
          stats.forEach(report => {
            if (report.type === 'codec' && report.id === outbound.codecId) {
              codecName = report.mimeType;
            }
            if (report.type === 'candidate-pair' && report.state === 'succeeded') {
              pairType = report.localCandidateId || '';
            }
          });
          diag('Enviando frames: ' + outbound.framesEncoded + ' codificados, ' +
            (outbound.frameWidth || '?') + '×' + (outbound.frameHeight || '?') +
            (codecName ? ', codec ' + codecName : '') + '.');
        }
        state.lastFlowStats = {
          at: now,
          bytesSent: outbound.bytesSent || 0,
          packetsSent: outbound.packetsSent || 0,
          packetsLost: remoteInbound ? (remoteInbound.packetsLost || 0) : 0,
          framesEncoded: outbound.framesEncoded || 0,
          framesDiscardedOnSend: outbound.framesDiscardedOnSend || 0
        };
        sample.qualityLimitedByBandwidth =
          outbound.qualityLimitationReason === 'bandwidth';
      }
      if (remoteInbound) {
        if (remoteInbound.jitter != null) sample.jitterMs = remoteInbound.jitter * 1000;
        if (remoteInbound.roundTripTime != null) sample.rttMs = remoteInbound.roundTripTime * 1000;
        if (sample.lossRatio == null && remoteInbound.fractionLost != null) {
          sample.lossRatio = remoteInbound.fractionLost;
        }
      }
      if (pair) {
        if (pair.availableOutgoingBitrate) {
          sample.availableBitrateBps = pair.availableOutgoingBitrate;
        }
        if (sample.rttMs == null && pair.currentRoundTripTime != null) {
          sample.rttMs = pair.currentRoundTripTime * 1000;
        }
      }
      if (!state.adaptive) resetAdaptiveFlow();
      const decision = lib.adaptiveStep(state.adaptive, sample, now);
      applySenderQuality(state.mediaConn, decision);
      // Qualidade efetiva real (medida, não inventada) na barra da sessão.
      const width = outbound && outbound.frameWidth;
      const height = outbound && outbound.frameHeight;
      const fps = outbound && outbound.framesPerSecond;
      $('session-stats').textContent =
        'Enviando ' + decision.profile.label +
        (width ? ' • ' + width + '×' + height : '') +
        (fps ? ' • ' + Math.round(fps) + ' fps' : '') +
        (sentBitrateKbps ? ' • ' + sentBitrateKbps.toLocaleString('pt-BR') + ' kbps' : '') +
        (sample.rttMs != null ? ' • latência ' + Math.round(sample.rttMs) + ' ms' : '');
    } catch (_) { /* getStats é opcional; a sessão continua */ }
  }, 1000);
}

// ---------- Visualizador: conectar pelo código ----------
// Conexão por etapas, cada uma com prazo e mensagem próprios (ver
// lib.connectStagePlan): abrir o canal (ICE/relay, com 1 retry) ->
// desafio -> aceite (60s no host) ou acesso automático. Antes um
// timeout único de 30s cobria tudo e fechava a conexão no meio do
// aceite, mostrando só "sem resposta do parceiro".
async function connectToPartner(options) {
  const opts = options || {};
  const code = lib.normalizeCode(opts.code || $('partner-code').value);
  const password = opts.password !== undefined ? String(opts.password) : $('partner-password').value;
  const mode = (opts.mode || $('partner-mode').value) === 'unattended' ? 'unattended' : 'session';
  if (!lib.isValidCode(code)) return toast('Digite o código de 9 dígitos do parceiro.');
  if (code === identity.code) return toast('Esse é o seu próprio código. Digite o código do outro computador.');
  if (!password) return toast('Digite a senha recebida do parceiro.');
  if (!state.peerReady) return toast('Ainda conectando ao servidor. Aguarde alguns segundos.');
  if (state.role) return toast('Já existe uma sessão ativa. Desconecte antes de conectar em outro PC.');
  if (state.connecting) return; // clique repetido não cria outro pedido/tentativa
  state.connecting = true;
  $('connect-btn').disabled = true;
  // Um attemptId por pedido: o retry do canal e reenvios deste mesmo
  // pedido não contam como tentativas novas no outro PC.
  const attemptId = lib.randomNonce();
  const startedAt = Date.now();
  const elapsed = () => ((Date.now() - startedAt) / 1000).toFixed(1) + 's';
  let current = null; // tentativa vigente { conn, stage, timer, settled }
  let authSent = false;

  $('partner-code').value = lib.formatCode(code);
  $('partner-mode').value = mode;
  state.remoteCode = code;
  state.mode = mode;
  activity('[conexão] Conectando ao código ' + lib.formatCode(code) +
    ' (' + (mode === 'unattended' ? 'acesso automático' : 'senha de sessão') + ')…');

  const finishConnecting = () => {
    state.connecting = false;
    state.connectFail = null;
    $('connect-btn').disabled = false;
  };
  const fail = (message) => {
    if (!current || current.settled) return;
    current.settled = true;
    clearTimeout(current.timer);
    activity('[conexão +' + elapsed() + '] ' + message);
    $('connect-status').textContent = message;
    finishConnecting();
    endSession(false);
  };
  // peer-unavailable / queda do broker encerram a tentativa na hora,
  // cancelando os timers (sem o genérico "sem resposta" depois).
  state.connectFail = fail;

  const armStage = (attempt, stage) => {
    attempt.stage = stage;
    const plan = lib.connectStagePlan(stage, mode, attempt.number);
    $('connect-status').textContent = plan.status;
    clearTimeout(attempt.timer);
    attempt.timer = setTimeout(() => {
      if (current !== attempt || attempt.settled) return;
      if (plan.retry) {
        activity('[conexão +' + elapsed() + '] Canal não abriu em ' +
          (plan.timeoutMs / 1000) + 's (ICE/relay lento); tentando de novo…');
        attempt.settled = true;
        try { attempt.conn.close(); } catch (_) {}
        startAttempt(attempt.number + 1);
        return;
      }
      fail(plan.message);
    }, plan.timeoutMs);
  };

  const startAttempt = (number) => {
    const conn = state.peer.connect(lib.peerIdForCode(code), { reliable: true });
    const attempt = { conn, number, stage: 'channel', timer: null, settled: false };
    current = attempt;
    state.dataConn = conn;
    activity('[conexão +' + elapsed() + '] Tentativa ' + number +
      ': pedido enviado ao parceiro, abrindo o canal de dados (ICE/relay)…');
    armStage(attempt, 'channel');
    conn.on('iceStateChanged', (iceState) => {
      if (current === attempt) {
        activity('[conexão +' + elapsed() + '] ICE do canal de dados: ' + iceState + '.');
      }
    });
    conn.on('open', () => {
      if (current !== attempt || attempt.settled) return;
      activity('[conexão +' + elapsed() + '] Canal de dados aberto; enviando o pedido de acesso.');
      armStage(attempt, 'challenge');
      conn.send({ type: 'hello', fromCode: identity.code, mode, attemptId });
    });
    conn.on('data', (msg) => {
      if (current !== attempt || attempt.settled) return;
      if (!msg || typeof msg.type !== 'string') return;
      if (msg.type === 'challenge') {
        if (authSent) return; // desafio repetido do mesmo pedido
        authSent = true;
        activity('[conexão +' + elapsed() + '] Parceiro respondeu; enviando a prova da senha.');
        if (mode === 'session') {
          // Só a prova com hash trafega; a senha de sessão não é enviada.
          conn.send({ type: 'auth', attemptId, proof: lib.sessionProof(msg.nonce, password) });
        } else {
          // A senha de acesso automático vai somente pelo canal de
          // dados criptografado e é conferida contra o hash lá.
          conn.send({ type: 'auth', attemptId, secret: password });
        }
        armStage(attempt, 'consent');
        return;
      }
      if (msg.type === 'accepted') {
        attempt.settled = true;
        clearTimeout(attempt.timer);
        finishConnecting();
        state.role = 'viewer';
        state.sessionStartedAt = Date.now();
        state.diagCodecLogged = false;
        const sizes = msg.monitorSizes || [];
        state.remoteMonitorSize = sizes[msg.selectedMonitor || 0] || sizes[0] || null;
        diag('Sessão aceita pelo parceiro; pedindo a mídia.');
        state.remotePermissions = msg.permissions || null;
        wireDataConnection(conn, true);
        // Avisa o host que pode chamar a mídia agora (evita a corrida
        // em que a chamada chegava antes deste 'accepted').
        sendData({ type: 'ready-for-media' });
        if (state.pendingCall) {
          const queued = state.pendingCall;
          state.pendingCall = null;
          clearTimeout(state.pendingCallTimer);
          activity('Chamada de tela já estava aguardando; respondendo agora.');
          answerCall(queued);
        }
        openMouseChannel(conn.peer);
        populateRemoteMonitors(msg.monitors || [], msg.selectedMonitor || 0);
        showSessionUi('viewer');
        addRecent(code);
        $('connect-status').textContent = 'Conectado a ' + lib.formatCode(code) + '.';
        activity('Conectado ao computador ' + lib.formatCode(code) + '.');
        return;
      }
      if (msg.type === 'rejected') {
        const waitSec = Math.ceil((msg.retryAfterMs || 0) / 1000);
        const attemptInfo = (msg.failures && msg.maxAttempts)
          ? ' (tentativa ' + msg.failures + ' de ' + msg.maxAttempts + ')'
          : '';
        const reasons = {
          'wrong-password': 'Senha incorreta' + attemptInfo + '. Confira a senha e tente de novo.',
          declined: 'O parceiro recusou o acesso.',
          timeout: 'O parceiro não aceitou a tempo (pedido expirado na tela dele). Tente de novo e aceite lá.',
          busy: 'O parceiro já está em outra sessão.',
          locked: 'Muitas senhas incorretas' + attemptInfo +
            '. Aguarde ' + waitSec + ' segundos e tente de novo com a senha certa.',
          'capture-failed': 'O parceiro não conseguiu compartilhar a tela.',
          'unattended-unavailable': 'Acesso automático desligado ou sem senha naquele computador. Use a senha de sessão ou peça para o dono ligar o acesso automático lá.'
        };
        fail(reasons[msg.reason] || 'Conexão recusada pelo parceiro.');
      }
    });
    conn.on('error', (err) => {
      if (current !== attempt || attempt.settled) return;
      const kind = (err && (err.type || err.message)) || 'desconhecido';
      if (attempt.stage === 'channel' && attempt.number < 2) {
        activity('[conexão +' + elapsed() + '] Erro ao abrir o canal (' +
          kind + '); tentando de novo…');
        attempt.settled = true;
        clearTimeout(attempt.timer);
        try { conn.close(); } catch (_) {}
        startAttempt(attempt.number + 1);
        return;
      }
      fail(attempt.stage === 'channel'
        ? 'Falha ao abrir o canal com o parceiro (ICE/relay: ' + kind +
          '). Confira se o app está aberto lá e a internet dos dois PCs.'
        : 'Falha de conexão com o parceiro (' + kind + '). Tente de novo.');
    });
    conn.on('close', () => {
      if (current !== attempt || attempt.settled) return;
      fail('O parceiro fechou a conexão antes do aceite. Confira se o ' +
        'app continua aberto lá e tente de novo.');
    });
  };
  startAttempt(1);
}

function handleIncomingCall(call) {
  // Só aceita mídia de quem já passou pelo aceite/senha no canal de
  // dados. Se a chamada chegou antes do 'accepted' (corrida entre
  // canais), guarda e responde quando o aceite chegar — fechar aqui
  // era a causa da tela escura com o resto da sessão funcionando.
  const decision = lib.incomingCallDecision({
    role: state.role,
    hasDataConn: !!state.dataConn,
    samePeer: !!state.dataConn && call.peer === state.dataConn.peer,
    connecting: state.connecting || !!state.dataConn
  });
  if (decision === 'reject') {
    activity('Chamada de tela recusada: sem sessão autorizada deste parceiro.');
    try { call.close(); } catch (_) {}
    return;
  }
  if (decision === 'queue') {
    activity('Chamada de tela chegou antes da confirmação; aguardando o aceite.');
    if (state.pendingCall) { try { state.pendingCall.close(); } catch (_) {} }
    state.pendingCall = call;
    clearTimeout(state.pendingCallTimer);
    state.pendingCallTimer = setTimeout(() => {
      if (state.pendingCall === call) {
        state.pendingCall = null;
        try { call.close(); } catch (_) {}
        activity('Chamada de tela expirou aguardando a confirmação da sessão.');
      }
    }, 15000);
    return;
  }
  answerCall(call);
}

function answerCall(call) {
  state.mediaConn = call;
  state.mediaStartedAt = Date.now();
  state.mediaFlowing = false;
  diag('Chamada de tela recebida; respondendo (negociação simples, sem forçar codec).');
  call.answer();
  call.on('error', (err) => diag('Erro na chamada de tela: ' + (err && err.message || err)));
  call.on('stream', (stream) => {
    diag('Stream remoto recebido (' +
      stream.getTracks().map(t => t.kind + ':' + t.readyState + (t.muted ? ':mudo' : '')).join(', ') + ').');
    const video = $('remote-video');
    video.muted = true; // sem áudio: garante o autoplay
    video.srcObject = stream;
    const track = stream.getVideoTracks()[0];
    if (track) {
      track.onunmute = () => diag('Vídeo da tela remota começou a fluir.');
      track.onmute = () => diag('Vídeo da tela remota ficou mudo (sem frames).');
      track.onended = () => diag('Vídeo da tela remota foi encerrado pelo parceiro.');
    }
    video.onloadedmetadata = () => diag(
      'Metadados do vídeo: ' + video.videoWidth + '×' + video.videoHeight + '.');
    video.onplaying = () => diag('Vídeo remoto tocando.');
    const playPromise = video.play();
    if (playPromise) playPromise.catch(err => {
      activity('O navegador bloqueou a reprodução automática: ' + err.message);
    });
    startStats();
  });
  call.on('close', () => {
    // Fechamento da chamada antiga durante uma recuperação de mídia
    // (nova chamada já assumiu) não encerra a sessão.
    if (state.role && state.mediaConn === call) cleanupSession('peer-drop');
  });
  const pc = call.peerConnection;
  if (pc) {
    pc.addEventListener('iceconnectionstatechange', () => {
      diag('ICE da mídia (visualizador): ' + pc.iceConnectionState + '.');
    });
    pc.addEventListener('connectionstatechange', () => {
      diag('Canal de mídia (visualizador): ' + pc.connectionState + '.');
    });
  }
}

// ---------- Canal de dados: controle, chat, arquivos, clipboard ----------
function wireDataConnection(conn, alreadyWired) {
  if (conn._wired) return;
  conn._wired = true;
  conn.on('data', (msg) => handleDataMessage(msg));
  conn.on('close', () => { if (state.role) cleanupSession('peer-drop'); });
  conn.on('error', () => { if (state.role) cleanupSession('peer-drop'); });
}

async function handleDataMessage(msg) {
  if (!msg || typeof msg.type !== 'string') return;

  if (lib.isSessionEndAck(msg)) {
    if (state.endCoordinator.acceptAck(msg) && state.endAckResolve) {
      const resolve = state.endAckResolve;
      state.endAckResolve = null;
      clearTimeout(state.endAckTimer);
      resolve(true);
    }
    return;
  }
  if (lib.isSessionEndMessage(msg)) {
    // Confirma antes de limpar: quem clicou sabe que chegou aqui.
    if (msg.endId) sendData({ type: 'session-end-ack', endId: msg.endId });
    toast('O parceiro encerrou a conexão. Sessão encerrada também neste PC.');
    cleanupSession('remote', msg.endId);
    return;
  }
  if (msg.type === 'chat') {
    addChatMessage('Parceiro', String(msg.text || '').slice(0, 1000));
    return;
  }
  if (msg.type === 'permissions') {
    state.remotePermissions = { control: msg.control, files: msg.files, clipboard: msg.clipboard, endBothSides: msg.endBothSides };
    refreshRemotePanelAfterPermissions();
    toast('Permissões atualizadas pelo parceiro: controle ' +
      (msg.control ? 'permitido' : 'bloqueado') + ', arquivos ' +
      (msg.files ? 'permitidos' : 'bloqueados') + '.');
    return;
  }
  if (msg.type === 'clipboard') {
    if (state.role === 'host' && !settings.allowClipboard) return;
    try {
      await navigator.clipboard.writeText(String(msg.text || ''));
      toast('Área de transferência recebida do parceiro.');
    } catch (_) {
      toast('Não foi possível gravar na área de transferência.');
    }
    return;
  }
  if (msg.type === 'file-offer') return handleFileOffer(msg);
  if (msg.type === 'file-accept') return startSendingFile(msg.id);
  if (msg.type === 'file-reject') return onFileRejected(msg);
  if (msg.type === 'file-chunk') return receiveFileChunk(msg);
  if (msg.type === 'file-done') return finishReceivedFile(msg);
  if (msg.type === 'file-ack') return onFileAck(msg);
  if (msg.type === 'file-received') return onFileReceived(msg);
  if (msg.type === 'file-pause') return onRemoteFilePause(msg, true);
  if (msg.type === 'file-resume') return onRemoteFilePause(msg, false);
  if (msg.type === 'file-cancel') return onRemoteFileCancel(msg);
  if (msg.type === 'file-error') return onRemoteFileError(msg);
  if (msg.type === 'fs-list-request') return handleFsListRequest(msg);
  if (msg.type === 'fs-list-response') return onFsListResponse(msg);
  if (msg.type === 'fs-places-request') return handleFsPlacesRequest(msg);
  if (msg.type === 'fs-places-response') return onFsPlacesResponse(msg);
  if (msg.type === 'file-pull') return handleFilePull(msg);
  if (msg.type === 'file-pull-reject') return onFilePullRejected(msg);
  if (msg.type === 'restart-answer') {
    toast(msg.accepted ? 'O parceiro confirmou. O PC remoto vai reiniciar.'
      : 'O parceiro recusou o reinício.');
    return;
  }
  if (msg.type === 'control-error') { toast(String(msg.message || 'Erro de controle.')); return; }
  if (msg.type === 'monitor-switched') { toast('Monitor remoto alterado.'); return; }

  // Daqui para baixo: mensagens que só o host executa.
  if (state.role !== 'host') return;

  if (msg.type === 'input') {
    if (!settings.allowControl || !api) return;
    // Clique/roda/tecla confiáveis: barreira para movimentos velhos e
    // injeção em ordem (a posição final vai dentro da própria mensagem).
    if (msg.input && msg.input.seq) hostMouse.barrier(msg.input.seq);
    queueHostInput(msg.input);
    return;
  }
  if (msg.type === 'ready-for-media') {
    if (!state.mediaConn) startHostCall();
    return;
  }
  if (msg.type === 'media-restart-request') {
    activity('O visualizador está sem imagem; recapturando e chamando de novo.');
    try {
      const fresh = await captureMonitor(state.selectedMonitorIndex);
      if (state.localStream) state.localStream.getTracks().forEach(t => t.stop());
      state.localStream = fresh;
    } catch (err) {
      activity('Falha ao recapturar a tela: ' + err.message);
    }
    startHostCall();
    return;
  }
  if (msg.type === 'quality') {
    settings.quality = lib.normalizeQuality(msg.quality);
    persistConnectionState();
    $('quality-select').value = settings.quality;
    $('session-quality').value = settings.quality;
    resetAdaptiveFlow();
    applySenderQuality(state.mediaConn);
    return;
  }
  if (msg.type === 'switch-monitor') {
    const index = Number(msg.index) || 0;
    try {
      const newStream = await captureMonitor(index);
      const newTrack = newStream.getVideoTracks()[0];
      const sender = state.mediaConn && state.mediaConn.peerConnection
        .getSenders().find(s => s.track && s.track.kind === 'video');
      if (sender && newTrack) await sender.replaceTrack(newTrack);
      state.appliedFlowKey = '';
      applySenderQuality(state.mediaConn);
      if (state.localStream) state.localStream.getTracks().forEach(t => t.stop());
      state.localStream = newStream;
      $('monitor-select').value = String(index);
      sendData({ type: 'monitor-switched', index });
      activity('Monitor compartilhado alterado para ' + (state.monitors[index] || {}).name + '.');
    } catch (err) {
      sendData({ type: 'control-error', message: 'Falha ao trocar de monitor: ' + err.message });
    }
    return;
  }
  if (msg.type === 'restart-request') {
    const ok = await askConfirm(
      'Reiniciar este computador?',
      'O computador ' + lib.formatCode(state.remoteCode) +
      ' pediu para reiniciar este PC. A sessão será encerrada. Confirma o reinício em 10 segundos?'
    );
    sendData({ type: 'restart-answer', accepted: ok });
    if (ok && api && api.restartComputer) {
      activity('Reinício confirmado pelo dono. Reiniciando em 10 segundos…');
      setTimeout(() => api.restartComputer().catch(err => toast(err.message)), 800);
    }
    return;
  }
  if (msg.type === 'restart-answer') return; // tratado no visualizador abaixo
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(tab => {
    tab.classList.toggle('tab-active', tab.dataset.tab === name);
  });
  ['inicio', 'tela', 'arquivos'].forEach(tabName => {
    $('tab-' + tabName).classList.toggle('hidden', tabName !== name);
  });
}

function showSessionUi(role) {
  $('no-session').classList.add('hidden');
  $('tab-tela-badge').classList.remove('hidden');
  switchTab('tela'); // a tela do outro PC abre nesta aba do software
  $('session-title').textContent = role === 'host'
    ? 'Compartilhando sua tela com ' + lib.formatCode(state.remoteCode)
    : 'Controlando ' + lib.formatCode(state.remoteCode);
  const banner = $('session-banner');
  banner.classList.remove('hidden');
  $('session-banner-text').textContent = role === 'host'
    ? 'O computador ' + lib.formatCode(state.remoteCode) + ' está vendo sua tela' +
      (state.mode === 'unattended' ? ' (acesso automático)' : ' (aceite manual)') + '.'
    : 'Você está conectado ao computador ' + lib.formatCode(state.remoteCode) + '.';
  if (role === 'viewer') {
    $('video-placeholder').textContent = 'Conectado. Aguardando a imagem da tela do parceiro…';
    $('video-placeholder').classList.remove('hidden');
  }
  $('restart-btn').classList.toggle('hidden', role !== 'viewer');
  $('screenshot-btn').classList.toggle('hidden', role !== 'viewer');
  $('remote-monitor-select').disabled = role !== 'viewer';
  setPill('Sessão ativa', 'on');
  initFilePanelsForSession();
}

// Encerramento sincronizado: quem clica em Desconectar avisa o parceiro
// pelo canal confiável e espera a confirmação (timeout curto) antes de
// fechar os canais — assim o PC controlado encerra por completo na hora,
// sem sessão fantasma. Vale nos dois sentidos. Com a opção desligada,
// fecha só neste PC, sem o aviso sincronizado.
async function requestEndSession() {
  if (!state.role) { cleanupSession('local'); return; }
  const plan = lib.planSessionEnd({
    source: 'local', endBothSides: settings.endBothSides
  });
  const endId = lib.randomNonce();
  if (!state.endCoordinator.beginLocal(endId)) return; // clique repetido
  if (plan.notifyPeer && state.dataConn && state.dataConn.open) {
    const acked = await new Promise((resolve) => {
      state.endAckResolve = resolve;
      state.endAckTimer = setTimeout(() => {
        state.endAckResolve = null;
        resolve(false); // sem confirmação: encerra mesmo assim
      }, 1200);
      sendData({
        type: 'session-end', endId,
        fromRole: state.role, reason: 'user-disconnect'
      });
    });
    if (!acked) {
      activity('O parceiro não confirmou o encerramento a tempo; encerrando neste PC.');
    }
  }
  cleanupSession('local', endId, true);
}

// Limpeza completa e idempotente, igual nos dois lados e na queda do
// parceiro: para a tela, fecha canais/mouse, cancela transferências
// (apagando .parcial), some faixa/avisos e volta ao início.
function cleanupSession(source, endId, alreadyBegun) {
  const hadSession = !!state.role;
  // Canal fechando durante o encerramento que eu iniciei: quem clicou
  // termina a limpeza (com o log certo), sem encerrar duas vezes.
  if (hadSession && !alreadyBegun && source === 'peer-drop' &&
      state.endCoordinator.phase() === 'ending') return;
  if (hadSession && !alreadyBegun) {
    const began = source === 'remote'
      ? state.endCoordinator.beginRemote(endId)
      : state.endCoordinator.beginLocal(endId);
    if (!began && state.endCoordinator.phase() === 'ended') return;
  }
  if (!state.endCoordinator.finish() && !hadSession) {
    // Sem sessão (ex.: conexão recusada): só garante o estado inicial.
    state.endCoordinator.reset();
  }
  const plan = lib.planSessionEnd({
    source: source || 'local', endBothSides: settings.endBothSides
  });
  clearTimeout(state.endAckTimer);
  state.endAckResolve = null;
  abortAllTransfers('Sessão encerrada');
  resetRemotePanel();
  hideFileBrowseStrip();
  clearInterval(state.statsTimer);
  clearInterval(state.flowTimer);
  clearTimeout(state.pendingCallTimer);
  clearTimeout(state.mediaReadyTimer);
  if (state.pendingCall) { try { state.pendingCall.close(); } catch (_) {} }
  state.pendingCall = null;
  state.mediaRetries = 0;
  state.mediaFlowing = false;
  clearInterval(state.consentTimer);
  state.pendingConsent = null;
  state.pendingIncoming = null;
  state.connectFail = null;
  $('consent-modal').classList.add('hidden');
  hostPendingMove = null;
  hostInputQueue.length = 0;
  if (state.mouseConn) { try { state.mouseConn.close(); } catch (_) {} }
  state.mouseConn = null;
  state.adaptive = null;
  state.lastFlowStats = null;
  state.appliedFlowKey = '';
  hideLocalCursor();
  detachLocalPreview();
  state.hostFramesEncoded = 0;
  state.remoteMonitorSize = null;
  state.sessionStartedAt = 0;
  if (state.mediaConn) { try { state.mediaConn.close(); } catch (_) {} }
  if (state.dataConn) { try { state.dataConn.close(); } catch (_) {} }
  if (state.localStream) state.localStream.getTracks().forEach(t => t.stop());
  const video = $('remote-video');
  if (video.srcObject) video.srcObject.getTracks().forEach(t => t.stop());
  video.srcObject = null;
  $('video-placeholder').classList.remove('hidden');
  $('no-session').classList.remove('hidden');
  $('tab-tela-badge').classList.add('hidden');
  $('session-banner').classList.add('hidden');
  if (hadSession) activity(plan.logMessage);
  state.role = null;
  state.dataConn = null;
  state.mediaConn = null;
  state.localStream = null;
  state.remoteCode = null;
  state.mode = null;
  state.remotePermissions = null;
  state.connecting = false;
  $('connect-btn').disabled = false;
  switchTab('inicio');
  setPill(state.peerReady ? 'Pronto para receber e conectar' : 'Inicializando…', state.peerReady ? 'on' : 'wait');
  state.endCoordinator.reset(); // pronto para a próxima sessão
}

// Compatibilidade: chamadas antigas de limpeza sem sessão ativa.
function endSession() { cleanupSession('local'); }

// ---------- Entrada do visualizador (mouse/teclado) ----------
// Mouse rápido: movimentos coalescidos por frame de animação (só a
// posição mais recente, sem fila de eventos velhos) por um canal de
// dados sem ordem; cliques, roda e teclado vão pelo canal confiável,
// com sequência que invalida qualquer movimento anterior atrasado.
let mouseSeq = 0;
const viewerMouse = lib.createMouseCoalescer();
const hostMouse = lib.createMouseCoalescer();
let mouseRafPending = false;

function openMouseChannel(peerId) {
  if (!state.peer) return;
  try {
    // reliable:false no PeerJS = canal sem ordem (não espera o pacote
    // anterior); movimento velho que chegar depois é descartado pela
    // sequência no host.
    const conn = state.peer.connect(peerId, {
      reliable: false,
      metadata: { kind: 'mouse-move', fromCode: identity.code }
    });
    state.mouseConn = conn;
    conn.on('error', () => { /* movimentos caem para o canal confiável */ });
  } catch (_) { /* idem */ }
}

function handleMouseMoveMessage(msg) {
  if (state.role !== 'host' || !settings.allowControl || !api) return;
  if (!msg || msg.t !== 'm') return;
  if (!hostMouse.acceptRemote(Number(msg.s) || 0)) return; // velho: descarta
  queueHostMove({
    type: 'mouse', action: 'move',
    x: Math.min(1, Math.max(0, Number(msg.x) || 0)),
    y: Math.min(1, Math.max(0, Number(msg.y) || 0)),
    button: 0, deltaY: 0
  });
}

// Injeção no host sem atrasos: movimentos pendentes são substituídos
// pelo mais recente; cliques/teclas entram na fila em ordem.
let hostInputBusy = false;
let hostPendingMove = null;
const hostInputQueue = [];
function queueHostMove(input) {
  hostPendingMove = input;
  pumpHostInput();
}
function queueHostInput(input) {
  hostPendingMove = null; // posição final já vai no clique/roda
  hostInputQueue.push(input);
  pumpHostInput();
}
async function pumpHostInput() {
  if (hostInputBusy) return;
  const input = hostInputQueue.length ? hostInputQueue.shift() : hostPendingMove;
  if (!input) return;
  if (input === hostPendingMove) hostPendingMove = null;
  hostInputBusy = true;
  try {
    await api.injectInput(Object.assign({}, input, {
      bounds: state.hostBounds,
      scaleFactor: state.hostScale
    }));
  } catch (err) {
    sendData({ type: 'control-error', message: err.message });
    toast(err.message);
  }
  hostInputBusy = false;
  pumpHostInput();
}

function videoPoint(event) {
  const video = $('remote-video');
  // Sem imagem ainda (videoWidth=0), usa o tamanho do monitor remoto
  // informado no aceite: o mouse não morre junto com o vídeo.
  return lib.pointForVideo(
    event.clientX, event.clientY,
    video.getBoundingClientRect(), video.videoWidth, video.videoHeight,
    state.remoteMonitorSize
  );
}

// Cursor local imediato: segue o mouse sem esperar o vídeo voltar.
function moveLocalCursor(event) {
  const cursor = $('local-cursor');
  const wrap = $('video-wrap');
  if (!cursor || !wrap) return;
  const rect = wrap.getBoundingClientRect();
  cursor.style.transform = 'translate(' + (event.clientX - rect.left) + 'px,' +
    (event.clientY - rect.top) + 'px)';
  cursor.classList.remove('hidden');
}
function hideLocalCursor() {
  const cursor = $('local-cursor');
  if (cursor) cursor.classList.add('hidden');
}

function flushMouseMove() {
  mouseRafPending = false;
  const item = viewerMouse.take();
  if (!item || state.role !== 'viewer') return;
  const conn = state.mouseConn;
  const buffered = conn && conn.dataChannel ? conn.dataChannel.bufferedAmount : 0;
  if (conn && conn.open && buffered < 16384) {
    // Mensagem compacta: só sequência e posição arredondada.
    conn.send({ t: 'm', s: item.seq,
      x: Math.round(item.x * 10000) / 10000,
      y: Math.round(item.y * 10000) / 10000 });
  } else if (!conn || !conn.open) {
    // Sem o canal rápido, o movimento vai pelo confiável (coalescido).
    sendData({ type: 'input', input: {
      type: 'mouse', action: 'move', x: item.x, y: item.y,
      button: 0, deltaY: 0, seq: item.seq
    }});
  }
  // Buffer cheio: descarta este movimento; o próximo já traz posição nova.
}

function sendMouse(event, action) {
  if (state.role !== 'viewer') return;
  const point = videoPoint(event);
  if (!point) return;
  if (action === 'move') {
    mouseSeq += 1;
    viewerMouse.offer(mouseSeq, point.x, point.y);
    if (!mouseRafPending) {
      mouseRafPending = true;
      requestAnimationFrame(flushMouseMove);
    }
    return;
  }
  // Clique/arrastar/roda: confiável, em ordem, com a posição final.
  mouseSeq += 1;
  viewerMouse.barrier(mouseSeq);
  sendData({
    type: 'input',
    input: {
      type: 'mouse', action, x: point.x, y: point.y,
      button: event.button || 0, deltaY: event.deltaY || 0, seq: mouseSeq
    }
  });
}

function sendKey(event, action) {
  if (state.role !== 'viewer') return;
  event.preventDefault();
  mouseSeq += 1;
  viewerMouse.barrier(mouseSeq);
  sendData({ type: 'input', input: {
    type: 'key', action, key: event.key, seq: mouseSeq,
    ctrlKey: event.ctrlKey, altKey: event.altKey,
    shiftKey: event.shiftKey, metaKey: event.metaKey
  }});
}

function wireViewerInput() {
  const video = $('remote-video');
  video.addEventListener('mousemove', (e) => {
    if (state.role !== 'viewer') return;
    moveLocalCursor(e);
    sendMouse(e, 'move');
  });
  video.addEventListener('mouseleave', hideLocalCursor);
  video.addEventListener('mousedown', (e) => { video.focus(); moveLocalCursor(e); sendMouse(e, 'down'); });
  video.addEventListener('mouseup', (e) => sendMouse(e, 'up'));
  video.addEventListener('dblclick', (e) => sendMouse(e, 'doubleclick'));
  video.addEventListener('wheel', (e) => { e.preventDefault(); sendMouse(e, 'wheel'); }, { passive: false });
  video.addEventListener('contextmenu', (e) => e.preventDefault());
  video.tabIndex = 0;
  video.addEventListener('keydown', (e) => sendKey(e, 'down'));
  video.addEventListener('keyup', (e) => sendKey(e, 'up'));
}

// ---------- Estatísticas reais da conexão ----------
function startStats() {
  clearInterval(state.statsTimer);
  let lastBytes = 0, lastAt = Date.now();
  state.statsTimer = setInterval(async () => {
    const pc = state.mediaConn && state.mediaConn.peerConnection;
    if (!pc) return;
    try {
      const stats = await pc.getStats();
      let bitrate = 0, fps = 0, rtt = null, width = 0, height = 0, framesDecoded = 0;
      stats.forEach(report => {
        if (report.type === 'inbound-rtp' && report.kind === 'video') {
          const now = Date.now();
          if (lastBytes && report.bytesReceived >= lastBytes) {
            bitrate = Math.round(((report.bytesReceived - lastBytes) * 8) / ((now - lastAt) / 1000) / 1000);
          }
          lastBytes = report.bytesReceived || 0;
          lastAt = now;
          fps = report.framesPerSecond || 0;
          framesDecoded = report.framesDecoded || 0;
          width = report.frameWidth || 0;
          height = report.frameHeight || 0;
        }
        if (report.type === 'candidate-pair' && report.state === 'succeeded' && report.currentRoundTripTime != null) {
          rtt = Math.round(report.currentRoundTripTime * 1000);
        }
      });
      // Vigia: conectado sem frames = tela preta. Pede recuperação ao
      // host e mostra o problema, em vez de fingir que está ao vivo.
      if (!state.diagCodecLogged && framesDecoded > 0) {
        state.diagCodecLogged = true;
        let codecName = '', localType = '', remoteType = '';
        const candidates = {};
        stats.forEach(report => {
          if (report.type === 'codec') codecName = report.mimeType;
          if (report.type === 'local-candidate') candidates[report.id] = report.candidateType;
          if (report.type === 'remote-candidate') candidates[report.id] = report.candidateType;
        });
        stats.forEach(report => {
          if (report.type === 'candidate-pair' && report.state === 'succeeded') {
            localType = candidates[report.localCandidateId] || '';
            remoteType = candidates[report.remoteCandidateId] || '';
          }
        });
        diag('Primeiros frames decodificados: ' + framesDecoded + ', ' +
          width + '×' + height + (codecName ? ', codec ' + codecName : '') +
          (localType ? ', caminho ' + localType + '→' + remoteType : '') + '.');
      }
      const videoEl = $('remote-video');
      const decision = lib.mediaWatchdogDecision({
        elapsedMs: Date.now() - (state.mediaStartedAt || Date.now()),
        framesDecoded, videoWidth: videoEl.videoWidth,
        retries: state.mediaRetries
      });
      if (decision === 'ok') {
        if (!state.mediaFlowing) {
          state.mediaFlowing = true;
          state.mediaRetries = 0;
          $('video-placeholder').classList.add('hidden');
          setPill('Sessão ativa — tela ao vivo', 'on');
          activity('Tela do parceiro ao vivo (' + width + '×' + height + ').');
        }
      } else if (decision === 'restart') {
        state.mediaRetries += 1;
        state.mediaStartedAt = Date.now();
        $('video-placeholder').textContent =
          'Sem imagem da tela do parceiro. Tentando recuperar (' + state.mediaRetries + ' de 2)…';
        $('video-placeholder').classList.remove('hidden');
        setPill('Conectado, sem imagem — recuperando…', 'wait');
        diag('Sem frames após 6s (bytes recebidos: ' + lastBytes +
          ', vídeo ' + videoEl.videoWidth + '×' + videoEl.videoHeight +
          '); pedindo nova captura ao parceiro.');
        sendData({ type: 'media-restart-request' });
      } else if (decision === 'give-up' && !state.mediaFlowing) {
        $('video-placeholder').textContent =
          'Não foi possível receber a imagem da tela do parceiro. Desconecte e conecte de novo; se continuar, confira se o programa está aberto e a tela desbloqueada no outro PC.';
        $('video-placeholder').classList.remove('hidden');
        setPill('Conectado, sem imagem', 'off');
      }
      const qualityLabel = height >= 700 ? '720p' : height >= 430 ? '480p' : '';
      $('session-stats').textContent =
        (qualityLabel ? qualityLabel + ' • ' : '') +
        (width ? width + '×' + height + ' • ' : '') +
        (fps ? Math.round(fps) + ' fps • ' : '') +
        (bitrate ? bitrate.toLocaleString('pt-BR') + ' kbps • ' : '') +
        (rtt != null ? 'latência ' + rtt + ' ms' : '');
    } catch (_) { /* estatísticas são opcionais */ }
  }, 1000);
}

// ---------- Chat ----------
function addChatMessage(author, text) {
  const li = document.createElement('li');
  const strong = document.createElement('strong');
  strong.textContent = author + ': ';
  li.appendChild(strong);
  li.appendChild(document.createTextNode(text));
  $('chat-list').appendChild(li);
  $('chat-list').scrollTop = $('chat-list').scrollHeight;
}

// ---------- Arquivos: aba separada, até 1 GB por arquivo, em fluxo ----------
// Envio: lê o arquivo em fatias de 64 KB (file.slice), nunca inteiro na
// memória, com backpressure do canal de dados + janela de confirmação do
// receptor. Recebimento: grava em disco em fluxo pelo processo principal
// (arquivo .parcial, renomeado só após conferir tamanho e SHA-256).
const outgoingFiles = new Map(); // id -> {file, state, sent, acked, paused, canceled, startedAt}
const incomingFiles = new Map(); // id -> {name, size, received, paused, chain, startedAt}
const sendQueue = []; // ids aguardando a vez (um envio por vez)
let activeOutgoingId = null;

function activeTransferInfo() {
  for (const [id, f] of outgoingFiles) {
    if (f.state === 'sending' || f.state === 'waiting') {
      return { kind: 'out', id, label: 'Enviando em segundo plano: ' + f.name };
    }
  }
  for (const [id, f] of incomingFiles) {
    return { kind: 'in', id, label: 'Recebendo em segundo plano: ' + f.name };
  }
  return null;
}

function refreshFilesBadge() {
  const info = activeTransferInfo();
  $('tab-arquivos-badge').classList.toggle('hidden', !info);
  const strip = $('transfer-strip');
  if (strip) {
    strip.classList.toggle('hidden', !info);
    if (info) $('transfer-strip-text').textContent = '⇅ ' + info.label;
  }
}

async function logTransfer(entry) {
  if (api && api.transferLogAdd) {
    try {
      await api.transferLogAdd(Object.assign({ remoteCode: state.remoteCode }, entry));
      refreshTransferLog();
    } catch (_) {}
  }
}

async function refreshTransferLog() {
  const list = $('transfer-log');
  if (!list) return;
  if (!api || !api.transferLogList) {
    list.innerHTML = '<li class="hint">Registro disponível no aplicativo Windows.</li>';
    return;
  }
  const entries = await api.transferLogList();
  list.innerHTML = entries.length ? '' : '<li class="hint">Nenhuma transferência registrada.</li>';
  entries.forEach(entry => {
    const li = document.createElement('li');
    li.textContent = new Date(entry.at).toLocaleString('pt-BR') + ' — ' +
      (entry.direction === 'recebido' ? 'recebido' : 'enviado') + ': ' + entry.name +
      ' (' + lib.formatBytes(entry.size) + ') · código ' + entry.remoteCode +
      ' · ' + entry.status;
    list.appendChild(li);
  });
}

async function refreshDownloadFolder() {
  const el = $('download-folder');
  if (!el) return;
  if (!api || !api.fileFolderInfo) {
    el.textContent = 'Downloads/Acesso Remoto ON (no aplicativo Windows)';
    return;
  }
  const info = await api.fileFolderInfo();
  settings.downloadFolder = info.isDefault ? null : info.folder;
  el.textContent = info.folder + (info.isDefault ? ' (padrão)' : '');
}

// Dentro da sessão autorizada, selecionar/arrastar já envia em segundo
// plano — sem confirmação por arquivo e sem bloquear a tela remota.
function maybeAutoSend() {
  if (!state.role || !state.dataConn || !state.dataConn.open) return;
  if (state.role === 'host' && !settings.allowFiles) return;
  if (state.role === 'viewer' && state.remotePermissions &&
      state.remotePermissions.files === false) return;
  outgoingFiles.forEach((entry, id) => {
    if (entry.state === 'queued' && !sendQueue.includes(id)) sendQueue.push(id);
  });
  pumpSendQueue();
}

function fileRow(listId, datasetKey, id, name, size) {
  const li = document.createElement('li');
  li.dataset[datasetKey] = id;
  const head = document.createElement('div');
  head.className = 'file-row-head';
  const title = document.createElement('span');
  title.textContent = name + ' (' + lib.formatBytes(size) + ')';
  head.appendChild(title);
  const progress = document.createElement('progress');
  progress.className = 'file-progress';
  progress.max = 100;
  progress.value = 0;
  const status = document.createElement('div');
  status.className = 'file-status hint';
  status.textContent = 'Na fila';
  const actions = document.createElement('div');
  actions.className = 'file-actions';
  li.append(head, progress, status, actions);
  $(listId).prepend(li);
  return li;
}

function setFileRow(datasetKey, id, status, percent) {
  const row = document.querySelector('[data-' + datasetKey + '="' + id + '"]');
  if (!row) return;
  if (status) row.querySelector('.file-status').textContent = status;
  if (percent !== undefined) row.querySelector('.file-progress').value = percent;
}

function setFileActions(datasetKey, id, buttons) {
  const row = document.querySelector('[data-' + datasetKey + '="' + id + '"]');
  if (!row) return;
  const actions = row.querySelector('.file-actions');
  actions.innerHTML = '';
  buttons.forEach(({ label, onClick }) => {
    const btn = document.createElement('button');
    btn.className = 'btn btn-ghost btn-small';
    btn.type = 'button';
    btn.textContent = label;
    btn.onclick = onClick;
    actions.appendChild(btn);
  });
}

function progressText(verb, done, total, startedAt) {
  const info = lib.transferProgress(done, total, startedAt, Date.now());
  return {
    percent: info.percent,
    text: verb + ' ' + info.percent + '% — ' + lib.formatBytes(done) + ' de ' +
      lib.formatBytes(total) + ' • ' + lib.formatBytes(info.speedBps) + '/s • faltam ' +
      lib.formatEta(info.etaSec)
  };
}

// ----- Lado que envia -----
function newTransferId() {
  return 'f-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
}

// Pasta de destino no outro PC conforme o modo escolhido: a pasta
// aberta no painel remoto, ou null = pasta padrão de quem recebe.
function remoteDestFolder() {
  if ($('fm-dest-mode') && $('fm-dest-mode').value === 'default') return null;
  return fmRemote.path || null; // null também na lista de unidades
}
function localDestFolder() {
  if ($('fm-dest-mode') && $('fm-dest-mode').value === 'default') return null;
  return fmLocal.path || null;
}

function queueOutgoingFile(file, opts) {
  const options = opts || {};
  const id = options.id || newTransferId();
  const allowed = lib.isFileSizeAllowed(file.size);
  outgoingFiles.set(id, {
    name: file.name, size: file.size,
    source: { kind: 'browser', file },
    destFolder: options.destFolder !== undefined ? options.destFolder : remoteDestFolder(),
    pullId: options.pullId || null,
    state: allowed ? 'queued' : 'refused', sent: 0, acked: 0,
    paused: false, canceled: false, startedAt: 0
  });
  fileRow('file-queue', 'queue', id, file.name, file.size);
  if (allowed) {
    setFileRow('queue', id, state.role
      ? 'Na fila — envia em segundo plano, sem pedir autorização de novo'
      : 'Na fila — conecte-se para enviar', 0);
    maybeAutoSend();
  }
  if (!allowed) {
    setFileRow('queue', id, 'Recusado: maior que 1 GB — não será enviado', 0);
    toast('"' + file.name + '" tem ' + lib.formatBytes(file.size) +
      ' e passa do limite de 1 GB por arquivo.');
  }
  return id;
}

// Arquivo em disco escolhido num painel (meu PC, ou pedido do parceiro
// para receber um arquivo do painel remoto dele). A leitura é em fluxo
// pelo processo principal; o tamanho é conferido de novo ao abrir.
function queueOutgoingDiskFile(entryInfo, opts) {
  const options = opts || {};
  const id = options.id || newTransferId();
  const size = Number(entryInfo.size) || 0;
  const allowed = lib.isFileSizeAllowed(size);
  outgoingFiles.set(id, {
    name: entryInfo.name, size,
    source: { kind: 'disk', path: entryInfo.path },
    destFolder: options.destFolder !== undefined ? options.destFolder : remoteDestFolder(),
    pullId: options.pullId || null,
    state: allowed ? 'queued' : 'refused', sent: 0, acked: 0,
    paused: false, canceled: false, startedAt: 0
  });
  fileRow('file-queue', 'queue', id, entryInfo.name, size);
  if (allowed) {
    setFileRow('queue', id, state.role
      ? 'Na fila — envia em segundo plano, sem pedir autorização de novo'
      : 'Na fila — conecte-se para enviar', 0);
    maybeAutoSend();
  } else {
    setFileRow('queue', id, 'Recusado: maior que 1 GB — não será enviado', 0);
    toast('"' + entryInfo.name + '" passa do limite de 1 GB por arquivo.');
    if (options.pullId) {
      sendData({ type: 'file-pull-reject', id: options.pullId, reason: 'too-large' });
    }
  }
  return id;
}

function pumpSendQueue() {
  if (activeOutgoingId) return;
  while (sendQueue.length) {
    const id = sendQueue.shift();
    const entry = outgoingFiles.get(id);
    if (!entry || entry.state !== 'queued') continue;
    activeOutgoingId = id;
    entry.state = 'waiting';
    if (!entry.pullId && !entry.destFolder) entry.destFolder = remoteDestFolder();
    setFileRow('queue', id, 'Iniciando envio em segundo plano…', 0);
    sendData({
      type: 'file-offer', id, name: entry.name,
      size: entry.size, mime: 'application/octet-stream',
      destFolder: entry.destFolder || null,
      pullId: entry.pullId || null
    });
    refreshFilesBadge();
    return;
  }
}

function finishOutgoing(id, status, percent) {
  const entry = outgoingFiles.get(id);
  if (entry) {
    entry.state = 'done';
    if (entry.source && entry.source.kind === 'disk' && api && api.fileReadClose) {
      api.fileReadClose(id).catch(() => {});
    }
  }
  if (percent === 100) refreshRemotePanelIfOpen();
  if (activeOutgoingId === id) activeOutgoingId = null;
  setFileRow('queue', id, status, percent);
  setFileActions('queue', id, []);
  refreshFilesBadge();
  pumpSendQueue();
}

function onFileRejected(msg) {
  if (pullExpectations.has(msg.id)) {
    if (msg.reason === 'busy') {
      const item = pullExpectations.get(msg.id);
      if (activePullId === msg.id) activePullId = null;
      pullQueue.unshift(item);
      setTimeout(pumpPullQueue, 2000);
      return;
    }
    advancePullQueue(msg.id);
  }
  const reasons = {
    busy: 'O parceiro já está recebendo outro arquivo.',
    'too-large': 'Recusado pelo parceiro: maior que 1 GB.',
    'no-session': 'Sem sessão autorizada no parceiro — nada foi transferido.',
    'files-disabled': 'Transferência de arquivos desligada nas permissões do PC do parceiro.',
    'save-error': 'O parceiro não conseguiu gravar na pasta de destino.',
    unavailable: 'Recebimento indisponível no parceiro.'
  };
  finishOutgoing(msg.id, reasons[msg.reason] || 'Recusado pelo parceiro', 0);
}

function onFileAck(msg) {
  const entry = outgoingFiles.get(msg.id);
  if (entry) entry.acked = Math.max(entry.acked, Number(msg.received) || 0);
}

function onFileReceived(msg) {
  const entry = outgoingFiles.get(msg.id);
  if (!entry) return;
  logTransfer({
    name: entry.name, size: entry.size, direction: 'enviado',
    status: msg.ok ? 'concluído' : 'falhou'
  });
  if (msg.ok && entry.sha256 && msg.sha256 === entry.sha256) {
    finishOutgoing(msg.id, 'Enviado e conferido ✓ (SHA-256 igual nos dois PCs)', 100);
  } else if (msg.ok) {
    finishOutgoing(msg.id, 'Enviado ✓ — parceiro confirmou o tamanho', 100);
  } else {
    finishOutgoing(msg.id, 'Falha no parceiro: ' + (msg.message || 'erro ao gravar'), 0);
  }
}

async function startSendingFile(id) {
  const entry = outgoingFiles.get(id);
  if (!entry || entry.state !== 'waiting') return;
  entry.state = 'sending';
  entry.startedAt = Date.now();
  entry.sent = 0;
  entry.acked = 0;
  const file = { name: entry.name, size: entry.size };
  let plan = lib.chunkPlan(file.size, FILE_CHUNK_BYTES);
  setFileActions('queue', id, [
    { label: 'Pausar', onClick: () => pauseOutgoing(id, true) },
    { label: 'Cancelar', onClick: () => cancelOutgoing(id) }
  ]);
  try {
    if (entry.source.kind === 'disk') {
      if (!api || !api.fileReadOpen) throw new Error('Leitura em disco indisponível.');
      const opened = await api.fileReadOpen({ id, path: entry.source.path });
      entry.size = opened.size;
      file.size = opened.size;
      plan = lib.chunkPlan(file.size, FILE_CHUNK_BYTES);
    }
    if (api && api.fileHashStart) await api.fileHashStart(id);
    for (let index = 0; index < plan.count; index++) {
      while (entry.paused && !entry.canceled) {
        setFileRow('queue', id, 'Pausado — ' + lib.formatBytes(entry.sent) + ' de ' + lib.formatBytes(file.size));
        await new Promise(r => setTimeout(r, 200));
      }
      if (entry.canceled) return; // cancelOutgoing já avisou o parceiro
      if (!state.dataConn || !state.dataConn.open) throw new Error('Conexão encerrada durante o envio.');
      // Backpressure: buffer do canal + janela confirmada pelo receptor.
      while (!entry.canceled &&
             ((state.dataConn.dataChannel && state.dataConn.dataChannel.bufferedAmount > FILE_BUFFER_LIMIT) ||
              (entry.sent - entry.acked > FILE_WINDOW_BYTES))) {
        await new Promise(r => setTimeout(r, 25));
      }
      if (entry.canceled) return;
      const range = lib.chunkRange(file.size, index, FILE_CHUNK_BYTES);
      let bytes;
      if (entry.source.kind === 'disk') {
        bytes = await api.fileReadChunk(id, range.start, range.length);
        if (!(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
      } else {
        bytes = new Uint8Array(
          await entry.source.file.slice(range.start, range.end).arrayBuffer());
      }
      if (api && api.fileHashUpdate) await api.fileHashUpdate(id, bytes);
      sendData({
        type: 'file-chunk', id, seq: index,
        data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
      });
      entry.sent += bytes.byteLength;
      const info = progressText('Enviando', entry.sent, file.size, entry.startedAt);
      setFileRow('queue', id, info.text, info.percent);
    }
    if (entry.canceled) return;
    if (api && api.fileHashFinish) {
      entry.sha256 = (await api.fileHashFinish(id)).sha256;
    }
    sendData({ type: 'file-done', id, size: file.size, sha256: entry.sha256 || null });
    setFileRow('queue', id, 'Enviado — aguardando o parceiro conferir…', 100);
    setFileActions('queue', id, []);
  } catch (err) {
    sendData({ type: 'file-cancel', id, reason: 'send-error' });
    finishOutgoing(id, 'Erro no envio: ' + err.message, 0);
  }
}

function pauseOutgoing(id, paused) {
  const entry = outgoingFiles.get(id);
  if (!entry || entry.state !== 'sending') return;
  entry.paused = paused;
  sendData({ type: paused ? 'file-pause' : 'file-resume', id });
  setFileActions('queue', id, [
    { label: paused ? 'Retomar' : 'Pausar', onClick: () => pauseOutgoing(id, !paused) },
    { label: 'Cancelar', onClick: () => cancelOutgoing(id) }
  ]);
}

function cancelOutgoing(id) {
  const entry = outgoingFiles.get(id);
  if (!entry) return;
  entry.canceled = true;
  sendData({ type: 'file-cancel', id, reason: 'canceled-by-sender' });
  finishOutgoing(id, 'Cancelado por você', 0);
}

// ----- Lado que recebe -----
async function handleFileOffer(msg) {
  const reject = (reason) => sendData({ type: 'file-reject', id: msg.id, reason });
  // Sem autorização por arquivo: a sessão remota já foi autorizada
  // (aceite manual ou senha de acesso automático). Salvaguardas que
  // continuam: sessão ativa e permissão de arquivos do host ligada.
  if (!state.role || !state.dataConn || !state.dataConn.open) return reject('no-session');
  if (!settings.allowFiles) {
    activity('Arquivo recusado: transferência desligada nas suas permissões.');
    return reject('files-disabled');
  }
  if (!lib.isFileSizeAllowed(msg.size)) {
    toast('Arquivo recusado: "' + msg.name + '" passa do limite de 1 GB.');
    return reject('too-large');
  }
  if (incomingFiles.size > 0) return reject('busy');
  if (!api || !api.fileReceiveStart) {
    toast('Recebimento em disco disponível no aplicativo Windows.');
    return reject('unavailable');
  }
  // Destino: pasta aberta no meu painel (quando eu pedi o arquivo pelo
  // painel remoto) ou pasta indicada por quem envia; sem indicação,
  // a pasta padrão configurada. Sem diálogo por arquivo.
  const expectation = pullExpectations.get(msg.pullId || msg.id);
  const destFolder = expectation ? expectation.destFolder
    : (msg.destFolder ? lib.normalizeWindowsPath(msg.destFolder) : null);
  if (msg.destFolder && !destFolder && !expectation) return reject('save-error');
  let started;
  try {
    started = await api.fileReceiveStart({
      id: msg.id, name: msg.name, size: msg.size, folder: destFolder
    });
  } catch (err) {
    toast(err.message);
    if (expectation) advancePullQueue(msg.pullId || msg.id);
    return reject('save-error');
  }
  incomingFiles.set(msg.id, {
    name: started.name || lib.sanitizeFileName(msg.name), size: Number(msg.size) || 0,
    received: 0, paused: false, chain: Promise.resolve(),
    startedAt: Date.now(), path: started.path
  });
  fileRow('file-received', 'received', msg.id, started.name || lib.sanitizeFileName(msg.name), msg.size);
  setFileRow('received', msg.id, 'Recebendo em segundo plano… salvando em ' + started.path, 0);
  setFileActions('received', msg.id, [
    { label: 'Pausar', onClick: () => pauseIncoming(msg.id, true) },
    { label: 'Cancelar', onClick: () => cancelIncoming(msg.id) }
  ]);
  activity('Recebendo arquivo em segundo plano: ' + (started.name || msg.name) +
    ' (' + lib.formatBytes(msg.size) + ').');
  refreshFilesBadge();
  sendData({ type: 'file-accept', id: msg.id });
}

function pauseIncoming(id, paused) {
  const entry = incomingFiles.get(id);
  if (!entry) return;
  entry.paused = paused;
  sendData({ type: paused ? 'file-pause' : 'file-resume', id });
  setFileRow('received', id, paused ? 'Pausado por você' : 'Recebendo…');
  setFileActions('received', id, [
    { label: paused ? 'Retomar' : 'Pausar', onClick: () => pauseIncoming(id, !paused) },
    { label: 'Cancelar', onClick: () => cancelIncoming(id) }
  ]);
}

async function cancelIncoming(id) {
  const entry = incomingFiles.get(id);
  if (!entry) return;
  incomingFiles.delete(id);
  sendData({ type: 'file-cancel', id, reason: 'canceled-by-receiver' });
  if (api && api.fileReceiveAbort) await api.fileReceiveAbort(id).catch(() => {});
  setFileRow('received', id, 'Cancelado por você — arquivo parcial apagado', 0);
  setFileActions('received', id, []);
  refreshFilesBadge();
  advancePullQueue(id);
}

function receiveFileChunk(msg) {
  const entry = incomingFiles.get(msg.id);
  if (!entry) return;
  // Fila sequencial: grava na ordem, sem acumular o arquivo na memória.
  entry.chain = entry.chain.then(async () => {
    if (!incomingFiles.has(msg.id)) return;
    const bytes = msg.data instanceof ArrayBuffer ? new Uint8Array(msg.data)
      : ArrayBuffer.isView(msg.data) ? new Uint8Array(msg.data.buffer, msg.data.byteOffset, msg.data.byteLength)
      : null;
    if (!bytes) throw new Error('Pedaço recebido em formato inválido.');
    const result = await api.fileReceiveChunk(msg.id, bytes);
    entry.received = result.received;
    const info = progressText('Recebendo', entry.received, entry.size, entry.startedAt);
    setFileRow('received', msg.id, info.text, info.percent);
    sendData({ type: 'file-ack', id: msg.id, received: entry.received });
  }).catch(async (err) => {
    incomingFiles.delete(msg.id);
    if (api && api.fileReceiveAbort) await api.fileReceiveAbort(msg.id).catch(() => {});
    sendData({ type: 'file-error', id: msg.id, message: err.message });
    setFileRow('received', msg.id, 'Erro ao receber: ' + err.message + ' — parcial apagado', 0);
    setFileActions('received', msg.id, []);
    refreshFilesBadge();
  });
}

async function finishReceivedFile(msg) {
  const entry = incomingFiles.get(msg.id);
  if (!entry) return;
  await entry.chain; // espera gravar o último pedaço
  if (!incomingFiles.has(msg.id)) return;
  incomingFiles.delete(msg.id);
  try {
    const result = await api.fileReceiveFinish(msg.id);
    const hashOk = !msg.sha256 || msg.sha256 === result.sha256;
    logTransfer({
      name: entry.name, size: result.size, direction: 'recebido',
      status: hashOk ? 'concluído' : 'integridade não confere'
    });
    if (!hashOk) {
      setFileRow('received', msg.id,
        'Recebido, mas a integridade NÃO confere (SHA-256 diferente). Confira o arquivo: ' + result.path, 100);
      sendData({ type: 'file-received', id: msg.id, ok: false, message: 'integridade não confere' });
    } else {
      setFileRow('received', msg.id,
        'Recebido e conferido ✓ (' + lib.formatBytes(result.size) + ') — salvo em ' + result.path, 100);
      sendData({ type: 'file-received', id: msg.id, ok: true, sha256: result.sha256 });
      toast('Arquivo recebido: ' + entry.name);
    }
  } catch (err) {
    setFileRow('received', msg.id, 'Erro ao finalizar: ' + err.message, 0);
    sendData({ type: 'file-received', id: msg.id, ok: false, message: err.message });
  }
  setFileActions('received', msg.id, []);
  refreshFilesBadge();
  refreshLocalPanelIfOpen();
  advancePullQueue(msg.id);
}

// ----- Pausa/cancelamento vindos do parceiro -----
function onRemoteFilePause(msg, paused) {
  const outgoing = outgoingFiles.get(msg.id);
  if (outgoing && outgoing.state === 'sending') {
    outgoing.paused = paused;
    setFileRow('queue', msg.id, paused ? 'Pausado pelo parceiro' : 'Enviando…');
    return;
  }
  const incoming = incomingFiles.get(msg.id);
  if (incoming) {
    incoming.paused = paused;
    setFileRow('received', msg.id, paused ? 'Envio pausado pelo parceiro' : 'Recebendo…');
  }
}

async function onRemoteFileCancel(msg) {
  const outgoing = outgoingFiles.get(msg.id);
  if (outgoing && (outgoing.state === 'sending' || outgoing.state === 'waiting')) {
    outgoing.canceled = true;
    finishOutgoing(msg.id, 'Cancelado pelo parceiro', 0);
    return;
  }
  if (incomingFiles.has(msg.id)) {
    incomingFiles.delete(msg.id);
    if (api && api.fileReceiveAbort) await api.fileReceiveAbort(msg.id).catch(() => {});
    setFileRow('received', msg.id, 'Cancelado pelo parceiro — arquivo parcial apagado', 0);
    setFileActions('received', msg.id, []);
    refreshFilesBadge();
    advancePullQueue(msg.id);
  }
}

function onRemoteFileError(msg) {
  const outgoing = outgoingFiles.get(msg.id);
  if (outgoing && outgoing.state === 'sending') {
    outgoing.canceled = true;
    finishOutgoing(msg.id, 'Erro no parceiro: ' + (msg.message || 'falha ao gravar'), 0);
  }
}

// Sessão caiu/encerrou: nada fica "completo" pela metade.
function abortAllTransfers(reason) {
  outgoingFiles.forEach((entry, id) => {
    if (entry.state === 'sending' || entry.state === 'waiting' || entry.state === 'queued') {
      entry.canceled = true;
      entry.state = 'done';
      if (entry.source && entry.source.kind === 'disk' && api && api.fileReadClose) {
        api.fileReadClose(id).catch(() => {});
      }
      setFileRow('queue', id, reason + ' — envio interrompido', 0);
      setFileActions('queue', id, []);
    }
  });
  sendQueue.length = 0;
  activeOutgoingId = null;
  incomingFiles.forEach((entry, id) => {
    if (api && api.fileReceiveAbort) api.fileReceiveAbort(id).catch(() => {});
    setFileRow('received', id, reason + ' — arquivo parcial apagado', 0);
    setFileActions('received', id, []);
  });
  incomingFiles.clear();
  pullQueue.length = 0;
  pullExpectations.clear();
  activePullId = null;
  refreshFilesBadge();
}

// ---------- Gerenciador de arquivos: pastas dos dois computadores ----------
// Painel esquerdo navega neste PC (processo principal); painel direito
// pede a listagem ao parceiro pelo canal confiável. Enviar usa o motor
// existente (1 GB, pedaços, segundo plano, hash, .parcial); receber um
// arquivo do painel remoto é um pedido (file-pull) e o parceiro envia
// pelo mesmo motor. Só ver/enviar/receber: nada de apagar, renomear
// ou executar arquivo remoto.
const fmLocal = {
  path: null, parent: null, entries: [], total: 0, offset: 0,
  hasMore: false, history: [], selected: new Set(), loaded: false, loading: false
};
const fmRemote = {
  path: null, parent: null, entries: [], total: 0, offset: 0,
  hasMore: false, history: [], selected: new Set(), loaded: false, loading: false
};
const pendingFsLists = new Map(); // reqId -> {resolve, reject, timer}
const pullQueue = []; // {id, path, name, size, destFolder} aguardando a vez
const pullExpectations = new Map(); // id -> item da fila de recebimento
let activePullId = null;
let fmPlaces = null;
let fileBrowseTimer = null;

function fmSetStatus(text) {
  const el = $('fm-status');
  if (el) el.textContent = text || '';
}

function showFileBrowseStrip(pathLabel) {
  const strip = $('file-browse-strip');
  if (!strip) return;
  $('file-browse-text').textContent =
    '👁 O parceiro está navegando nas pastas deste PC' +
    (pathLabel ? ': ' + pathLabel : '') + '.';
  strip.classList.remove('hidden');
  clearTimeout(fileBrowseTimer);
  fileBrowseTimer = setTimeout(hideFileBrowseStrip, 20000);
}
function hideFileBrowseStrip() {
  const strip = $('file-browse-strip');
  if (strip) strip.classList.add('hidden');
  clearTimeout(fileBrowseTimer);
}

function formatEntryDate(mtime) {
  if (!mtime) return '—';
  const d = new Date(mtime);
  return d.toLocaleDateString('pt-BR') + ' ' +
    d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
}

function renderFmPanel(side) {
  const panel = side === 'local' ? fmLocal : fmRemote;
  const list = $('fm-' + side + '-list');
  const pathInput = $('fm-' + side + '-path');
  const info = $('fm-' + side + '-info');
  pathInput.value = panel.path || '';
  pathInput.placeholder = side === 'remote' && !state.role
    ? 'Conecte-se para ver as pastas do outro PC'
    : 'Unidades';
  list.innerHTML = '';
  if (!panel.entries.length) {
    const li = document.createElement('li');
    li.className = 'fm-empty';
    li.textContent = panel.loading ? 'Carregando…'
      : (side === 'remote' && !state.role
        ? 'Sem sessão ativa.'
        : 'Pasta vazia.');
    list.appendChild(li);
  }
  panel.entries.forEach((entry, index) => {
    const li = document.createElement('li');
    li.className = 'fm-entry' + (panel.selected.has(entry.path) ? ' selected' : '');
    li.title = entry.path;
    const name = document.createElement('span');
    name.className = 'fm-name';
    name.textContent = (entry.type === 'dir' ? '📁 ' : '📄 ') + entry.name;
    const size = document.createElement('span');
    size.className = 'fm-size';
    size.textContent = entry.type === 'dir' ? '—' : lib.formatBytes(entry.size);
    const date = document.createElement('span');
    date.className = 'fm-date';
    date.textContent = formatEntryDate(entry.mtime);
    li.append(name, size, date);
    li.onclick = (event) => {
      if (event.ctrlKey || event.metaKey) {
        if (panel.selected.has(entry.path)) panel.selected.delete(entry.path);
        else panel.selected.add(entry.path);
      } else if (event.shiftKey && panel._lastIndex !== undefined) {
        const [a, b] = [Math.min(panel._lastIndex, index), Math.max(panel._lastIndex, index)];
        panel.selected.clear();
        panel.entries.slice(a, b + 1).forEach(e => panel.selected.add(e.path));
      } else {
        panel.selected.clear();
        panel.selected.add(entry.path);
      }
      panel._lastIndex = index;
      renderFmPanel(side);
    };
    li.ondblclick = () => {
      if (entry.type === 'dir') navigateFm(side, entry.path, true);
      else if (side === 'local') sendSelectedLocalFiles([entry]);
      else receiveSelectedRemoteFiles([entry]);
    };
    list.appendChild(li);
  });
  const where = panel.path || 'Unidades';
  info.textContent = panel.loading ? 'Carregando ' + where + '…'
    : where + ' — mostrando ' + panel.entries.length + ' de ' + panel.total +
      ' itens' + (panel.selected.size ? ' · ' + panel.selected.size + ' selecionado(s)' : '');
  $('fm-' + side + '-more').classList.toggle('hidden', !panel.hasMore);
  $('fm-' + side + '-back').disabled = !panel.history.length;
  $('fm-' + side + '-up').disabled = !panel.path;
}

async function loadLocalPanel(path, offset) {
  if (!api || !api.fsList) {
    $('fm-local-info').textContent = 'Navegação de pastas disponível no aplicativo Windows.';
    return;
  }
  fmLocal.loading = true;
  renderFmPanel('local');
  try {
    const result = await api.fsList({
      path: path === undefined ? fmLocal.path : path,
      offset: offset || 0, limit: lib.DIR_PAGE_SIZE
    });
    applyFmResult('local', result, offset || 0);
  } catch (err) {
    fmLocal.loading = false;
    $('fm-local-info').textContent = err.message;
    toast(err.message);
    renderFmPanel('local');
  }
}

function applyFmResult(side, result, offset) {
  const panel = side === 'local' ? fmLocal : fmRemote;
  const entries = (result.entries || []).map(e => lib.normalizeDirEntry(e)).filter(Boolean);
  panel.entries = offset > 0 ? panel.entries.concat(entries) : entries;
  panel.path = result.path || null;
  panel.parent = result.parent || null;
  panel.total = Number(result.total) || entries.length;
  panel.offset = Number(result.offset) || 0;
  panel.nextOffset = panel.offset + entries.length;
  panel.hasMore = !!result.hasMore;
  panel.loaded = true;
  panel.loading = false;
  if (!offset) panel.selected.clear();
  renderFmPanel(side);
}

function requestRemoteList(path, offset) {
  return new Promise((resolve, reject) => {
    if (!state.role || !state.dataConn || !state.dataConn.open) {
      return reject(new Error('Sem sessão ativa para ver as pastas do outro PC.'));
    }
    const reqId = 'ls-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
    const timer = setTimeout(() => {
      pendingFsLists.delete(reqId);
      reject(new Error('O parceiro não respondeu à listagem de pastas.'));
    }, 20000);
    pendingFsLists.set(reqId, { resolve, reject, timer });
    sendData({
      type: 'fs-list-request', reqId,
      path: path === undefined ? fmRemote.path : path,
      offset: offset || 0, limit: lib.DIR_PAGE_SIZE
    });
  });
}

async function loadRemotePanel(path, offset) {
  if (!state.role) { renderFmPanel('remote'); return; }
  if (state.remotePermissions && state.remotePermissions.files === false) {
    fmRemote.entries = [];
    fmRemote.loaded = false;
    renderFmPanel('remote');
    $('fm-remote-info').textContent =
      'Transferência de arquivos desligada nas permissões do PC do parceiro — nada é listado.';
    return;
  }
  fmRemote.loading = true;
  renderFmPanel('remote');
  try {
    const result = await requestRemoteList(path, offset || 0);
    applyFmResult('remote', result, offset || 0);
  } catch (err) {
    fmRemote.loading = false;
    renderFmPanel('remote');
    $('fm-remote-info').textContent = err.message;
    toast(err.message);
  }
}

function navigateFm(side, path, pushHistory) {
  const panel = side === 'local' ? fmLocal : fmRemote;
  if (pushHistory && panel.loaded) panel.history.push(panel.path);
  if (side === 'local') loadLocalPanel(path, 0);
  else loadRemotePanel(path, 0);
}

function refreshLocalPanelIfOpen() {
  if (fmLocal.loaded) loadLocalPanel(fmLocal.path, 0);
}
function refreshRemotePanelIfOpen() {
  if (state.role && fmRemote.loaded) loadRemotePanel(fmRemote.path, 0);
}
function refreshRemotePanelAfterPermissions() {
  if (!state.role) return;
  if (state.remotePermissions && state.remotePermissions.files === false) {
    loadRemotePanel(fmRemote.path, 0); // mostra o aviso, sem listar
  } else {
    loadRemotePanel(fmRemote.loaded ? fmRemote.path : null, 0);
  }
}

async function initFilePanelsForSession() {
  if (!fmLocal.loaded) {
    if (api && api.fsPlaces) {
      try { fmPlaces = await api.fsPlaces(); } catch (_) {}
    }
    loadLocalPanel(fmPlaces ? fmPlaces.home : null, 0);
  }
  fmRemote.history = [];
  loadRemotePanel(null, 0); // começa nas unidades do outro PC
}

function resetRemotePanel() {
  pendingFsLists.forEach(p => { clearTimeout(p.timer); p.reject(new Error('Sessão encerrada.')); });
  pendingFsLists.clear();
  pendingFsPlaces.forEach(p => { clearTimeout(p.timer); p.reject(new Error('Sessão encerrada.')); });
  pendingFsPlaces.clear();
  Object.assign(fmRemote, {
    path: null, parent: null, entries: [], total: 0, offset: 0,
    hasMore: false, history: [], loaded: false, loading: false
  });
  fmRemote.selected.clear();
  renderFmPanel('remote');
}

// Lado que responde: só com sessão autorizada e permissão de arquivos
// ligada neste PC. Indicador visível enquanto o parceiro navega.
async function handleFsListRequest(msg) {
  const reply = (payload) => sendData(Object.assign(
    { type: 'fs-list-response', reqId: msg.reqId }, payload));
  if (!state.role || !state.dataConn || !state.dataConn.open) {
    return reply({ ok: false, error: 'Sem sessão autorizada — nada foi listado.' });
  }
  if (!settings.allowFiles) {
    activity('Listagem de pastas recusada: transferência desligada nas suas permissões.');
    return reply({
      ok: false,
      error: 'Transferência de arquivos desligada nas permissões do PC do parceiro — nada é listado.'
    });
  }
  const valid = lib.validateListRequest(msg);
  if (!valid) return reply({ ok: false, error: 'Caminho inválido para listagem.' });
  if (!api || !api.fsList) return reply({ ok: false, error: 'Listagem indisponível neste PC.' });
  showFileBrowseStrip(valid.path || 'Unidades');
  try {
    const result = await api.fsList(valid);
    activity('Parceiro listou a pasta: ' + (result.path || 'Unidades'));
    reply(Object.assign({ ok: true }, result));
  } catch (err) {
    reply({ ok: false, error: err.message });
  }
}

async function handleFsPlacesRequest(msg) {
  const reply = (payload) => sendData(Object.assign(
    { type: 'fs-places-response', reqId: msg.reqId }, payload));
  if (!state.role || !settings.allowFiles) {
    return reply({ ok: false, error: 'Transferência de arquivos desligada nas permissões do PC do parceiro.' });
  }
  if (!api || !api.fsPlaces) return reply({ ok: false, error: 'Indisponível neste PC.' });
  showFileBrowseStrip('pasta do usuário');
  try {
    reply(Object.assign({ ok: true }, await api.fsPlaces()));
  } catch (err) {
    reply({ ok: false, error: err.message });
  }
}

const pendingFsPlaces = new Map();
function requestRemotePlaces() {
  return new Promise((resolve, reject) => {
    if (!state.role || !state.dataConn || !state.dataConn.open) {
      return reject(new Error('Conecte-se para ver as pastas do outro PC.'));
    }
    const reqId = 'pl-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
    const timer = setTimeout(() => {
      pendingFsPlaces.delete(reqId);
      reject(new Error('O parceiro não respondeu.'));
    }, 15000);
    pendingFsPlaces.set(reqId, { resolve, reject, timer });
    sendData({ type: 'fs-places-request', reqId });
  });
}
function onFsPlacesResponse(msg) {
  const pending = pendingFsPlaces.get(msg.reqId);
  if (!pending) return;
  pendingFsPlaces.delete(msg.reqId);
  clearTimeout(pending.timer);
  if (msg.ok) pending.resolve(msg);
  else pending.reject(new Error(msg.error || 'Falha ao obter a pasta do usuário remoto.'));
}

function onFsListResponse(msg) {
  const pending = pendingFsLists.get(msg.reqId);
  if (!pending) return;
  pendingFsLists.delete(msg.reqId);
  clearTimeout(pending.timer);
  if (msg.ok) pending.resolve(msg);
  else pending.reject(new Error(msg.error || 'Falha ao listar as pastas do parceiro.'));
}

// ----- Enviar (meu painel -> pasta aberta no remoto) -----
function selectedEntries(side) {
  const panel = side === 'local' ? fmLocal : fmRemote;
  return panel.entries.filter(e => panel.selected.has(e.path));
}

function ensureCanTransfer() {
  if (!state.role || !state.dataConn || !state.dataConn.open) {
    switchTab('inicio');
    toast('Conecte-se a um computador primeiro (aba Início) para transferir arquivos.');
    return false;
  }
  if (!settings.allowFiles) {
    toast('Transferência de arquivos desligada nas suas permissões.');
    return false;
  }
  if (state.remotePermissions && state.remotePermissions.files === false) {
    toast('Transferência de arquivos desligada nas permissões do PC do parceiro.');
    return false;
  }
  return true;
}

function sendSelectedLocalFiles(entries) {
  const files = (entries || selectedEntries('local')).filter(e => e.type === 'file');
  if (!files.length) return toast('Selecione ao menos um arquivo no painel Meu computador.');
  if (!ensureCanTransfer()) return;
  const dest = remoteDestFolder();
  files.forEach(entry => queueOutgoingDiskFile(entry, { destFolder: dest }));
  fmSetStatus(files.length + ' arquivo(s) na fila para ' +
    (dest || 'a pasta padrão do parceiro') + ' — envio em segundo plano.');
}

// ----- Receber (painel remoto -> pasta aberta neste PC) -----
function receiveSelectedRemoteFiles(entries) {
  const files = (entries || selectedEntries('remote')).filter(e => e.type === 'file');
  if (!files.length) return toast('Selecione ao menos um arquivo no painel Computador remoto.');
  if (!ensureCanTransfer()) return;
  const dest = localDestFolder();
  files.forEach(entry => {
    const item = {
      id: newTransferId(), path: entry.path, name: entry.name,
      size: entry.size, destFolder: dest
    };
    pullQueue.push(item);
    pullExpectations.set(item.id, item);
  });
  fmSetStatus(files.length + ' arquivo(s) pedidos ao parceiro para ' +
    (dest || 'a pasta padrão deste PC') + ' — recebimento em segundo plano.');
  pumpPullQueue();
}

function pumpPullQueue() {
  if (activePullId || !pullQueue.length) return;
  if (!state.role || !state.dataConn || !state.dataConn.open) return;
  const item = pullQueue.shift();
  activePullId = item.id;
  sendData({ type: 'file-pull', id: item.id, path: item.path });
}

function advancePullQueue(id) {
  if (!pullExpectations.has(id) && activePullId !== id) return;
  pullExpectations.delete(id);
  if (activePullId === id) activePullId = null;
  pumpPullQueue();
}

function onFilePullRejected(msg) {
  const reasons = {
    'no-session': 'Sem sessão autorizada no parceiro — nada foi transferido.',
    'files-disabled': 'Transferência de arquivos desligada nas permissões do PC do parceiro.',
    'too-large': 'Recusado pelo parceiro: maior que 1 GB.',
    'not-found': 'Arquivo não encontrado no PC do parceiro.',
    'not-file': 'Só é possível receber arquivos, não pastas.'
  };
  toast(reasons[msg.reason] || ('Pedido recusado pelo parceiro: ' + (msg.message || msg.reason || 'erro')));
  advancePullQueue(msg.id);
}

// Lado que envia o arquivo pedido: valida sessão/permissão/caminho e
// entra na mesma fila de envio (segundo plano, sem confirmação nova).
async function handleFilePull(msg) {
  const reject = (reason, message) =>
    sendData({ type: 'file-pull-reject', id: msg.id, reason, message });
  if (!state.role || !state.dataConn || !state.dataConn.open) return reject('no-session');
  if (!settings.allowFiles) {
    activity('Pedido de arquivo recusado: transferência desligada nas suas permissões.');
    return reject('files-disabled');
  }
  const valid = lib.normalizeWindowsPath(msg.path);
  if (!valid) return reject('not-found', 'Caminho inválido.');
  if (!api || !api.fsStat) return reject('not-found', 'Leitura indisponível neste PC.');
  showFileBrowseStrip(valid);
  let info;
  try {
    info = await api.fsStat(valid);
  } catch (err) {
    return reject('not-found', err.message);
  }
  if (info.type !== 'file') return reject('not-file');
  if (!lib.isFileSizeAllowed(info.size)) return reject('too-large');
  activity('Parceiro pediu o arquivo: ' + info.path);
  queueOutgoingDiskFile(info, { id: msg.id, pullId: msg.id, destFolder: null });
}

function wireFileManager() {
  const wireSide = (side) => {
    const panel = side === 'local' ? fmLocal : fmRemote;
    const load = side === 'local' ? loadLocalPanel : loadRemotePanel;
    $('fm-' + side + '-back').onclick = () => {
      if (!panel.history.length) return;
      load(panel.history.pop(), 0);
    };
    $('fm-' + side + '-up').onclick = () => {
      if (!panel.path) return;
      navigateFm(side, panel.parent, true);
    };
    $('fm-' + side + '-drives').onclick = () => navigateFm(side, null, true);
    $('fm-' + side + '-home').onclick = async () => {
      if (side === 'local') {
        if (!fmPlaces && api && api.fsPlaces) {
          try { fmPlaces = await api.fsPlaces(); } catch (_) {}
        }
        navigateFm(side, fmPlaces ? fmPlaces.home : null, true);
      } else {
        if (!state.role) return toast('Conecte-se para ver as pastas do outro PC.');
        try {
          const places = await requestRemotePlaces();
          navigateFm(side, places.home || null, true);
        } catch (err) { toast(err.message); }
      }
    };
    $('fm-' + side + '-refresh').onclick = () => load(panel.path, 0);
    $('fm-' + side + '-more').onclick = () =>
      load(panel.path, panel.nextOffset || panel.entries.length);
    const go = () => {
      const typed = $('fm-' + side + '-path').value.trim();
      if (!typed) return navigateFm(side, null, true);
      const valid = lib.normalizeWindowsPath(typed);
      if (!valid) return toast('Caminho inválido. Use algo como C:\\Users\\Nome\\Downloads');
      navigateFm(side, valid, true);
    };
    $('fm-' + side + '-go').onclick = go;
    $('fm-' + side + '-path').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') go();
    });
  };
  wireSide('local');
  wireSide('remote');
  $('fm-send').onclick = () => sendSelectedLocalFiles();
  $('fm-receive').onclick = () => receiveSelectedRemoteFiles();
  $('file-browse-disconnect').onclick = () => requestEndSession();
  renderFmPanel('local');
  renderFmPanel('remote');
  if (api && api.fsPlaces) {
    api.fsPlaces().then(places => {
      fmPlaces = places;
      if (!fmLocal.loaded) loadLocalPanel(places.home, 0);
    }).catch(() => loadLocalPanel(null, 0));
  }
}

// ---------- Confirmação genérica ----------
function askConfirm(title, text) {
  return new Promise(resolve => {
    $('confirm-title').textContent = title;
    $('confirm-text').textContent = text;
    $('confirm-modal').classList.remove('hidden');
    state.confirmResolver = resolve;
  });
}
function resolveConfirm(value) {
  $('confirm-modal').classList.add('hidden');
  if (state.confirmResolver) state.confirmResolver(value);
  state.confirmResolver = null;
}

// ---------- Favoritos e recentes ----------
// Favorito: nome + código (+ senha de acesso automático somente se o
// usuário marcar "salvar senha" — gravada criptografada neste PC).
// Clicar no favorito conecta direto; sem senha salva, pede a senha num
// modal rápido e já conecta.
function connectFavorite(favorite) {
  const plan = lib.favoriteConnectPlan(favorite);
  if (plan.action === 'invalid') return toast('Favorito inválido.');
  if (plan.action === 'connect') {
    toast('Conectando ao favorito ' + (favorite.name || lib.formatCode(plan.code)) + '…');
    connectToPartner({ code: plan.code, mode: plan.mode, password: plan.password });
    return;
  }
  state.pendingFavorite = favorite;
  $('favorite-password-title').textContent =
    'Conectar a ' + (favorite.name || lib.formatCode(plan.code));
  $('favorite-password-mode').value = plan.mode;
  $('favorite-password-input').value = '';
  $('favorite-password-modal').classList.remove('hidden');
  $('favorite-password-input').focus();
}

function editFavorite(favorite) {
  state.editingFavoriteId = favorite.id;
  $('favorite-name').value = favorite.name || '';
  $('partner-code').value = lib.formatCode(favorite.code);
  $('favorite-mode').value = favorite.mode || 'session';
  $('favorite-save-password').checked = !!favorite.savePassword;
  $('favorite-password').value = '';
  $('favorite-password').placeholder = favorite.savePassword
    ? 'Senha já salva (criptografada) — digite para trocar'
    : 'Senha de acesso automático deste favorito';
  $('add-favorite').textContent = 'Salvar alterações do favorito';
  $('cancel-edit-favorite').classList.remove('hidden');
  $('favorite-name').focus();
}

function resetFavoriteForm() {
  state.editingFavoriteId = null;
  $('favorite-name').value = '';
  $('favorite-password').value = '';
  $('favorite-save-password').checked = false;
  $('add-favorite').textContent = 'Salvar favorito';
  $('cancel-edit-favorite').classList.add('hidden');
}

function renderPeerLists() {
  const favEl = $('favorites-list');
  favEl.innerHTML = favorites.length ? '' :
    '<li class="hint">Nenhum favorito ainda. Salve um código acima para conectar com um clique.</li>';
  favorites.forEach(favorite => {
    const li = document.createElement('li');
    li.className = 'peer-item';
    const label = document.createElement('button');
    label.className = 'peer-label';
    label.type = 'button';
    label.title = 'Clique para conectar';
    label.textContent = '★ ' + (favorite.name || 'Computador') + ' — ' +
      lib.formatCode(favorite.code) +
      (favorite.savePassword ? ' · senha salva 🔒' : ' · pede a senha ao conectar');
    label.onclick = () => connectFavorite(favorite);
    const connect = document.createElement('button');
    connect.className = 'btn btn-primary btn-small';
    connect.type = 'button';
    connect.textContent = 'Conectar';
    connect.onclick = () => connectFavorite(favorite);
    const edit = document.createElement('button');
    edit.className = 'btn btn-ghost btn-small';
    edit.type = 'button';
    edit.textContent = 'Editar';
    edit.onclick = () => editFavorite(favorite);
    const remove = document.createElement('button');
    remove.className = 'btn btn-ghost btn-small';
    remove.type = 'button';
    remove.textContent = 'Excluir';
    remove.onclick = () => {
      favorites = lib.removeFavorite(favorites, favorite.id);
      persistConnectionState();
      renderPeerLists();
      toast('Favorito excluído.');
    };
    li.append(label, connect, edit, remove);
    favEl.appendChild(li);
  });

  const recentEl = $('recent-list');
  recentEl.innerHTML = recents.length ? '' : '<li class="hint">Nenhuma sessão recente.</li>';
  recents.forEach(item => {
    const li = document.createElement('li');
    li.className = 'peer-item';
    const label = document.createElement('button');
    label.className = 'peer-label';
    label.type = 'button';
    label.title = 'Clique para conectar de novo';
    label.textContent = lib.formatCode(item.code);
    label.onclick = () => connectFavorite({ code: item.code, mode: 'session' });
    const save = document.createElement('button');
    save.className = 'btn btn-ghost btn-small';
    save.type = 'button';
    save.textContent = 'Favoritar';
    save.onclick = () => {
      $('partner-code').value = lib.formatCode(item.code);
      $('favorite-name').focus();
      toast('Dê um nome e clique em Salvar favorito.');
    };
    li.append(label, save);
    recentEl.appendChild(li);
  });
}

function addRecent(code) {
  recents = [{ code, at: new Date().toISOString() }]
    .concat(recents.filter(r => r.code !== code)).slice(0, 8);
  persistConnectionState();
  renderPeerLists();
}

// ---------- Monitores, registro e acesso automático ----------
async function refreshMonitors() {
  const select = $('monitor-select');
  select.innerHTML = '';
  if (!api) {
    select.innerHTML = '<option>Tela principal</option>';
    state.monitors = [{ sourceId: null, name: 'Tela principal', bounds: { x: 0, y: 0, width: 1920, height: 1080 }, scaleFactor: 1 }];
    return;
  }
  try {
    state.monitors = await api.listScreens();
  } catch (_) {
    state.monitors = [];
  }
  state.monitors.forEach((monitor, index) => {
    const option = document.createElement('option');
    option.value = String(index);
    option.textContent = monitor.name + (monitor.primary ? ' (principal)' : '') +
      ' — ' + monitor.bounds.width + '×' + monitor.bounds.height;
    select.appendChild(option);
  });
  const primaryIndex = Math.max(0, state.monitors.findIndex(m => m.primary));
  select.value = String(primaryIndex);
  state.selectedMonitorIndex = primaryIndex;
}

function populateRemoteMonitors(names, selected) {
  const select = $('remote-monitor-select');
  select.innerHTML = '';
  (names.length ? names : ['Monitor 1']).forEach((name, index) => {
    const option = document.createElement('option');
    option.value = String(index);
    option.textContent = name;
    select.appendChild(option);
  });
  select.value = String(selected || 0);
}

async function refreshConnectionLog() {
  const list = $('connection-log');
  if (!api) {
    list.innerHTML = '<li class="hint">Registro disponível no aplicativo Windows.</li>';
    return;
  }
  const entries = await api.connectionLogList();
  list.innerHTML = entries.length ? '' : '<li class="hint">Nenhuma conexão registrada.</li>';
  entries.forEach(entry => {
    const li = document.createElement('li');
    li.textContent = new Date(entry.at).toLocaleString('pt-BR') + ' — código ' +
      entry.remoteCode + ' (' + (entry.mode === 'automatico' ? 'acesso automático' : 'aceite manual') + ')';
    list.appendChild(li);
  });
}

async function refreshUnattendedStatus() {
  const pill = $('unattended-pill');
  if (!api) {
    pill.textContent = 'INDISPONÍVEL';
    return;
  }
  const status = await api.unattendedStatus();
  $('unattended-enabled').checked = status.enabled;
  pill.textContent = status.enabled ? 'LIGADO' : 'DESLIGADO';
  pill.className = 'pill ' + (status.enabled ? 'pill-on' : 'pill-off');
  if (status.hasPassword) {
    $('unattended-password-input').placeholder = 'Senha já definida — digite para trocar';
  }
}

function sendPermissions() {
  sendData({
    type: 'permissions',
    control: settings.allowControl,
    files: settings.allowFiles,
    clipboard: settings.allowClipboard,
    endBothSides: settings.endBothSides
  });
}

// ---------- Ligação da interface ----------
function copyText(text, label) {
  navigator.clipboard.writeText(text)
    .then(() => toast(label + ' copiado.'))
    .catch(() => toast('Não foi possível copiar.'));
}

function initUi() {
  $('my-code').textContent = lib.formatCode(identity.code);
  $('session-password').textContent = identity.sessionPassword;
  $('quality-select').value = settings.quality;
  $('session-quality').value = settings.quality;
  $('perm-control').checked = settings.allowControl;
  $('perm-files').checked = settings.allowFiles;
  $('perm-clipboard').checked = settings.allowClipboard;
  $('perm-end-both').checked = settings.endBothSides;

  $('copy-code').onclick = () => copyText(lib.formatCode(identity.code), 'Código');
  $('copy-session-password').onclick = () => copyText(identity.sessionPassword, 'Senha de sessão');
  $('renew-session-password').onclick = () => {
    identity.sessionPassword = lib.generateSessionPassword();
    persistConnectionState();
    $('session-password').textContent = identity.sessionPassword;
    toast('Senha de sessão renovada. A anterior não vale mais.');
  };
  $('monitor-select').onchange = (e) => { state.selectedMonitorIndex = Number(e.target.value) || 0; };

  $('save-unattended-password').onclick = async () => {
    if (!api) return toast('Disponível no aplicativo Windows.');
    const password = $('unattended-password-input').value;
    try {
      await api.unattendedSetPassword(password);
      $('unattended-password-input').value = '';
      toast('Senha de acesso automático salva (somente o hash fica neste PC).');
      refreshUnattendedStatus();
    } catch (err) { toast(err.message); }
  };
  $('unattended-enabled').onchange = async (e) => {
    if (!api) { e.target.checked = false; return toast('Disponível no aplicativo Windows.'); }
    try {
      await api.unattendedSetEnabled(e.target.checked);
      toast(e.target.checked
        ? 'Acesso automático LIGADO. Compartilhe código + senha só com pessoas de confiança.'
        : 'Acesso automático desligado.');
    } catch (err) {
      e.target.checked = false;
      toast(err.message);
    }
    refreshUnattendedStatus();
  };

  const saveSettings = () => {
    settings.allowControl = $('perm-control').checked;
    settings.allowFiles = $('perm-files').checked;
    settings.allowClipboard = $('perm-clipboard').checked;
    settings.endBothSides = lib.normalizeEndBothSides($('perm-end-both').checked);
    settings.quality = lib.normalizeQuality($('quality-select').value);
    $('quality-select').value = settings.quality;
    $('session-quality').value = settings.quality;
    persistConnectionState();
    if (state.role === 'host') {
      sendPermissions();
      resetAdaptiveFlow();
      applySenderQuality(state.mediaConn);
    }
  };
  ['perm-control', 'perm-files', 'perm-clipboard', 'perm-end-both', 'quality-select']
    .forEach(id => { $(id).onchange = saveSettings; });

  $('connect-btn').onclick = () => connectToPartner();
  $('partner-code').addEventListener('input', (e) => {
    e.target.value = lib.formatCode(e.target.value);
  });
  $('add-favorite').onclick = () => {
    const code = lib.normalizeCode($('partner-code').value);
    if (!lib.isValidCode(code)) return toast('Digite um código válido para favoritar.');
    if (code === identity.code) return toast('Esse é o seu próprio código.');
    const savePassword = $('favorite-save-password').checked;
    const typedPassword = $('favorite-password').value || $('partner-password').value;
    const existing = favorites.find(f => f.id === state.editingFavoriteId);
    if (savePassword && !typedPassword && !(existing && existing.savePassword)) {
      return toast('Digite a senha de acesso automático ou desmarque "salvar senha".');
    }
    const favorite = {
      id: state.editingFavoriteId || code,
      name: $('favorite-name').value.trim() || ('PC ' + lib.formatCode(code)),
      code,
      mode: savePassword ? 'unattended' : $('favorite-mode').value,
      savePassword,
      password: savePassword ? (typedPassword || existing.password) : undefined
    };
    favorites = lib.upsertFavorite(favorites, favorite);
    persistConnectionState();
    resetFavoriteForm();
    renderPeerLists();
    toast(savePassword
      ? 'Favorito salvo com a senha criptografada neste PC. Clique nele para conectar.'
      : 'Favorito salvo. Clique nele e digite a senha para conectar.');
  };
  $('cancel-edit-favorite').onclick = resetFavoriteForm;
  $('favorite-password-cancel').onclick = () => {
    $('favorite-password-modal').classList.add('hidden');
    state.pendingFavorite = null;
  };
  $('favorite-password-connect').onclick = () => {
    const favorite = state.pendingFavorite;
    const password = $('favorite-password-input').value;
    if (!favorite) return;
    if (!password) return toast('Digite a senha para conectar.');
    $('favorite-password-modal').classList.add('hidden');
    state.pendingFavorite = null;
    connectToPartner({
      code: favorite.code,
      mode: $('favorite-password-mode').value,
      password
    });
  };
  $('favorite-password-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') $('favorite-password-connect').click();
  });

  $('consent-accept').onclick = () => resolveConsent(true);
  $('consent-reject').onclick = () => resolveConsent(false, 'declined');
  $('disconnect-btn').onclick = () => requestEndSession();
  $('banner-disconnect').onclick = () => requestEndSession();

  $('fullscreen-btn').onclick = () => {
    const wrap = $('video-wrap');
    if (document.fullscreenElement) document.exitFullscreen();
    else if (wrap.requestFullscreen) wrap.requestFullscreen();
  };
  $('session-quality').onchange = (e) => {
    settings.quality = lib.normalizeQuality(e.target.value);
    persistConnectionState();
    $('quality-select').value = settings.quality;
    $('session-quality').value = settings.quality;
    if (state.role === 'viewer') sendData({ type: 'quality', quality: settings.quality });
    if (state.role === 'host') { resetAdaptiveFlow(); applySenderQuality(state.mediaConn); }
  };
  $('remote-monitor-select').onchange = (e) => {
    if (state.role === 'viewer') {
      sendData({ type: 'switch-monitor', index: Number(e.target.value) || 0 });
    }
  };
  $('screenshot-btn').onclick = () => {
    const video = $('remote-video');
    if (!video.videoWidth) return toast('Nenhuma tela remota para capturar ainda.');
    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    canvas.getContext('2d').drawImage(video, 0, 0);
    const link = document.createElement('a');
    link.href = canvas.toDataURL('image/png');
    link.download = 'captura-acesso-remoto-' + Date.now() + '.png';
    link.click();
    toast('Captura de tela salva.');
  };
  $('clipboard-btn').onclick = async () => {
    if (!settings.allowClipboard) return toast('Sincronização de clipboard desligada nas permissões.');
    try {
      const text = await navigator.clipboard.readText();
      if (!text) return toast('Área de transferência vazia.');
      sendData({ type: 'clipboard', text: text.slice(0, 20000) });
      toast('Clipboard enviado ao parceiro.');
    } catch (_) {
      toast('O sistema não permitiu ler a área de transferência.');
    }
  };
  $('restart-btn').onclick = async () => {
    if (state.role !== 'viewer') return;
    const ok = await askConfirm(
      'Reiniciar o PC remoto?',
      'O parceiro também precisará confirmar na tela dele. A sessão será encerrada e o computador reiniciará em 10 segundos.'
    );
    if (!ok) return;
    sendData({ type: 'restart-request' });
    toast('Pedido de reinício enviado. Aguardando confirmação do parceiro…');
  };

  $('chat-form').onsubmit = (e) => {
    e.preventDefault();
    const text = $('chat-input').value.trim();
    if (!text) return;
    sendData({ type: 'chat', text });
    addChatMessage('Você', text);
    $('chat-input').value = '';
  };

  document.querySelectorAll('.tab').forEach(tab => {
    tab.onclick = () => switchTab(tab.dataset.tab);
  });
  $('files-btn').onclick = () => switchTab('arquivos');
  wireFileManager();

  const addFiles = (fileList) => {
    Array.from(fileList || []).forEach(file => queueOutgoingFile(file));
  };
  $('file-input').onchange = (e) => {
    addFiles(e.target.files);
    e.target.value = '';
  };
  const dropZone = $('drop-zone');
  ['dragenter', 'dragover'].forEach(evt => dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.add('dragging');
  }));
  ['dragleave', 'drop'].forEach(evt => dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragging');
  }));
  dropZone.addEventListener('drop', (e) => addFiles(e.dataTransfer.files));

  $('send-files').onclick = () => {
    if (!state.role || !state.dataConn || !state.dataConn.open) {
      switchTab('inicio');
      return toast('Conecte-se a um computador primeiro (aba Início) para transferir arquivos.');
    }
    if (state.role === 'host' && !settings.allowFiles) {
      return toast('Transferência de arquivos desligada nas suas permissões.');
    }
    if (state.role === 'viewer' && state.remotePermissions &&
        state.remotePermissions.files === false) {
      return toast('Transferência de arquivos desligada nas permissões do PC do parceiro.');
    }
    let queued = 0;
    outgoingFiles.forEach((entry, id) => {
      if (entry.state === 'queued' && !sendQueue.includes(id)) {
        sendQueue.push(id);
        setFileRow('queue', id, 'Na fila — envia em segundo plano…', 0);
        queued += 1;
      }
    });
    if (!queued) return toast('Selecione ao menos um arquivo de até 1 GB para enviar.');
    pumpSendQueue();
  };

  $('transfer-strip-cancel').onclick = () => {
    const info = activeTransferInfo();
    if (!info) return;
    if (info.kind === 'out') cancelOutgoing(info.id);
    else cancelIncoming(info.id);
  };
  $('choose-download-folder').onclick = async () => {
    if (!api || !api.fileFolderChoose) return toast('Disponível no aplicativo Windows.');
    const result = await api.fileFolderChoose();
    if (!result.canceled) {
      settings.downloadFolder = result.folder;
      persistConnectionState();
      refreshDownloadFolder();
      toast('Arquivos recebidos serão salvos em ' + result.folder);
    }
  };
  $('reset-download-folder').onclick = async () => {
    if (!api || !api.fileFolderReset) return toast('Disponível no aplicativo Windows.');
    await api.fileFolderReset();
    settings.downloadFolder = null;
    persistConnectionState();
    refreshDownloadFolder();
    toast('Pasta de destino voltou ao padrão (Downloads/Acesso Remoto ON).');
  };

  $('confirm-yes').onclick = () => resolveConfirm(true);
  $('confirm-no').onclick = () => resolveConfirm(false);

  wireViewerInput();
  renderPeerLists();
  refreshMonitors();
  refreshConnectionLog();
  refreshUnattendedStatus();
  refreshDownloadFolder();
  refreshTransferLog();
}

window.addEventListener('beforeunload', () => {
  // Fechar o programa também encerra no outro PC (melhor esforço: o
  // fechamento dos canais faz o parceiro limpar do mesmo jeito).
  if (state.role && settings.endBothSides) {
    sendData({ type: 'session-end', endId: lib.randomNonce(), fromRole: state.role, reason: 'app-closed' });
  }
});

document.addEventListener('DOMContentLoaded', async () => {
  await loadConnectionState(); // código/favoritos criptografados antes de conectar
  initUi();
  startPeer();
});
