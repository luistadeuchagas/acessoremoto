// Acesso Remoto ON — interface e sessão WebRTC (PeerJS).
// Segurança: sessão só com aceite manual (senha de sessão, desafio com hash)
// ou senha de acesso automático definida pelo dono (conferida no processo
// principal contra hash scrypt). Sem modo oculto: faixa visível, aviso e
// botão Desconectar sempre acessíveis nos dois lados.
'use strict';
const lib = window.RemoteLib;
const api = window.remoteApi || null;
const $ = (id) => document.getElementById(id);

const ICE_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' }
];
const QUALITY = {
  auto: { width: 1920, height: 1080, fps: 30, bitrate: 4000000 },
  high: { width: 1920, height: 1080, fps: 30, bitrate: 6000000 },
  balanced: { width: 1280, height: 720, fps: 30, bitrate: 3000000 },
  fast: { width: 1280, height: 720, fps: 15, bitrate: 1500000 }
};
const MAX_FILE_BYTES = 25 * 1024 * 1024;

// ---------- Identidade e configurações locais ----------
function loadJson(key, fallback) {
  try { return JSON.parse(localStorage.getItem(key)) || fallback; } catch (_) { return fallback; }
}
function saveJson(key, value) { localStorage.setItem(key, JSON.stringify(value)); }

let identity = loadJson('acessoRemotoOn.identity', null);
if (!identity || !lib.isValidCode(identity.code) || !identity.sessionPassword) {
  identity = { code: lib.generateCode(), sessionPassword: lib.generateSessionPassword() };
  saveJson('acessoRemotoOn.identity', identity);
}
let settings = Object.assign(
  { quality: 'auto', allowControl: true, allowFiles: true, allowClipboard: true },
  loadJson('acessoRemotoOn.settings', {})
);
let favorites = loadJson('acessoRemotoOn.favorites', []);
let recents = loadJson('acessoRemotoOn.recents', []);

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
  incomingFile: null,
  confirmResolver: null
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
  while (list.children.length > 12) list.lastChild.remove();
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
  const peer = new Peer(lib.peerIdForCode(identity.code), {
    host: '0.peerjs.com',
    port: 443,
    path: '/',
    secure: true,
    config: { iceServers: ICE_SERVERS }
  });
  state.peer = peer;

  peer.on('open', () => {
    state.peerReady = true;
    setPill('Pronto para receber e conectar', 'on');
    activity('Online com o código ' + lib.formatCode(identity.code) + '.');
  });
  peer.on('error', (err) => {
    console.error('PeerJS:', err.type);
    if (err.type === 'unavailable-id') {
      setPill('Código em uso em outra janela', 'off');
      toast('Este código já está aberto em outra janela/PC. Feche a outra cópia do app.');
    } else if (err.type === 'peer-unavailable') {
      $('connect-status').textContent = 'Parceiro não encontrado. Confira o código e se o app está aberto lá.';
      endSession(false);
    } else if (err.type === 'network' || err.type === 'server-error' || err.type === 'socket-error') {
      setPill('Sem conexão com o servidor de sinalização', 'off');
    }
  });
  peer.on('disconnected', () => {
    state.peerReady = false;
    setPill('Reconectando…', 'wait');
    setTimeout(() => { try { peer.reconnect(); } catch (_) {} }, 2000);
  });
  peer.on('connection', (conn) => handleIncomingConnection(conn));
  peer.on('call', (call) => handleIncomingCall(call));
}

// ---------- Host: pedido de acesso ----------
function handleIncomingConnection(conn) {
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

  conn.on('data', async (msg) => {
    if (!msg || typeof msg.type !== 'string') return;
    if (msg.type === 'hello' && !hello) {
      hello = msg;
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
      if (api) {
        const attempt = await api.sessionAttempt(ok);
        if (!ok && attempt.retryAfterMs > 0) {
          conn.send({ type: 'rejected', reason: 'locked', retryAfterMs: attempt.retryAfterMs });
          return closeConnSoon(conn);
        }
      }
      if (!ok) {
        activity('Tentativa com senha de sessão errada do código ' + lib.formatCode(remoteCode) + '.');
        conn.send({ type: 'rejected', reason: 'wrong-password' });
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
    const result = await api.unattendedVerify(String(msg.secret || ''));
    if (!result.ok) {
      activity('Tentativa de acesso automático recusada do código ' + lib.formatCode(remoteCode) + '.');
      conn.send({ type: 'rejected', reason: result.reason || 'wrong-password', retryAfterMs: result.retryAfterMs || 0 });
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

async function captureMonitor(index) {
  const monitor = state.monitors[index] || state.monitors[0];
  if (!monitor) throw new Error('Nenhum monitor encontrado para compartilhar.');
  const quality = QUALITY[settings.quality] || QUALITY.auto;
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: false,
    video: {
      mandatory: {
        chromeMediaSource: 'desktop',
        chromeMediaSourceId: monitor.sourceId,
        maxWidth: quality.width,
        maxHeight: quality.height,
        maxFrameRate: quality.fps
      }
    }
  });
  state.selectedMonitorIndex = index;
  state.hostBounds = monitor.bounds;
  state.hostScale = monitor.scaleFactor || 1;
  return stream;
}

async function acceptSession(conn, remoteCode, mode) {
  try {
    state.localStream = await captureMonitor(state.selectedMonitorIndex);
  } catch (err) {
    conn.send({ type: 'rejected', reason: 'capture-failed' });
    closeConnSoon(conn);
    toast('Não foi possível capturar a tela: ' + err.message);
    return;
  }
  state.role = 'host';
  state.dataConn = conn;
  state.remoteCode = remoteCode;
  state.mode = mode;
  wireDataConnection(conn);

  conn.send({
    type: 'accepted',
    mode,
    monitors: state.monitors.map(m => m.name),
    selectedMonitor: state.selectedMonitorIndex,
    permissions: {
      control: settings.allowControl,
      files: settings.allowFiles,
      clipboard: settings.allowClipboard
    }
  });

  const call = state.peer.call(conn.peer, state.localStream, {
    metadata: { fromCode: identity.code }
  });
  state.mediaConn = call;
  applySenderQuality(call);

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

function applySenderQuality(call) {
  const quality = QUALITY[settings.quality] || QUALITY.auto;
  const pc = call && call.peerConnection;
  if (!pc) return;
  pc.getSenders().forEach(sender => {
    if (sender.track && sender.track.kind === 'video') {
      const params = sender.getParameters();
      params.encodings = params.encodings && params.encodings.length ? params.encodings : [{}];
      params.encodings[0].maxBitrate = quality.bitrate;
      params.encodings[0].maxFramerate = quality.fps;
      sender.setParameters(params).catch(() => {});
    }
  });
}

// ---------- Visualizador: conectar pelo código ----------
async function connectToPartner() {
  const code = lib.normalizeCode($('partner-code').value);
  const password = $('partner-password').value;
  const mode = $('partner-mode').value === 'unattended' ? 'unattended' : 'session';
  if (!lib.isValidCode(code)) return toast('Digite o código de 9 dígitos do parceiro.');
  if (code === identity.code) return toast('Esse é o seu próprio código. Digite o código do outro computador.');
  if (!password) return toast('Digite a senha recebida do parceiro.');
  if (!state.peerReady) return toast('Ainda conectando ao servidor. Aguarde alguns segundos.');
  if (state.role) return toast('Já existe uma sessão ativa. Desconecte antes de conectar em outro PC.');

  $('connect-status').textContent = 'Conectando a ' + lib.formatCode(code) + '…';
  const conn = state.peer.connect(lib.peerIdForCode(code), { reliable: true });
  state.dataConn = conn;
  state.remoteCode = code;
  state.mode = mode;

  const timeout = setTimeout(() => {
    $('connect-status').textContent = 'Sem resposta do parceiro. Confira o código e se o app está aberto lá.';
    endSession(false);
  }, 30000);

  conn.on('open', () => {
    conn.send({ type: 'hello', fromCode: identity.code, mode });
  });
  conn.on('data', async (msg) => {
    if (!msg || typeof msg.type !== 'string') return;
    if (msg.type === 'challenge') {
      if (mode === 'session') {
        // Só a prova com hash trafega; a senha de sessão não é enviada.
        conn.send({ type: 'auth', proof: lib.sessionProof(msg.nonce, password) });
        $('connect-status').textContent = 'Senha conferida. Aguardando o parceiro aceitar na tela dele…';
      } else {
        // A senha de acesso automático vai somente pelo canal de dados
        // criptografado do WebRTC e é conferida contra o hash no outro PC.
        conn.send({ type: 'auth', secret: password });
        $('connect-status').textContent = 'Conferindo a senha de acesso automático…';
      }
      return;
    }
    if (msg.type === 'accepted') {
      clearTimeout(timeout);
      state.role = 'viewer';
      wireDataConnection(conn, true);
      populateRemoteMonitors(msg.monitors || [], msg.selectedMonitor || 0);
      showSessionUi('viewer');
      addRecent(code);
      $('connect-status').textContent = 'Conectado a ' + lib.formatCode(code) + '.';
      activity('Conectado ao computador ' + lib.formatCode(code) + '.');
      return;
    }
    if (msg.type === 'rejected') {
      clearTimeout(timeout);
      const reasons = {
        'wrong-password': 'Senha incorreta.',
        declined: 'O parceiro recusou o acesso.',
        timeout: 'O parceiro não respondeu a tempo.',
        busy: 'O parceiro já está em outra sessão.',
        locked: 'Muitas tentativas. Aguarde ' + Math.ceil((msg.retryAfterMs || 0) / 1000) + 's e tente de novo.',
        'capture-failed': 'O parceiro não conseguiu compartilhar a tela.',
        'unattended-unavailable': 'Acesso automático indisponível naquele computador.'
      };
      $('connect-status').textContent = reasons[msg.reason] || 'Conexão recusada.';
      endSession(false);
    }
  });
  conn.on('error', () => {
    clearTimeout(timeout);
    $('connect-status').textContent = 'Falha de conexão com o parceiro.';
    endSession(false);
  });
}

function handleIncomingCall(call) {
  // Só aceita mídia de quem já passou pelo aceite/senha no canal de dados.
  if (state.role !== 'viewer' || !state.dataConn || call.peer !== state.dataConn.peer) {
    try { call.close(); } catch (_) {}
    return;
  }
  state.mediaConn = call;
  call.answer();
  call.on('stream', (stream) => {
    const video = $('remote-video');
    video.srcObject = stream;
    $('video-placeholder').classList.add('hidden');
    startStats();
  });
  call.on('close', () => endSession(true));
}

// ---------- Canal de dados: controle, chat, arquivos, clipboard ----------
function wireDataConnection(conn, alreadyWired) {
  if (conn._wired) return;
  conn._wired = true;
  conn.on('data', (msg) => handleDataMessage(msg));
  conn.on('close', () => endSession(true));
  conn.on('error', () => endSession(true));
}

async function handleDataMessage(msg) {
  if (!msg || typeof msg.type !== 'string') return;

  if (msg.type === 'disconnect') {
    toast('O parceiro encerrou a sessão.');
    endSession(false);
    return;
  }
  if (msg.type === 'chat') {
    addChatMessage('Parceiro', String(msg.text || '').slice(0, 1000));
    return;
  }
  if (msg.type === 'permissions') {
    toast('Permissões atualizadas pelo parceiro: controle ' +
      (msg.control ? 'permitido' : 'bloqueado') + '.');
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
  if (msg.type === 'file-accept') return sendFileChunks(msg.id);
  if (msg.type === 'file-reject') {
    updateFileQueue(msg.id, 'Recusado pelo parceiro');
    return;
  }
  if (msg.type === 'file-chunk') return receiveFileChunk(msg);
  if (msg.type === 'file-done') return finishReceivedFile(msg);

  // Daqui para baixo: mensagens que só o host executa.
  if (state.role !== 'host') return;

  if (msg.type === 'input') {
    if (!settings.allowControl) return;
    if (!api) return;
    try {
      await api.injectInput(Object.assign({}, msg.input, {
        bounds: state.hostBounds,
        scaleFactor: state.hostScale
      }));
    } catch (err) {
      sendData({ type: 'control-error', message: err.message });
      toast(err.message);
    }
    return;
  }
  if (msg.type === 'quality') {
    if (QUALITY[msg.quality]) {
      settings.quality = msg.quality;
      saveJson('acessoRemotoOn.settings', settings);
      $('quality-select').value = msg.quality;
      applySenderQuality(state.mediaConn);
    }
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

// Mensagens de resposta que o visualizador precisa ver fora do fluxo do host.
document.addEventListener('remote-restart-answer', () => {});

function showSessionUi(role) {
  $('session-area').classList.remove('hidden');
  $('session-title').textContent = role === 'host'
    ? 'Compartilhando sua tela com ' + lib.formatCode(state.remoteCode)
    : 'Controlando ' + lib.formatCode(state.remoteCode);
  const banner = $('session-banner');
  banner.classList.remove('hidden');
  $('session-banner-text').textContent = role === 'host'
    ? 'O computador ' + lib.formatCode(state.remoteCode) + ' está vendo sua tela' +
      (state.mode === 'unattended' ? ' (acesso automático)' : ' (aceite manual)') + '.'
    : 'Você está conectado ao computador ' + lib.formatCode(state.remoteCode) + '.';
  $('restart-btn').classList.toggle('hidden', role !== 'viewer');
  $('screenshot-btn').classList.toggle('hidden', role !== 'viewer');
  $('remote-monitor-select').disabled = role !== 'viewer';
  setPill('Sessão ativa', 'on');
  $('session-area').scrollIntoView({ behavior: 'smooth' });
}

function endSession(notifyPeer) {
  if (notifyPeer) sendData({ type: 'disconnect' });
  clearInterval(state.statsTimer);
  if (state.mediaConn) { try { state.mediaConn.close(); } catch (_) {} }
  if (state.dataConn) { try { state.dataConn.close(); } catch (_) {} }
  if (state.localStream) state.localStream.getTracks().forEach(t => t.stop());
  const video = $('remote-video');
  if (video.srcObject) video.srcObject.getTracks().forEach(t => t.stop());
  video.srcObject = null;
  $('video-placeholder').classList.remove('hidden');
  $('session-area').classList.add('hidden');
  $('session-banner').classList.add('hidden');
  if (state.role) activity('Sessão encerrada.');
  state.role = null;
  state.dataConn = null;
  state.mediaConn = null;
  state.localStream = null;
  state.remoteCode = null;
  state.mode = null;
  setPill(state.peerReady ? 'Pronto para receber e conectar' : 'Inicializando…', state.peerReady ? 'on' : 'wait');
}

// ---------- Entrada do visualizador (mouse/teclado) ----------
function videoPoint(event) {
  const video = $('remote-video');
  return lib.normalizePoint(
    event.clientX, event.clientY,
    video.getBoundingClientRect(), video.videoWidth, video.videoHeight
  );
}
function sendMouse(event, action) {
  if (state.role !== 'viewer') return;
  const point = videoPoint(event);
  if (!point) return;
  sendData({
    type: 'input',
    input: {
      type: 'mouse', action, x: point.x, y: point.y,
      button: event.button || 0, deltaY: event.deltaY || 0
    }
  });
}
function wireViewerInput() {
  const video = $('remote-video');
  let lastMove = 0;
  video.addEventListener('mousemove', (e) => {
    const now = Date.now();
    if (now - lastMove < 16) return; // ~60 eventos/s no máximo
    lastMove = now;
    sendMouse(e, 'move');
  });
  video.addEventListener('mousedown', (e) => { video.focus(); sendMouse(e, 'down'); });
  video.addEventListener('mouseup', (e) => sendMouse(e, 'up'));
  video.addEventListener('dblclick', (e) => sendMouse(e, 'doubleclick'));
  video.addEventListener('wheel', (e) => { e.preventDefault(); sendMouse(e, 'wheel'); }, { passive: false });
  video.addEventListener('contextmenu', (e) => e.preventDefault());
  video.tabIndex = 0;
  video.addEventListener('keydown', (e) => {
    if (state.role !== 'viewer') return;
    e.preventDefault();
    sendData({ type: 'input', input: {
      type: 'key', action: 'down', key: e.key,
      ctrlKey: e.ctrlKey, altKey: e.altKey, shiftKey: e.shiftKey, metaKey: e.metaKey
    }});
  });
  video.addEventListener('keyup', (e) => {
    if (state.role !== 'viewer') return;
    e.preventDefault();
    sendData({ type: 'input', input: {
      type: 'key', action: 'up', key: e.key,
      ctrlKey: e.ctrlKey, altKey: e.altKey, shiftKey: e.shiftKey, metaKey: e.metaKey
    }});
  });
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
      let bitrate = 0, fps = 0, rtt = null, width = 0, height = 0;
      stats.forEach(report => {
        if (report.type === 'inbound-rtp' && report.kind === 'video') {
          const now = Date.now();
          if (lastBytes && report.bytesReceived >= lastBytes) {
            bitrate = Math.round(((report.bytesReceived - lastBytes) * 8) / ((now - lastAt) / 1000) / 1000);
          }
          lastBytes = report.bytesReceived || 0;
          lastAt = now;
          fps = report.framesPerSecond || 0;
          width = report.frameWidth || 0;
          height = report.frameHeight || 0;
        }
        if (report.type === 'candidate-pair' && report.state === 'succeeded' && report.currentRoundTripTime != null) {
          rtt = Math.round(report.currentRoundTripTime * 1000);
        }
      });
      $('session-stats').textContent =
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

// ---------- Arquivos (gerenciador com fila e progresso) ----------
const outgoingFiles = new Map();
async function handleFileOffer(msg) {
  if (state.role === 'host' && !settings.allowFiles) {
    sendData({ type: 'file-reject', id: msg.id });
    return;
  }
  if (Number(msg.size) > MAX_FILE_BYTES) {
    sendData({ type: 'file-reject', id: msg.id });
    toast('Arquivo recusado: maior que 25 MB.');
    return;
  }
  const ok = await askConfirm(
    'Receber arquivo?',
    'O parceiro quer enviar "' + msg.name + '" (' +
    Math.max(1, Math.round(msg.size / 1024)) + ' KB). Aceitar o download?'
  );
  if (!ok) {
    sendData({ type: 'file-reject', id: msg.id });
    return;
  }
  state.incomingFile = {
    id: msg.id, name: msg.name, size: msg.size, mime: msg.mime || 'application/octet-stream',
    chunks: [], received: 0
  };
  addReceivedRow(msg.id, msg.name, 'Recebendo… 0%');
  sendData({ type: 'file-accept', id: msg.id });
}

function receiveFileChunk(msg) {
  const incoming = state.incomingFile;
  if (!incoming || incoming.id !== msg.id) return;
  const binary = atob(msg.data);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  incoming.chunks.push(bytes);
  incoming.received += bytes.length;
  const pct = incoming.size ? Math.min(100, Math.round(incoming.received / incoming.size * 100)) : 100;
  updateReceivedRow(incoming.id, 'Recebendo… ' + pct + '%');
}

function finishReceivedFile(msg) {
  const incoming = state.incomingFile;
  if (!incoming || incoming.id !== msg.id) return;
  const blob = new Blob(incoming.chunks, { type: incoming.mime });
  const url = URL.createObjectURL(blob);
  const row = document.querySelector('[data-received="' + incoming.id + '"]');
  if (row) {
    row.innerHTML = '';
    const link = document.createElement('a');
    link.href = url;
    link.download = incoming.name;
    link.textContent = 'Baixar ' + incoming.name;
    row.appendChild(link);
  }
  state.incomingFile = null;
  toast('Arquivo recebido: ' + incoming.name);
}

function addReceivedRow(id, name, status) {
  const li = document.createElement('li');
  li.dataset.received = id;
  li.textContent = name + ' — ' + status;
  $('file-received').prepend(li);
}
function updateReceivedRow(id, status) {
  const row = document.querySelector('[data-received="' + id + '"]');
  if (row) row.textContent = row.textContent.split(' — ')[0] + ' — ' + status;
}
function updateFileQueue(id, status) {
  const row = document.querySelector('[data-queue="' + id + '"]');
  if (row) {
    const label = row.querySelector('.file-status');
    if (label) label.textContent = status;
  }
}

async function sendFileChunks(id) {
  const file = outgoingFiles.get(id);
  if (!file) return;
  const buffer = await file.arrayBuffer();
  const chunkSize = 48 * 1024;
  for (let offset = 0; offset < buffer.byteLength; offset += chunkSize) {
    const slice = new Uint8Array(buffer.slice(offset, offset + chunkSize));
    let binary = '';
    slice.forEach(b => { binary += String.fromCharCode(b); });
    sendData({ type: 'file-chunk', id, data: btoa(binary) });
    updateFileQueue(id, 'Enviando… ' + Math.min(100, Math.round((offset + slice.length) / buffer.byteLength * 100)) + '%');
    await new Promise(r => setTimeout(r, 5));
  }
  sendData({ type: 'file-done', id });
  updateFileQueue(id, 'Enviado ✓');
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
function renderPeerLists() {
  const render = (list, el, removable) => {
    el.innerHTML = '';
    if (!list.length) {
      el.innerHTML = '<li class="hint">Nenhum item ainda.</li>';
      return;
    }
    list.forEach((item, index) => {
      const li = document.createElement('li');
      const label = document.createElement('span');
      label.textContent = (item.name ? item.name + ' — ' : '') + lib.formatCode(item.code);
      const connect = document.createElement('button');
      connect.className = 'btn btn-ghost btn-small';
      connect.textContent = 'Usar código';
      connect.onclick = () => {
        $('partner-code').value = lib.formatCode(item.code);
        $('partner-password').focus();
      };
      li.append(label, connect);
      if (removable) {
        const remove = document.createElement('button');
        remove.className = 'btn btn-ghost btn-small';
        remove.textContent = 'Remover';
        remove.onclick = () => {
          favorites.splice(index, 1);
          saveJson('acessoRemotoOn.favorites', favorites);
          renderPeerLists();
        };
        li.appendChild(remove);
      }
      el.appendChild(li);
    });
  };
  render(favorites, $('favorites-list'), true);
  render(recents, $('recent-list'), false);
}
function addRecent(code) {
  recents = [{ code, at: new Date().toISOString() }]
    .concat(recents.filter(r => r.code !== code)).slice(0, 8);
  saveJson('acessoRemotoOn.recents', recents);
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
    clipboard: settings.allowClipboard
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

  $('copy-code').onclick = () => copyText(lib.formatCode(identity.code), 'Código');
  $('copy-session-password').onclick = () => copyText(identity.sessionPassword, 'Senha de sessão');
  $('renew-session-password').onclick = () => {
    identity.sessionPassword = lib.generateSessionPassword();
    saveJson('acessoRemotoOn.identity', identity);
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
    settings.quality = $('quality-select').value;
    $('session-quality').value = settings.quality;
    saveJson('acessoRemotoOn.settings', settings);
    if (state.role === 'host') {
      sendPermissions();
      applySenderQuality(state.mediaConn);
    }
  };
  ['perm-control', 'perm-files', 'perm-clipboard', 'quality-select']
    .forEach(id => { $(id).onchange = saveSettings; });

  $('connect-btn').onclick = connectToPartner;
  $('partner-code').addEventListener('input', (e) => {
    e.target.value = lib.formatCode(e.target.value);
  });
  $('add-favorite').onclick = () => {
    const code = lib.normalizeCode($('partner-code').value);
    if (!lib.isValidCode(code)) return toast('Digite um código válido para favoritar.');
    favorites = [{ name: $('favorite-name').value.trim(), code }]
      .concat(favorites.filter(f => f.code !== code)).slice(0, 12);
    saveJson('acessoRemotoOn.favorites', favorites);
    $('favorite-name').value = '';
    renderPeerLists();
  };

  $('consent-accept').onclick = () => resolveConsent(true);
  $('consent-reject').onclick = () => resolveConsent(false, 'declined');
  $('disconnect-btn').onclick = () => endSession(true);
  $('banner-disconnect').onclick = () => endSession(true);

  $('fullscreen-btn').onclick = () => {
    const wrap = $('video-wrap');
    if (document.fullscreenElement) document.exitFullscreen();
    else if (wrap.requestFullscreen) wrap.requestFullscreen();
  };
  $('session-quality').onchange = (e) => {
    settings.quality = e.target.value;
    saveJson('acessoRemotoOn.settings', settings);
    $('quality-select').value = settings.quality;
    if (state.role === 'viewer') sendData({ type: 'quality', quality: settings.quality });
    if (state.role === 'host') applySenderQuality(state.mediaConn);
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

  $('files-btn').onclick = () => $('files-modal').classList.remove('hidden');
  $('files-close').onclick = () => $('files-modal').classList.add('hidden');
  $('file-input').onchange = (e) => {
    Array.from(e.target.files || []).forEach(file => {
      const id = 'f-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
      outgoingFiles.set(id, file);
      const li = document.createElement('li');
      li.dataset.queue = id;
      const name = document.createElement('div');
      name.textContent = file.name + ' (' + Math.max(1, Math.round(file.size / 1024)) + ' KB)';
      const status = document.createElement('div');
      status.className = 'file-status hint';
      status.textContent = file.size > MAX_FILE_BYTES ? 'Maior que 25 MB — não será enviado' : 'Na fila';
      li.append(name, status);
      $('file-queue').appendChild(li);
    });
  };
  $('send-files').onclick = () => {
    if (!settings.allowFiles) return toast('Transferência de arquivos desligada nas permissões.');
    let sent = 0;
    outgoingFiles.forEach((file, id) => {
      if (file.size > MAX_FILE_BYTES) return;
      sendData({
        type: 'file-offer', id, name: file.name, size: file.size, mime: file.type
      });
      updateFileQueue(id, 'Aguardando o parceiro aceitar…');
      sent += 1;
    });
    if (!sent) toast('Selecione ao menos um arquivo de até 25 MB.');
  };

  $('confirm-yes').onclick = () => resolveConfirm(true);
  $('confirm-no').onclick = () => resolveConfirm(false);

  // Resposta do pedido de reinício (lado visualizador).
  const originalHandle = handleDataMessage;
  // (handleDataMessage já trata restart-request no host; a resposta é
  // exibida aqui por um ouvinte dedicado no canal de dados.)
  setInterval(() => {
    if (state.dataConn && state.dataConn.open && !state.dataConn._restartWired) {
      state.dataConn._restartWired = true;
      state.dataConn.on('data', (msg) => {
        if (msg && msg.type === 'restart-answer') {
          toast(msg.accepted
            ? 'O parceiro confirmou. O PC remoto vai reiniciar.'
            : 'O parceiro recusou o reinício.');
        }
        if (msg && msg.type === 'control-error') toast(msg.message);
        if (msg && msg.type === 'monitor-switched') toast('Monitor remoto alterado.');
      });
    }
  }, 1000);
  void originalHandle;

  wireViewerInput();
  renderPeerLists();
  refreshMonitors();
  refreshConnectionLog();
  refreshUnattendedStatus();
}

document.addEventListener('DOMContentLoaded', () => {
  initUi();
  startPeer();
});
