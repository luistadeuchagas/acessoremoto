// Acesso Remoto ON — arquivos: transferências e gerenciador de pastas.
// Extraído de app.js (sem mudança de lógica) para cada arquivo ficar
// abaixo do limite de upload. Carregado ANTES de app.js no index.html:
// no topo só há estado próprio e declarações de função; as referências
// ao núcleo (lib, $, api, state, settings...) são só em tempo de execução.
'use strict';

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

