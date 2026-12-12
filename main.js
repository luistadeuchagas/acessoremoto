// Acesso Remoto ON — processo principal do Electron.
// Responsável por: janela, lista de monitores, injeção de mouse/teclado
// (nut-js, carregado sob demanda), senha de acesso automático (hash scrypt
// em arquivo local do usuário) e registro local de conexões.
// Nenhuma senha é registrada em log.
'use strict';
const { app, BrowserWindow, ipcMain, desktopCapturer, screen, session, Notification, dialog, safeStorage } = require('electron');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { defaultConfig, setUnattendedPassword, hasUnattendedPassword, verifyUnattendedPassword, AttemptLimiter } = require('./src/auth');
const vault = require('./src/vault');
const lib = require('./src/lib');

let mainWindow = null;
let config = defaultConfig();
// Limitadores por código de quem pede (5 senhas erradas/15min) + teto
// global mais alto contra força bruta trocando de código. Sucesso zera.
const unattendedLimiter = new AttemptLimiter({ maxAttempts: 5 });
const unattendedGlobalLimiter = new AttemptLimiter({ maxAttempts: 20 });
const sessionLimiter = new AttemptLimiter({ maxAttempts: 5 });
const sessionGlobalLimiter = new AttemptLimiter({ maxAttempts: 20 });
// Resultado recente por pedido (attemptId): reenvio do mesmo handshake
// não confere a senha nem conta tentativa de novo.
const recentAttempts = new Map();

function configPath() {
  // Pasta de dados do usuário (userData): sobrevive a atualização e
  // reinstalação por cima; não fica na pasta do programa.
  return path.join(app.getPath('userData'), 'config.json');
}
function vaultKeyPath() {
  return path.join(app.getPath('userData'), 'vault.key');
}

let encryptionMethod = 'aes-256-gcm';
function vaultKey() {
  try {
    const key = vault.keyFromStored(fs.readFileSync(vaultKeyPath(), 'utf8'));
    if (key) return key;
  } catch (_) { /* gera abaixo */ }
  const key = vault.generateVaultKey();
  fs.mkdirSync(path.dirname(vaultKeyPath()), { recursive: true });
  fs.writeFileSync(vaultKeyPath(), key.toString('base64'), { mode: 0o600 });
  return key;
}

function encryptConfig(value) {
  // Windows: safeStorage (DPAPI da conta do usuário). Fallback AES-256-GCM.
  try {
    if (safeStorage && safeStorage.isEncryptionAvailable()) {
      encryptionMethod = 'electron-safe-storage';
      const encrypted = safeStorage.encryptString(JSON.stringify(value));
      return vault.makeSafeStorageEnvelope(encrypted.toString('base64'));
    }
  } catch (_) { /* cai para o fallback */ }
  encryptionMethod = 'aes-256-gcm';
  return vault.encryptJsonAesGcm(value, vaultKey());
}

function decryptConfig(envelope) {
  if (envelope.alg === 'electron-safe-storage') {
    encryptionMethod = 'electron-safe-storage';
    return JSON.parse(safeStorage.decryptString(Buffer.from(envelope.data, 'base64')));
  }
  encryptionMethod = 'aes-256-gcm';
  return vault.decryptJsonAesGcm(envelope, vaultKey());
}

function normalizeConfigShape() {
  if (!Array.isArray(config.connectionLog)) config.connectionLog = [];
  if (!Array.isArray(config.transferLog)) config.transferLog = [];
  if (!Array.isArray(config.favorites)) config.favorites = [];
  config.favorites = config.favorites.map(f => lib.normalizeFavorite(f)).filter(Boolean);
  if (!Array.isArray(config.recents)) config.recents = [];
}

function loadConfig() {
  try {
    const raw = fs.readFileSync(configPath(), 'utf8');
    const parsed = vault.parseStoredConfig(raw, decryptConfig);
    config = Object.assign(defaultConfig(), parsed.config);
    normalizeConfigShape();
    if (parsed.migrated) saveConfig(); // texto puro antigo -> regrava criptografado
  } catch (_) {
    config = defaultConfig(); // desligado por padrão, sem senha de fábrica
    normalizeConfigShape();
  }
  return config;
}

function saveConfig() {
  try {
    normalizeConfigShape();
    fs.mkdirSync(path.dirname(configPath()), { recursive: true });
    const envelope = encryptConfig(config);
    fs.writeFileSync(configPath(), JSON.stringify(envelope, null, 2), { mode: 0o600 });
  } catch (err) {
    console.error('Falha ao salvar configuração local:', err.message);
  }
}

function rememberAttempt(attemptId, result) {
  if (!attemptId) return result;
  recentAttempts.set(String(attemptId), { at: Date.now(), result });
  for (const [id, entry] of recentAttempts) {
    if (Date.now() - entry.at > 2 * 60 * 1000) recentAttempts.delete(id);
  }
  return result;
}
function cachedAttempt(attemptId) {
  if (!attemptId) return null;
  const entry = recentAttempts.get(String(attemptId));
  if (!entry || Date.now() - entry.at > 2 * 60 * 1000) return null;
  return Object.assign({}, entry.result, { duplicate: true });
}

function unattendedStatus() {
  return {
    enabled: !!config.unattendedEnabled,
    hasPassword: !!(config.unattendedSalt && config.unattendedHash)
  };
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1320,
    height: 900,
    minWidth: 980,
    minHeight: 680,
    autoHideMenuBar: true,
    backgroundColor: '#0b0f17',
    title: 'Acesso Remoto ON',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      // Sem throttling: captura/timers da sessão não podem pausar com
      // a janela coberta ou minimizada no PC controlado.
      backgroundThrottling: false
    }
  });
  mainWindow.loadFile(path.join(__dirname, 'src', 'index.html'));
}

app.whenReady().then(() => {
  loadConfig();

  // Permite a captura de tela pedida pelo próprio usuário na interface.
  session.defaultSession.setPermissionRequestHandler((_wc, permission, callback) => {
    callback(['media', 'display-capture'].includes(permission));
  });
  session.defaultSession.setPermissionCheckHandler((_wc, permission) =>
    ['media', 'display-capture'].includes(permission));

  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

// ---------------- Monitores ----------------
ipcMain.handle('list-screens', async () => {
  const displays = screen.getAllDisplays();
  const sources = await desktopCapturer.getSources({
    types: ['screen'],
    thumbnailSize: { width: 320, height: 180 }
  });
  return sources.map((source, index) => {
    const display = displays.find(d => String(d.id) === String(source.display_id)) || displays[index] || displays[0];
    return {
      sourceId: source.id,
      name: source.name || ('Monitor ' + (index + 1)),
      displayId: display ? display.id : null,
      bounds: display ? display.bounds : { x: 0, y: 0, width: 1920, height: 1080 },
      scaleFactor: display ? display.scaleFactor : 1,
      primary: display ? display.id === screen.getPrimaryDisplay().id : index === 0
    };
  });
});

// ---------------- Acesso automático (senha do dono) ----------------
ipcMain.handle('unattended-status', () => unattendedStatus());

ipcMain.handle('unattended-set-password', (_event, password) => {
  setUnattendedPassword(config, password); // guarda só hash scrypt + salt
  saveConfig();
  return unattendedStatus();
});

ipcMain.handle('unattended-set-enabled', (_event, enabled) => {
  if (enabled && !unattendedStatus().hasPassword) {
    throw new Error('Defina uma senha de acesso automático antes de ligar o recurso.');
  }
  config.unattendedEnabled = !!enabled;
  saveConfig();
  return unattendedStatus();
});

// A senha digitada pelo parceiro chega somente pelo canal de dados
// criptografado do WebRTC e é conferida aqui contra o hash scrypt.
// Ela nunca é salva nem registrada em log.
// Correção do "erro de muitas tentativas": conta 1 tentativa por pedido
// (attemptId), por código de quem pede, com expiração e reset no sucesso;
// recurso desligado/sem senha NÃO conta como tentativa errada.
ipcMain.handle('unattended-verify', (_event, password, attemptId, remoteCode) => {
  const cached = cachedAttempt(attemptId);
  if (cached) return cached;
  if (!config.unattendedEnabled || !hasUnattendedPassword(config)) {
    return rememberAttempt(attemptId,
      { ok: false, retryAfterMs: 0, reason: 'unattended-unavailable' });
  }
  const key = lib.normalizeCode(remoteCode) || 'global';
  const gate = unattendedLimiter.check(key);
  const globalGate = unattendedGlobalLimiter.check('global');
  if (!gate.allowed || !globalGate.allowed) {
    const locked = !gate.allowed ? gate : globalGate;
    return rememberAttempt(attemptId, {
      ok: false, reason: 'locked', retryAfterMs: locked.retryAfterMs,
      failures: locked.failures, maxAttempts: locked.maxAttempts,
      attemptsLeft: locked.attemptsLeft
    });
  }
  const ok = verifyUnattendedPassword(config, password);
  if (ok) {
    unattendedLimiter.registerSuccess(key);
    unattendedGlobalLimiter.registerSuccess('global');
    return rememberAttempt(attemptId, { ok: true, retryAfterMs: 0 });
  }
  const failure = unattendedLimiter.registerFailure(key, attemptId);
  unattendedGlobalLimiter.registerFailure('global', attemptId);
  return rememberAttempt(attemptId, {
    ok: false, reason: failure.retryAfterMs > 0 ? 'locked' : 'wrong-password',
    retryAfterMs: failure.retryAfterMs, failures: failure.failures,
    maxAttempts: failure.maxAttempts, attemptsLeft: failure.attemptsLeft
  });
});

// Limite de tentativas também para a senha de sessão (aceite manual),
// com a mesma regra: 1 por pedido, por código, expira e zera no sucesso.
ipcMain.handle('session-attempt', (_event, success, attemptId, remoteCode) => {
  const key = lib.normalizeCode(remoteCode) || 'global';
  if (success) {
    sessionLimiter.registerSuccess(key);
    sessionGlobalLimiter.registerSuccess('global');
    return { ok: true, retryAfterMs: 0 };
  }
  const gate = sessionLimiter.check(key);
  const globalGate = sessionGlobalLimiter.check('global');
  if (!gate.allowed || !globalGate.allowed) {
    const locked = !gate.allowed ? gate : globalGate;
    return {
      ok: false, reason: 'locked', retryAfterMs: locked.retryAfterMs,
      failures: locked.failures, maxAttempts: locked.maxAttempts,
      attemptsLeft: locked.attemptsLeft
    };
  }
  const failure = sessionLimiter.registerFailure(key, attemptId);
  sessionGlobalLimiter.registerFailure('global', attemptId);
  return {
    ok: false, reason: failure.retryAfterMs > 0 ? 'locked' : 'wrong-password',
    retryAfterMs: failure.retryAfterMs, failures: failure.failures,
    maxAttempts: failure.maxAttempts, attemptsLeft: failure.attemptsLeft,
    duplicate: failure.duplicate
  };
});

// ---------------- Dados de conexão criptografados ----------------
// Identidade (código/senha de sessão), configurações, favoritos (com
// senha somente se o usuário marcou salvar) e recentes vivem aqui, no
// processo principal, gravados criptografados. A interface recebe os
// valores em memória para usar/conectar; nada vai para localStorage.
function connectionState() {
  return {
    identity: config.identity || null,
    settings: config.settings || null,
    favorites: config.favorites || [],
    recents: config.recents || [],
    encryption: encryptionMethod
  };
}
ipcMain.handle('vault-load', () => connectionState());
ipcMain.handle('vault-save', (_event, partial) => {
  if (partial && typeof partial === 'object') {
    if (partial.identity && lib.isValidCode(partial.identity.code)) {
      config.identity = {
        code: lib.normalizeCode(partial.identity.code),
        sessionPassword: String(partial.identity.sessionPassword || '')
      };
    }
    if (partial.settings && typeof partial.settings === 'object') {
      config.settings = {
        quality: String(partial.settings.quality || 'auto'),
        allowControl: !!partial.settings.allowControl,
        allowFiles: !!partial.settings.allowFiles,
        allowClipboard: !!partial.settings.allowClipboard,
        downloadFolder: partial.settings.downloadFolder
          ? String(partial.settings.downloadFolder).slice(0, 500) : null
      };
    }
    if (Array.isArray(partial.favorites)) {
      config.favorites = partial.favorites
        .map(f => lib.normalizeFavorite(f)).filter(Boolean).slice(0, 24);
    }
    if (Array.isArray(partial.recents)) {
      config.recents = partial.recents
        .filter(r => r && lib.isValidCode(r.code))
        .map(r => ({ code: lib.normalizeCode(r.code), at: String(r.at || '') }))
        .slice(0, 8);
    }
  }
  saveConfig();
  return connectionState();
});

// ---------------- Registro local de conexões ----------------
ipcMain.handle('connection-log-list', () => config.connectionLog.slice(-50).reverse());

ipcMain.handle('connection-log-add', (_event, entry) => {
  const safe = {
    at: new Date().toISOString(),
    remoteCode: lib.formatCode(entry && entry.remoteCode),
    mode: entry && entry.mode === 'unattended' ? 'automatico' : 'manual'
  };
  config.connectionLog.push(safe);
  config.connectionLog = config.connectionLog.slice(-50);
  saveConfig();
  return safe;
});

// Pasta de destino das transferências recebidas (sem diálogo por arquivo:
// a sessão já foi autorizada). Padrão: Downloads/Acesso Remoto ON.
function defaultDownloadFolder() {
  return path.join(app.getPath('downloads'), 'Acesso Remoto ON');
}
function downloadFolder() {
  const configured = config.settings && config.settings.downloadFolder;
  return configured ? String(configured) : defaultDownloadFolder();
}
ipcMain.handle('file-folder-info', () => ({
  folder: downloadFolder(),
  isDefault: !(config.settings && config.settings.downloadFolder)
}));
ipcMain.handle('file-folder-choose', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'Pasta para salvar arquivos recebidos',
    properties: ['openDirectory', 'createDirectory'],
    defaultPath: downloadFolder()
  });
  if (result.canceled || !result.filePaths.length) return { canceled: true, folder: downloadFolder() };
  config.settings = Object.assign({}, config.settings, { downloadFolder: result.filePaths[0] });
  saveConfig();
  return { canceled: false, folder: result.filePaths[0] };
});
ipcMain.handle('file-folder-reset', () => {
  config.settings = Object.assign({}, config.settings, { downloadFolder: null });
  saveConfig();
  return { folder: defaultDownloadFolder() };
});

// Registro local das transferências (nome, tamanho, direção, código, hora).
ipcMain.handle('transfer-log-list', () => (config.transferLog || []).slice(-50).reverse());
ipcMain.handle('transfer-log-add', (_event, entry) => {
  const safe = {
    at: new Date().toISOString(),
    name: lib.sanitizeFileName(entry && entry.name),
    size: Math.max(0, Number(entry && entry.size) || 0),
    direction: entry && entry.direction === 'recebido' ? 'recebido' : 'enviado',
    remoteCode: lib.formatCode(entry && entry.remoteCode),
    status: String((entry && entry.status) || 'concluído').slice(0, 40)
  };
  config.transferLog = (config.transferLog || []).concat([safe]).slice(-50);
  saveConfig();
  return safe;
});

ipcMain.handle('notify-session', (_event, info) => {
  const code = lib.formatCode(info && info.remoteCode);
  const mode = info && info.mode === 'unattended' ? 'acesso automático' : 'aceite manual';
  if (Notification.isSupported()) {
    new Notification({
      title: 'Acesso Remoto ON — sessão ativa',
      body: 'O computador ' + code + ' conectou (' + mode + '). Você pode desconectar a qualquer momento no app.'
    }).show();
  }
  if (mainWindow && !mainWindow.isDestroyed()) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  }
  return true;
});

// Minimizar/restaurar no PC controlado (1.6.4): a janela sai da frente
// ao aceitar a sessão e volta ao encerrar. Não é modo oculto: o ícone
// continua na barra de tarefas, a notificação de sessão já foi exibida
// e restaurar é um clique. backgroundThrottling desligado garante que
// captura/timers não pausem com a janela minimizada.
ipcMain.handle('session-window', (_event, action) => {
  if (!mainWindow || mainWindow.isDestroyed()) return false;
  if (action === 'minimize') {
    if (!mainWindow.isMinimized()) mainWindow.minimize();
    return true;
  }
  if (action === 'restore') {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
    return true;
  }
  return false;
});

// ---------------- Injeção de mouse e teclado (nut-js) ----------------
let nut = null;
let nutLoadError = null;
function loadNut() {
  if (nut) return nut;
  if (nutLoadError) throw nutLoadError;
  try {
    // Carregamento preguiçoso: se o binário nativo falhar, o restante do
    // app continua funcionando e a UI mostra o erro de controle.
    nut = require('@nut-tree-fork/nut-js');
    nut.mouse.config.mouseSpeed = 4000;
    nut.keyboard.config.autoDelayMs = 0;
    return nut;
  } catch (err) {
    nutLoadError = new Error('Controle de mouse/teclado indisponível: ' + err.message);
    throw nutLoadError;
  }
}

const KEY_MAP = {
  Escape: 'Escape', Enter: 'Enter', Tab: 'Tab', Backspace: 'Backspace',
  Delete: 'Delete', Insert: 'Insert', Home: 'Home', End: 'End',
  PageUp: 'PageUp', PageDown: 'PageDown',
  ArrowUp: 'Up', ArrowDown: 'Down', ArrowLeft: 'Left', ArrowRight: 'Right',
  Control: 'LeftControl', Shift: 'LeftShift', Alt: 'LeftAlt', Meta: 'LeftSuper',
  CapsLock: 'CapsLock', ' ': 'Space',
  F1: 'F1', F2: 'F2', F3: 'F3', F4: 'F4', F5: 'F5', F6: 'F6',
  F7: 'F7', F8: 'F8', F9: 'F9', F10: 'F10', F11: 'F11', F12: 'F12'
};

function nutKeyFor(key) {
  const { Key } = loadNut();
  if (KEY_MAP[key] && Key[KEY_MAP[key]] !== undefined) return Key[KEY_MAP[key]];
  if (/^[a-zA-Z]$/.test(key)) return Key[key.toUpperCase()];
  if (/^[0-9]$/.test(key)) return Key['Num' + key];
  return null;
}

ipcMain.handle('inject-input', async (_event, input) => {
  const { mouse, keyboard, Point, Button } = loadNut();
  if (!input || typeof input.type !== 'string') return false;

  if (input.type === 'mouse') {
    const bounds = input.bounds || { x: 0, y: 0, width: 1920, height: 1080 };
    const point = lib.denormalizePoint(
      { x: Math.min(1, Math.max(0, Number(input.x) || 0)), y: Math.min(1, Math.max(0, Number(input.y) || 0)) },
      bounds,
      Number(input.scaleFactor) || 1
    );
    await mouse.setPosition(new Point(point.x, point.y));
    const button = input.button === 2 ? Button.RIGHT : input.button === 1 ? Button.MIDDLE : Button.LEFT;
    if (input.action === 'click') await mouse.click(button);
    else if (input.action === 'doubleclick') await mouse.doubleClick(button);
    else if (input.action === 'down') await mouse.pressButton(button);
    else if (input.action === 'up') await mouse.releaseButton(button);
    else if (input.action === 'wheel') {
      const amount = Math.max(1, Math.min(10, Math.round(Math.abs(Number(input.deltaY) || 0) / 100) || 1));
      if ((Number(input.deltaY) || 0) > 0) await mouse.scrollDown(amount);
      else await mouse.scrollUp(amount);
    }
    return true;
  }

  if (input.type === 'key') {
    const modifiers = [];
    if (input.ctrlKey) modifiers.push('Control');
    if (input.altKey) modifiers.push('Alt');
    if (input.shiftKey) modifiers.push('Shift');
    if (input.metaKey) modifiers.push('Meta');
    const mainKey = nutKeyFor(String(input.key || ''));
    const modifierKeys = modifiers
      .filter(m => m !== input.key)
      .map(m => nutKeyFor(m))
      .filter(k => k !== null && k !== undefined);

    if (mainKey === null || mainKey === undefined) {
      // Caractere imprimível sem combinação: digita o texto.
      if (input.action === 'down' && String(input.key || '').length === 1 && !input.ctrlKey && !input.altKey && !input.metaKey) {
        await keyboard.type(String(input.key));
        return true;
      }
      return false;
    }
    if (input.action === 'down') {
      await keyboard.pressKey(...modifierKeys, mainKey);
    } else if (input.action === 'up') {
      await keyboard.releaseKey(mainKey, ...modifierKeys.slice().reverse());
    }
    return true;
  }

  return false;
});

// Reinício do PC: somente após confirmação explícita dos dois lados
// (visualizador pede e confirma; dono do host confirma na tela dele).
ipcMain.handle('restart-computer', async () => {
  if (process.platform !== 'win32') {
    throw new Error('Reinício remoto disponível somente no Windows.');
  }
  const { execFile } = require('child_process');
  await new Promise((resolve, reject) => {
    execFile('shutdown.exe', ['/r', '/t', '10', '/c', 'Reinicio solicitado via Acesso Remoto ON com confirmacao do dono.'], (err) => {
      if (err) reject(new Error('Falha ao agendar o reinício: ' + err.message));
      else resolve();
    });
  });
  return true;
});



// ---------------- Gerenciador de arquivos: pastas deste PC ----------------
// Listagem paginada (pastas primeiro) para o painel "Meu computador" e
// para responder ao painel remoto do parceiro durante a sessão
// autorizada. Só caminhos locais absolutos validados em lib.js:
// sem caminho relativo, curinga, dispositivo ou rede UNC. Somente
// leitura aqui — nada de apagar/renomear/executar arquivo.
function listDrives() {
  const entries = [];
  if (process.platform === 'win32') {
    for (let code = 65; code <= 90; code++) {
      const root = String.fromCharCode(code) + ':\\';
      try {
        if (fs.existsSync(root)) {
          entries.push({ name: root, path: root, type: 'dir', size: 0, mtime: 0 });
        }
      } catch (_) { /* unidade indisponível */ }
    }
  } else {
    entries.push({ name: '/', path: '/', type: 'dir', size: 0, mtime: 0 });
  }
  return entries;
}

async function listFolder(request) {
  const valid = lib.validateListRequest(request);
  if (!valid) throw new Error('Caminho inválido para listagem.');
  if (!valid.path) {
    const page = lib.paginateEntries(listDrives(), valid.offset, valid.limit);
    return Object.assign({ path: null, parent: null, isDrives: true }, page);
  }
  let stat;
  try {
    stat = await fs.promises.stat(valid.path);
  } catch (err) {
    throw new Error(err && err.code === 'EPERM' || err && err.code === 'EACCES'
      ? 'Sem permissão para abrir esta pasta: ' + valid.path
      : 'Pasta não encontrada: ' + valid.path);
  }
  if (!stat.isDirectory()) throw new Error('Não é uma pasta: ' + valid.path);
  let dirents;
  try {
    dirents = await fs.promises.readdir(valid.path, { withFileTypes: true });
  } catch (err) {
    throw new Error(err && (err.code === 'EPERM' || err.code === 'EACCES')
      ? 'Sem permissão para abrir esta pasta: ' + valid.path
      : 'Não foi possível listar a pasta: ' + err.message);
  }
  const basic = dirents.map((d) => ({
    name: d.name,
    path: lib.joinWindowsPath(valid.path, d.name),
    type: d.isDirectory() ? 'dir' : 'file',
    size: 0,
    mtime: 0
  })).filter((e) => e.path);
  const sorted = lib.sortDirEntries(basic);
  const page = lib.paginateEntries(sorted, valid.offset, valid.limit);
  // Tamanho/data só da página exibida: pasta enorme não trava a listagem.
  const entries = await Promise.all(page.entries.map(async (entry) => {
    try {
      const st = await fs.promises.stat(entry.path);
      return {
        name: entry.name, path: entry.path,
        type: st.isDirectory() ? 'dir' : 'file',
        size: st.isDirectory() ? 0 : st.size,
        mtime: Math.round(st.mtimeMs)
      };
    } catch (_) {
      return entry; // sem permissão no item: mostra nome/tipo mesmo assim
    }
  }));
  return Object.assign({
    path: valid.path,
    parent: lib.parentWindowsPath(valid.path),
    isDrives: false
  }, page, { entries });
}

ipcMain.handle('fs-list', async (_event, request) => listFolder(request));
ipcMain.handle('fs-places', () => ({
  home: app.getPath('home'),
  downloads: app.getPath('downloads'),
  documents: app.getPath('documents'),
  desktop: app.getPath('desktop'),
  downloadFolder: downloadFolder()
}));
ipcMain.handle('fs-stat', async (_event, filePath) => {
  const valid = lib.normalizeWindowsPath(filePath);
  if (!valid) throw new Error('Caminho de arquivo inválido.');
  let stat;
  try {
    stat = await fs.promises.stat(valid);
  } catch (err) {
    throw new Error(err && (err.code === 'EPERM' || err.code === 'EACCES')
      ? 'Sem permissão para acessar: ' + valid
      : 'Arquivo não encontrado: ' + valid);
  }
  return {
    path: valid,
    name: lib.sanitizeFileName(valid.split('\\').pop()),
    type: stat.isDirectory() ? 'dir' : 'file',
    size: stat.isDirectory() ? 0 : stat.size,
    mtime: Math.round(stat.mtimeMs)
  };
});

// Leitura em fluxo de arquivo em disco para envio (painel local ou
// pedido do parceiro): handle aberto por transferência, pedaço a
// pedaço, nunca o arquivo inteiro na memória.
const readingFiles = new Map(); // id -> {handle, path, size}
ipcMain.handle('file-read-open', async (_event, info) => {
  const valid = lib.normalizeWindowsPath(info && info.path);
  if (!valid) throw new Error('Caminho de arquivo inválido.');
  const stat = await fs.promises.stat(valid).catch((err) => {
    throw new Error(err && (err.code === 'EPERM' || err.code === 'EACCES')
      ? 'Sem permissão para ler: ' + valid
      : 'Arquivo não encontrado: ' + valid);
  });
  if (!stat.isFile()) throw new Error('Só é possível enviar arquivos, não pastas: ' + valid);
  if (!lib.isFileSizeAllowed(stat.size)) {
    throw new Error('Arquivo recusado: limite de 1 GB por arquivo.');
  }
  const handle = await fs.promises.open(valid, 'r');
  readingFiles.set(String(info.id), { handle, path: valid, size: stat.size });
  return {
    path: valid,
    name: lib.sanitizeFileName(valid.split('\\').pop()),
    size: stat.size
  };
});
ipcMain.handle('file-read-chunk', async (_event, id, offset, length) => {
  const entry = readingFiles.get(String(id));
  if (!entry) throw new Error('Leitura não iniciada ou já encerrada.');
  const start = Math.max(0, Math.floor(Number(offset) || 0));
  const wanted = Math.min(256 * 1024, Math.max(0, Math.floor(Number(length) || 0)));
  if (start > entry.size) throw new Error('Posição de leitura fora do arquivo.');
  const buffer = Buffer.alloc(Math.min(wanted, entry.size - start));
  if (!buffer.length) return new Uint8Array(0);
  const { bytesRead } = await entry.handle.read(buffer, 0, buffer.length, start);
  return new Uint8Array(buffer.buffer, buffer.byteOffset, bytesRead);
});
ipcMain.handle('file-read-close', async (_event, id) => {
  const entry = readingFiles.get(String(id));
  if (!entry) return { closed: false };
  readingFiles.delete(String(id));
  await entry.handle.close().catch(() => {});
  return { closed: true };
});

// ---------------- Transferência de arquivos (até 1 GB, em fluxo) ----------------
// O recebimento grava em disco pedaço a pedaço (fs.createWriteStream) num
// arquivo ".parcial"; só vira o arquivo final após conferir tamanho e hash.
// Nada do arquivo inteiro fica na memória. Cancelar/erro apaga o parcial.
const receivingFiles = new Map(); // id -> {stream, partialPath, finalPath, expected, received, hash}
const hashingFiles = new Map(); // id -> hash incremental do lado que envia

function toBuffer(data) {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  throw new Error('Pedaço de arquivo em formato inválido.');
}

ipcMain.handle('file-receive-start', async (_event, info) => {
  const name = lib.sanitizeFileName(info && info.name);
  const size = Number(info && info.size);
  if (!lib.isFileSizeAllowed(size)) {
    throw new Error('Arquivo recusado: limite de 1 GB por arquivo.');
  }
  // Sem diálogo por arquivo: a sessão remota já foi autorizada. Grava
  // na pasta aberta no painel de destino quando ela foi indicada e é
  // uma pasta local válida; senão, na pasta padrão configurada
  // (Downloads/Acesso Remoto ON). Nunca sobrescreve existente.
  let folder = downloadFolder();
  if (info && info.folder) {
    const wanted = lib.normalizeWindowsPath(info.folder);
    if (!wanted) throw new Error('Pasta de destino inválida.');
    const folderStat = await fs.promises.stat(wanted).catch(() => null);
    if (!folderStat || !folderStat.isDirectory()) {
      throw new Error('Pasta de destino não encontrada: ' + wanted);
    }
    folder = wanted;
  }
  fs.mkdirSync(folder, { recursive: true });
  const finalName = lib.uniqueFileName(name, (candidate) =>
    fs.existsSync(path.join(folder, candidate)) ||
    fs.existsSync(path.join(folder, candidate + '.parcial')));
  const finalPath = path.join(folder, finalName);
  const partialPath = finalPath + '.parcial';
  const stream = fs.createWriteStream(partialPath, { flags: 'w' });
  const entry = {
    stream, partialPath, finalPath, expected: size, received: 0,
    hash: crypto.createHash('sha256'), error: null
  };
  stream.on('error', (err) => { entry.error = err; });
  receivingFiles.set(String(info.id), entry);
  return { canceled: false, path: finalPath, name: finalName, folder };
});

ipcMain.handle('file-receive-chunk', async (_event, id, data) => {
  const entry = receivingFiles.get(String(id));
  if (!entry) throw new Error('Recebimento não iniciado ou já encerrado.');
  if (entry.error) throw new Error('Erro ao gravar o arquivo: ' + entry.error.message);
  const buffer = toBuffer(data);
  entry.received += buffer.length;
  if (entry.received > entry.expected) {
    throw new Error('Arquivo recebido maior que o tamanho anunciado.');
  }
  entry.hash.update(buffer);
  if (!entry.stream.write(buffer)) {
    await new Promise((resolve) => entry.stream.once('drain', resolve));
  }
  return { received: entry.received };
});

ipcMain.handle('file-receive-finish', async (_event, id) => {
  const entry = receivingFiles.get(String(id));
  if (!entry) throw new Error('Recebimento não encontrado.');
  receivingFiles.delete(String(id));
  await new Promise((resolve, reject) => {
    entry.stream.end((err) => (err || entry.error ? reject(err || entry.error) : resolve()));
  }).catch(async (err) => {
    await fs.promises.unlink(entry.partialPath).catch(() => {});
    throw new Error('Erro ao finalizar o arquivo: ' + err.message);
  });
  if (entry.received !== entry.expected) {
    await fs.promises.unlink(entry.partialPath).catch(() => {});
    throw new Error('Arquivo incompleto: recebidos ' + entry.received +
      ' de ' + entry.expected + ' bytes. O parcial foi apagado.');
  }
  const sha256 = entry.hash.digest('hex');
  await fs.promises.rename(entry.partialPath, entry.finalPath);
  return { path: entry.finalPath, size: entry.received, sha256 };
});

ipcMain.handle('file-receive-abort', async (_event, id) => {
  const entry = receivingFiles.get(String(id));
  if (!entry) return { aborted: false };
  receivingFiles.delete(String(id));
  entry.stream.destroy();
  await fs.promises.unlink(entry.partialPath).catch(() => {});
  return { aborted: true };
});

// Hash incremental do arquivo que está sendo enviado (conferência final).
ipcMain.handle('file-hash-start', (_event, id) => {
  hashingFiles.set(String(id), crypto.createHash('sha256'));
  return true;
});
ipcMain.handle('file-hash-update', (_event, id, data) => {
  const hash = hashingFiles.get(String(id));
  if (!hash) throw new Error('Hash não iniciado.');
  hash.update(toBuffer(data));
  return true;
});
ipcMain.handle('file-hash-finish', (_event, id) => {
  const hash = hashingFiles.get(String(id));
  hashingFiles.delete(String(id));
  if (!hash) throw new Error('Hash não encontrado.');
  return { sha256: hash.digest('hex') };
});
