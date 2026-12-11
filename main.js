// Acesso Remoto ON — processo principal do Electron.
// Responsável por: janela, lista de monitores, injeção de mouse/teclado
// (nut-js, carregado sob demanda), senha de acesso automático (hash scrypt
// em arquivo local do usuário) e registro local de conexões.
// Nenhuma senha é registrada em log.
'use strict';
const { app, BrowserWindow, ipcMain, desktopCapturer, screen, session, Notification } = require('electron');
const path = require('path');
const fs = require('fs');
const { defaultConfig, setUnattendedPassword, verifyUnattendedPassword, AttemptLimiter } = require('./src/auth');
const lib = require('./src/lib');

let mainWindow = null;
let config = defaultConfig();
const unattendedLimiter = new AttemptLimiter();
const sessionLimiter = new AttemptLimiter();

function configPath() {
  return path.join(app.getPath('userData'), 'config.json');
}

function loadConfig() {
  try {
    const raw = fs.readFileSync(configPath(), 'utf8');
    const parsed = JSON.parse(raw);
    config = Object.assign(defaultConfig(), parsed);
    if (!Array.isArray(config.connectionLog)) config.connectionLog = [];
  } catch (_) {
    config = defaultConfig(); // desligado por padrão, sem senha de fábrica
  }
  return config;
}

function saveConfig() {
  try {
    fs.mkdirSync(path.dirname(configPath()), { recursive: true });
    fs.writeFileSync(configPath(), JSON.stringify(config, null, 2), { mode: 0o600 });
  } catch (err) {
    console.error('Falha ao salvar configuração local:', err.message);
  }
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
      sandbox: true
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
ipcMain.handle('unattended-verify', (_event, password) => {
  const gate = unattendedLimiter.check();
  if (!gate.allowed) return { ok: false, retryAfterMs: gate.retryAfterMs, reason: 'locked' };
  const ok = verifyUnattendedPassword(config, password);
  if (ok) {
    unattendedLimiter.registerSuccess();
    return { ok: true, retryAfterMs: 0 };
  }
  const failure = unattendedLimiter.registerFailure();
  return { ok: false, retryAfterMs: failure.retryAfterMs, reason: 'wrong-password' };
});

// Limite de tentativas também para a senha de sessão (aceite manual).
ipcMain.handle('session-attempt', (_event, success) => {
  if (success) {
    sessionLimiter.registerSuccess();
    return { ok: true, retryAfterMs: 0 };
  }
  const gate = sessionLimiter.check();
  if (!gate.allowed) return { ok: false, retryAfterMs: gate.retryAfterMs };
  const failure = sessionLimiter.registerFailure();
  return { ok: false, retryAfterMs: failure.retryAfterMs };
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
