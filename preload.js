// Ponte segura entre a interface e o processo principal.
// contextIsolation ligado, nodeIntegration desligado: a interface só
// enxerga estas funções, nunca o Node diretamente.
'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('remoteApi', {
  listScreens: () => ipcRenderer.invoke('list-screens'),
  injectInput: (input) => ipcRenderer.invoke('inject-input', input),
  unattendedStatus: () => ipcRenderer.invoke('unattended-status'),
  unattendedSetPassword: (password) => ipcRenderer.invoke('unattended-set-password', password),
  unattendedSetEnabled: (enabled) => ipcRenderer.invoke('unattended-set-enabled', enabled),
  unattendedVerify: (password, attemptId, remoteCode) => ipcRenderer.invoke('unattended-verify', password, attemptId, remoteCode),
  sessionAttempt: (success, attemptId, remoteCode) => ipcRenderer.invoke('session-attempt', success, attemptId, remoteCode),
  vaultLoad: () => ipcRenderer.invoke('vault-load'),
  vaultSave: (partial) => ipcRenderer.invoke('vault-save', partial),
  connectionLogList: () => ipcRenderer.invoke('connection-log-list'),
  connectionLogAdd: (entry) => ipcRenderer.invoke('connection-log-add', entry),
  notifySession: (info) => ipcRenderer.invoke('notify-session', info),
  sessionWindow: (action) => ipcRenderer.invoke('session-window', action),
  restartComputer: () => ipcRenderer.invoke('restart-computer'),
  fileFolderInfo: () => ipcRenderer.invoke('file-folder-info'),
  fileFolderChoose: () => ipcRenderer.invoke('file-folder-choose'),
  fileFolderReset: () => ipcRenderer.invoke('file-folder-reset'),
  transferLogList: () => ipcRenderer.invoke('transfer-log-list'),
  transferLogAdd: (entry) => ipcRenderer.invoke('transfer-log-add', entry),
  fileReceiveStart: (info) => ipcRenderer.invoke('file-receive-start', info),
  fileReceiveChunk: (id, data) => ipcRenderer.invoke('file-receive-chunk', id, data),
  fileReceiveFinish: (id) => ipcRenderer.invoke('file-receive-finish', id),
  fileReceiveAbort: (id) => ipcRenderer.invoke('file-receive-abort', id),
  fileHashStart: (id) => ipcRenderer.invoke('file-hash-start', id),
  fileHashUpdate: (id, data) => ipcRenderer.invoke('file-hash-update', id, data),
  fileHashFinish: (id) => ipcRenderer.invoke('file-hash-finish', id),
  fsList: (request) => ipcRenderer.invoke('fs-list', request),
  fsPlaces: () => ipcRenderer.invoke('fs-places'),
  fsStat: (filePath) => ipcRenderer.invoke('fs-stat', filePath),
  fileReadOpen: (info) => ipcRenderer.invoke('file-read-open', info),
  fileReadChunk: (id, offset, length) => ipcRenderer.invoke('file-read-chunk', id, offset, length),
  fileReadClose: (id) => ipcRenderer.invoke('file-read-close', id)
});
