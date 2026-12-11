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
  unattendedVerify: (password) => ipcRenderer.invoke('unattended-verify', password),
  sessionAttempt: (success) => ipcRenderer.invoke('session-attempt', success),
  connectionLogList: () => ipcRenderer.invoke('connection-log-list'),
  connectionLogAdd: (entry) => ipcRenderer.invoke('connection-log-add', entry),
  notifySession: (info) => ipcRenderer.invoke('notify-session', info),
  restartComputer: () => ipcRenderer.invoke('restart-computer')
});
