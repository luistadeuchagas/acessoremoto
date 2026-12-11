// Criptografia dos dados de conexão em repouso (processo principal).
// No Windows, o main usa safeStorage do Electron (DPAPI, ligado à conta do
// usuário). Este módulo é o FALLBACK AES-256-GCM para quando o safeStorage
// não estiver disponível: a chave aleatória fica num arquivo separado
// (vault.key, permissão 0600), fora do arquivo de dados — copiar só o
// config.json não revela códigos/senhas/favoritos. Nunca texto puro.
'use strict';
const crypto = require('crypto');

const ENVELOPE_VERSION = 1;

function isEncryptedEnvelope(value) {
  return !!(value && typeof value === 'object' &&
    value.__acessoRemotoOnEncrypted === ENVELOPE_VERSION &&
    typeof value.alg === 'string' && typeof value.data === 'string');
}

function makeSafeStorageEnvelope(base64Data) {
  return { __acessoRemotoOnEncrypted: ENVELOPE_VERSION, alg: 'electron-safe-storage', data: String(base64Data) };
}

function generateVaultKey() {
  return crypto.randomBytes(32); // AES-256
}

function keyFromStored(stored) {
  // Aceita Buffer, hex ou base64 (arquivo vault.key).
  if (Buffer.isBuffer(stored) && stored.length === 32) return stored;
  const text = String(stored || '').trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) return Buffer.from(text, 'hex');
  const buf = Buffer.from(text, 'base64');
  return buf.length === 32 ? buf : null;
}

function encryptJsonAesGcm(value, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(value), 'utf8');
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    __acessoRemotoOnEncrypted: ENVELOPE_VERSION,
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: data.toString('base64')
  };
}

function decryptJsonAesGcm(envelope, key) {
  if (!isEncryptedEnvelope(envelope) || envelope.alg !== 'aes-256-gcm') {
    throw new Error('Envelope de criptografia inválido.');
  }
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm', key, Buffer.from(envelope.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(envelope.data, 'base64')),
    decipher.final() // lança se o conteúdo foi adulterado
  ]);
  return JSON.parse(plain.toString('utf8'));
}

// Migração: arquivo antigo em texto puro (objeto de configuração comum) é
// reconhecido, lido uma vez e regravado criptografado pelo chamador.
function parseStoredConfig(rawText, decryptEnvelope) {
  const parsed = JSON.parse(rawText);
  if (isEncryptedEnvelope(parsed)) {
    return { config: decryptEnvelope(parsed), migrated: false, encrypted: true };
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    return { config: parsed, migrated: true, encrypted: false };
  }
  throw new Error('Arquivo de configuração em formato desconhecido.');
}

module.exports = {
  ENVELOPE_VERSION,
  isEncryptedEnvelope,
  makeSafeStorageEnvelope,
  generateVaultKey,
  keyFromStored,
  encryptJsonAesGcm,
  decryptJsonAesGcm,
  parseStoredConfig
};
