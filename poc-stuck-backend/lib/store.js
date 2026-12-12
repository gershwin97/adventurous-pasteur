'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/**
 * JSON file store (PoC persistence).
 *
 * Collections are arrays: users, credentials, devices, recoveryCodes,
 * authSessions. Every save is atomic: write to a temp file in the same
 * directory, fsync, then rename over the target (rename is atomic on POSIX
 * and on Windows via Node's MoveFileEx replacement), then best-effort fsync
 * of the directory. A crash mid-write therefore leaves either the old or
 * the new complete file, never a torn one.
 *
 * The pre-dual-signature format ({users:{}, credentials:{username:{...}}})
 * is migrated on load: legacy credentials have no paired authorized device,
 * so they are imported as revoked — those accounts must re-register a
 * passkey+device pair before they can sign in again.
 */

const COLLECTIONS = ['users', 'credentials', 'devices', 'recoveryCodes', 'authSessions'];

function emptyDb() {
  return { users: [], credentials: [], devices: [], recoveryCodes: [], authSessions: [] };
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function migrateLegacy(raw) {
  const db = emptyDb();
  const now = Math.floor(Date.now() / 1000);
  const legacyCreds = isPlainObject(raw.credentials) ? raw.credentials : {};
  const usernames = new Set([
    ...(isPlainObject(raw.users) ? Object.keys(raw.users) : []),
    ...Object.keys(legacyCreds),
  ]);
  for (const username of usernames) {
    const userId = crypto.randomBytes(16).toString('hex');
    db.users.push({
      userId,
      username,
      userHandle: crypto.randomBytes(16).toString('base64url'),
      createdAt: now,
      migratedLegacy: true,
    });
    const cred = legacyCreds[username];
    if (cred && cred.credentialID) {
      db.credentials.push({
        credentialId: Buffer.from(String(cred.credentialID), 'base64').toString('base64url'),
        userId,
        username,
        publicKey: cred.publicKey
          ? Buffer.from(String(cred.publicKey), 'base64').toString('base64url')
          : null,
        signCount: cred.counter || 0,
        be: null,
        bs: null,
        aaguid: null,
        transports: ['hybrid'],
        status: 'revoked', // no paired device: cannot sign in under dual-signature
        createdAt: now,
        revokedAt: now,
        migratedLegacy: true,
      });
    }
  }
  return db;
}

function normalize(raw) {
  if (!isPlainObject(raw)) return emptyDb();
  const looksLegacy =
    isPlainObject(raw.credentials) || isPlainObject(raw.users);
  if (looksLegacy) return migrateLegacy(raw);
  const db = emptyDb();
  for (const name of COLLECTIONS) {
    if (Array.isArray(raw[name])) db[name] = raw[name];
  }
  return db;
}

class JsonStore {
  constructor(dbPath) {
    if (!dbPath) throw new Error('JsonStore requires a path');
    this.path = dbPath;
    this.data = this.load();
  }

  load() {
    let raw = null;
    try {
      raw = JSON.parse(fs.readFileSync(this.path, 'utf8'));
    } catch (err) {
      if (err.code !== 'ENOENT') {
        // Corrupt file: fail loudly rather than silently wiping accounts.
        throw new Error(`Cannot read database ${this.path}: ${err.message}`);
      }
    }
    const data = normalize(raw);
    // Persist immediately if we created or migrated the file so the on-disk
    // shape always matches the in-memory one.
    if (raw === null || JSON.stringify(raw) !== JSON.stringify(data)) {
      this.data = data;
      this.save();
    }
    return data;
  }

  save() {
    const dir = path.dirname(this.path);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = path.join(
      dir,
      `.${path.basename(this.path)}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`
    );
    const payload = JSON.stringify(this.data, null, 2) + '\n';
    const fd = fs.openSync(tmp, 'w');
    try {
      fs.writeFileSync(fd, payload, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.path);
    // Best-effort directory fsync so the rename itself is durable.
    try {
      const dirFd = fs.openSync(dir, 'r');
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    } catch (e) {
      /* directory fsync unsupported on some platforms (e.g. Windows) */
    }
  }

  /** Run a mutation then persist atomically. Returns the mutation result. */
  transact(fn) {
    const result = fn(this.data);
    this.save();
    return result;
  }
}

module.exports = { JsonStore, emptyDb, normalize, COLLECTIONS };
