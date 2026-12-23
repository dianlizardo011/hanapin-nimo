import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const DB_FILE = path.join(__dirname, 'nimo_cloud_db.json');
const DB_BACKUP_FILE = path.join(__dirname, 'nimo_cloud_db.bak.json');
const LOG_FILE = path.join(__dirname, 'nimo_system_logs.json');

const SESSION_COOKIE_NAME = 'hanapin_nimo_session';
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const REQUEST_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes
const MAX_LOG_ENTRIES = 5000;

// Use env SESSION_SECRET if provided; otherwise generate an ephemeral in-memory key per boot
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_STATUSES = new Set(['Available', 'Busy', 'Out of Office']);
const ALLOWED_PHOTO_RE = /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i;
const MAX_PHOTO_LENGTH = 2_200_000; // ~1.6MB base64 ceiling

const DEFAULT_DB = {
  personnel_directory: [],
  requests: [],
  accounts: {},
  whitelist: [
    { id: '6439240', name: 'Registrar Officer' },
    { id: '4201299', name: 'School Librarian' },
    { id: '5109823', name: 'SHS Teacher Adviser 1' },
    { id: '5109824', name: 'SHS Teacher Adviser 2' },
    { id: '7320145', name: 'JHS Teacher Adviser 1' },
    { id: '7320146', name: 'ICT Coordinator / Teacher' }
  ],
  suspended_students: [],
  admin_credential: null
};

const DEFAULT_LOGS = {
  stats: {
    firstStartedAt: new Date().toISOString(),
    lastBootAt: null,
    lastHeartbeatAt: null,
    totalStarts: 0,
    totalUptimeMs: 0,
    totalDowntimeMs: 0,
    failedRequests: 0,
    queueAnomalies: 0,
    securityEvents: 0,
    recoveryEvents: 0
  },
  entries: []
};

const processStartTimeMs = Date.now();
let lastTickMs = processStartTimeMs;

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function atomicWriteJson(filePath, data) {
  const tmpFile = `${filePath}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpFile, filePath);
}

// =========================================================
// RELIABILITY & SYSTEM LOGGING ENGINE
// =========================================================
function readLogsState() {
  try {
    if (!fs.existsSync(LOG_FILE)) {
      const initial = clone(DEFAULT_LOGS);
      atomicWriteJson(LOG_FILE, initial);
      return initial;
    }
    const parsed = JSON.parse(fs.readFileSync(LOG_FILE, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return clone(DEFAULT_LOGS);
    }
    return {
      stats: { ...clone(DEFAULT_LOGS.stats), ...(parsed.stats || {}) },
      entries: Array.isArray(parsed.entries) ? parsed.entries : []
    };
  } catch {
    return clone(DEFAULT_LOGS);
  }
}

let logsState = readLogsState();

function persistLogs() {
  try {
    atomicWriteJson(LOG_FILE, logsState);
  } catch (err) {
    console.warn('Could not persist system logs:', err.message);
  }
}

function recordLog(category, level, actorRole, message, code = '') {
  const entry = {
    id: `LOG-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    timestamp: new Date().toISOString(),
    category, // 'uptime' | 'error' | 'queue' | 'security' | 'recovery'
    level,    // 'info' | 'warn' | 'error'
    actorRole: actorRole || 'system',
    code: code ? String(code) : '',
    message: String(message || '').slice(0, 320)
  };

  logsState.entries.push(entry);
  if (logsState.entries.length > MAX_LOG_ENTRIES) {
    logsState.entries.splice(0, logsState.entries.length - MAX_LOG_ENTRIES);
  }

  if (category === 'error') logsState.stats.failedRequests += 1;
  if (category === 'queue' && (level === 'warn' || level === 'error')) logsState.stats.queueAnomalies += 1;
  if (category === 'security') logsState.stats.securityEvents += 1;
  if (category === 'recovery') logsState.stats.recoveryEvents += 1;

  persistLogs();
}

function recordBootStats() {
  const now = Date.now();
  const prevHeartbeat = logsState.stats.lastHeartbeatAt ? Date.parse(logsState.stats.lastHeartbeatAt) : NaN;
  if (!Number.isNaN(prevHeartbeat) && now > prevHeartbeat) {
    const gap = now - prevHeartbeat;
    // Count gaps > 2 minutes as downtime/sleep interval for trial uptime reporting
    if (gap > 2 * 60 * 1000) {
      logsState.stats.totalDowntimeMs += gap;
      recordLog('recovery', 'warn', 'system', `Recovered after ${Math.round(gap / 1000)}s server pause/restart.`, 'RESTART_GAP');
    }
  }
  logsState.stats.totalStarts += 1;
  logsState.stats.lastBootAt = new Date(now).toISOString();
  logsState.stats.lastHeartbeatAt = new Date(now).toISOString();
  recordLog('uptime', 'info', 'system', `Server started (boot #${logsState.stats.totalStarts}).`, 'BOOT');
}

function flushUptimeTick() {
  const now = Date.now();
  const delta = Math.max(0, now - lastTickMs);
  lastTickMs = now;
  logsState.stats.totalUptimeMs += delta;
  logsState.stats.lastHeartbeatAt = new Date(now).toISOString();
  persistLogs();
}

function getUptimeSummary() {
  const liveDelta = Math.max(0, Date.now() - lastTickMs);
  const totalUptimeMs = (logsState.stats.totalUptimeMs || 0) + liveDelta;
  const totalDowntimeMs = logsState.stats.totalDowntimeMs || 0;
  const totalWindowMs = totalUptimeMs + totalDowntimeMs;
  const uptimePct = totalWindowMs > 0 ? ((totalUptimeMs / totalWindowMs) * 100) : 100;
  return {
    firstStartedAt: logsState.stats.firstStartedAt,
    lastBootAt: logsState.stats.lastBootAt,
    currentSessionSec: Math.round((Date.now() - processStartTimeMs) / 1000),
    totalUptimeSec: Math.round(totalUptimeMs / 1000),
    totalDowntimeSec: Math.round(totalDowntimeMs / 1000),
    uptimePct: Number(uptimePct.toFixed(2)),
    totalStarts: logsState.stats.totalStarts || 1,
    failedRequests: logsState.stats.failedRequests || 0,
    queueAnomalies: logsState.stats.queueAnomalies || 0,
    securityEvents: logsState.stats.securityEvents || 0,
    recoveryEvents: logsState.stats.recoveryEvents || 0,
    totalEntries: logsState.entries.length
  };
}

// Formula-injection-safe CSV cell formatting for Excel
function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

// =========================================================
// PASSWORD HASHING (Salted scrypt via built-in node:crypto)
// =========================================================
function hashPassword(plainPassword) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plainPassword), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function scryptAsync(password, salt, keylen) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keylen, (err, derivedKey) => {
      if (err) return reject(err);
      resolve(derivedKey);
    });
  });
}

async function hashPasswordAsync(plainPassword) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scryptAsync(String(plainPassword), salt, 64);
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

async function verifyPasswordAsync(plainPassword, storedHash) {
  if (typeof plainPassword !== 'string' || typeof storedHash !== 'string') return false;
  if (!storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = await scryptAsync(plainPassword, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function safeEqualStrings(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a)).digest();
  const hashB = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

// =========================================================
// ATOMIC JSON DATABASE WITH AUTOMATIC BACKUP RECOVERY
// =========================================================
function normalizeDb(parsed) {
  const db = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : clone(DEFAULT_DB);
  if (!Array.isArray(db.personnel_directory)) db.personnel_directory = [];
  if (!Array.isArray(db.requests)) db.requests = [];
  if (!db.accounts || typeof db.accounts !== 'object' || Array.isArray(db.accounts)) db.accounts = {};
  if (!Array.isArray(db.whitelist)) db.whitelist = clone(DEFAULT_DB.whitelist);
  if (!Array.isArray(db.suspended_students)) db.suspended_students = [];
  if (!db.admin_credential || typeof db.admin_credential !== 'object') db.admin_credential = null;
  return db;
}

function readDb() {
  try {
    if (!fs.existsSync(DB_FILE)) {
      if (fs.existsSync(DB_BACKUP_FILE)) {
        const backup = normalizeDb(JSON.parse(fs.readFileSync(DB_BACKUP_FILE, 'utf8')));
        atomicWriteJson(DB_FILE, backup);
        recordLog('recovery', 'warn', 'system', 'Primary data store missing; recovered from rolling backup.', 'DB_RECOVERED');
        return backup;
      }
      const initial = clone(DEFAULT_DB);
      atomicWriteJson(DB_FILE, initial);
      return initial;
    }
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    return normalizeDb(JSON.parse(raw));
  } catch {
    if (fs.existsSync(DB_BACKUP_FILE)) {
      try {
        const backup = normalizeDb(JSON.parse(fs.readFileSync(DB_BACKUP_FILE, 'utf8')));
        atomicWriteJson(DB_FILE, backup);
        recordLog('recovery', 'warn', 'system', 'Primary data store unreadable; restored from rolling backup.', 'DB_BACKUP_RESTORE');
        return backup;
      } catch {
        // Fallback below
      }
    }
    recordLog('recovery', 'error', 'system', 'Database recovery fell back to empty default state.', 'DB_DEFAULT_FALLBACK');
    return clone(DEFAULT_DB);
  }
}

function writeDb(data) {
  // Maintain a verified rolling backup of the previous file before atomic swap
  try {
    if (fs.existsSync(DB_FILE)) {
      const prevRaw = fs.readFileSync(DB_FILE, 'utf8');
      JSON.parse(prevRaw); // ensure valid JSON before overwriting backup
      const bakTmp = `${DB_BACKUP_FILE}.tmp`;
      fs.writeFileSync(bakTmp, prevRaw, 'utf8');
      fs.renameSync(bakTmp, DB_BACKUP_FILE);
    }
  } catch {
    // Do not overwrite good backup if previous primary was corrupted
  }
  atomicWriteJson(DB_FILE, normalizeDb(data));
}

function migrateLegacyPasswordsOnStartup() {
  const db = readDb();
  let migratedCount = 0;

  for (const [key, acc] of Object.entries(db.accounts)) {
    if (UNSAFE_KEYS.has(key) || !acc || typeof acc !== 'object') continue;
    if (typeof acc.password === 'string' && !acc.passwordHash) {
      acc.passwordHash = hashPassword(acc.password);
      delete acc.password;
      acc.migratedAt = new Date().toISOString();
      migratedCount += 1;
    }
  }

  if (migratedCount > 0) {
    writeDb(db);
    recordLog('recovery', 'info', 'system', `Upgraded ${migratedCount} account password(s) to salted scrypt hash.`, 'PWD_MIGRATION');
  }
}

function expireStaleRequests(db) {
  const now = Date.now();
  let changed = false;
  for (const r of db.requests) {
    if (r && r.status === 'pending' && typeof r.timestamp === 'number' && now - r.timestamp > REQUEST_EXPIRY_MS) {
      r.status = 'expired';
      r.expiredAt = new Date(now).toISOString();
      changed = true;
    }
  }
  if (changed) {
    writeDb(db);
  }
  return changed;
}

function getEnvAdminPin() {
  return typeof process.env.ADMIN_PIN === 'string' ? process.env.ADMIN_PIN.trim() : '';
}

function isAdminConfigured(db) {
  return getEnvAdminPin().length > 0 || !!(db.admin_credential && typeof db.admin_credential.passwordHash === 'string');
}

async function verifyAdminPinAsync(pin, db) {
  const envPin = getEnvAdminPin();
  if (envPin.length > 0) {
    return safeEqualStrings(pin, envPin);
  }
  if (db.admin_credential && typeof db.admin_credential.passwordHash === 'string') {
    return verifyPasswordAsync(pin, db.admin_credential.passwordHash);
  }
  return false;
}

// =========================================================
// SIGNED HTTP-ONLY SESSION COOKIES
// =========================================================
function signSessionToken(payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifySessionToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.exp !== 'number' || parsed.exp < Date.now()) return null;
    if (!['student', 'personnel', 'admin'].includes(parsed.role)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const out = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k && !UNSAFE_KEYS.has(k)) {
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function setSessionCookie(res, role, sub) {
  const token = signSessionToken({
    sub: String(sub),
    role,
    exp: Date.now() + SESSION_TTL_MS
  });
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}; HttpOnly; Secure; SameSite=None; Partitioned`
  );
}

function clearSessionCookie(res) {
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned`
  );
}

function getSession(req) {
  const cookies = parseCookies(req);
  const cookieToken = cookies[SESSION_COOKIE_NAME];
  if (cookieToken) return verifySessionToken(cookieToken);
  return null;
}

function isSameOriginOrCustomHeader(req) {
  if (req.headers['x-requested-with'] === 'HanapinNimo') return true;
  const origin = req.headers.origin;
  if (!origin) return false;
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
    return Boolean(expectedHost && originHost === expectedHost);
  } catch {
    return false;
  }
}

function requireCsrfCheck(req, res, next) {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    if (!isSameOriginOrCustomHeader(req)) {
      recordLog('security', 'warn', 'anonymous', `Blocked cross-origin ${req.method} ${req.path}.`, 'CSRF_BLOCK');
      return res.status(403).json({ status: 'error', message: 'Request blocked by origin security check.' });
    }
  }
  next();
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    const session = getSession(req);
    if (!session) {
      return res.status(401).json({ status: 'error', message: 'Please sign in to continue.' });
    }
    if (!allowedRoles.includes(session.role)) {
      recordLog('security', 'warn', session.role, `Blocked unauthorized ${req.method} ${req.path}.`, 'RBAC_DENY');
      return res.status(403).json({ status: 'error', message: 'You do not have permission for this action.' });
    }
    req.session = session;
    next();
  };
}

function isStudentSuspended(db, lrn) {
  return db.suspended_students.map(String).includes(String(lrn));
}

function isDepEdWhitelisted(db, id) {
  return db.whitelist.some(item => item && String(item.id) === String(id));
}

function studentHasActiveCommitment(db, lrn) {
  const target = String(lrn);
  const hasPending = db.requests.some(r => r && String(r.studentId) === target && r.status === 'pending');
  const hasQueue = db.personnel_directory.some(
    p => p && Array.isArray(p.activeQueue) && p.activeQueue.some(q => q && String(q.studentId) === target)
  );
  return { hasPending, hasQueue, active: hasPending || hasQueue };
}

function getNextTicketNumber(personnel) {
  const queue = Array.isArray(personnel.activeQueue) ? personnel.activeQueue : [];
  const maxInQueue = queue.reduce((max, t) => Math.max(max, Number(t.ticketNumber) || 0), 0);
  const prevCounter = Number(personnel.lastTicketNumber) || 0;
  const next = Math.max(maxInQueue, prevCounter) + 1;
  personnel.lastTicketNumber = next;
  return next;
}

// Initialize boot state & migrate legacy accounts safely
recordBootStats();
migrateLegacyPasswordsOnStartup();

// Periodic heartbeat every 60 seconds for uptime metrics
const heartbeatTimer = setInterval(flushUptimeTick, 60 * 1000);
heartbeatTimer.unref?.();

process.on('SIGTERM', () => {
  flushUptimeTick();
  recordLog('uptime', 'info', 'system', 'Server received shutdown signal (SIGTERM).', 'SHUTDOWN');
  process.exit(0);
});
process.on('SIGINT', () => {
  flushUptimeTick();
  recordLog('uptime', 'info', 'system', 'Server received shutdown signal (SIGINT).', 'SHUTDOWN');
  process.exit(0);
});

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '4mb' }));

// Bridge unified api.php?route=... calls to Express /api/... routes
// so the exact same frontend works identically on InfinityFree (PHP) and Node.js.
app.use((req, res, next) => {
  if (req.path === '/api.php' && typeof req.query.route === 'string' && req.query.route.trim() !== '') {
    const cleanRoute = req.query.route.trim().replace(/__/g, '/').replace(/^\/+/, '');
    if (cleanRoute.includes('..') || cleanRoute.includes('\\')) {
      return res.status(400).json({ status: 'error', message: 'Invalid API route.' });
    }
    const override = String(req.query._method || req.headers['x-http-method-override'] || '').toUpperCase();
    if (['PUT', 'DELETE', 'PATCH'].includes(override)) {
      req.method = override;
    }
    const params = new URLSearchParams();
    for (const [key, val] of Object.entries(req.query)) {
      if (key === 'route' || key === '_method') continue;
      if (Array.isArray(val)) {
        val.forEach(v => params.append(key, String(v)));
      } else if (val !== undefined) {
        params.append(key, String(val));
      }
    }
    const qs = params.toString();
    req.url = `/api/${cleanRoute}${qs ? `?${qs}` : ''}`;
  }
  next();
});

// Track API HTTP error responses (never logs request bodies, passwords, or cookies)
app.use('/api', (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  res.on('finish', () => {
    if (res.statusCode >= 400 && !req.path.startsWith('/admin/logs')) {
      const actor = req.session?.role || getSession(req)?.role || 'anonymous';
      const loggedPath = `${req.baseUrl || '/api'}${req.path || ''}`.split('?')[0];
      recordLog('error', res.statusCode >= 500 ? 'error' : 'warn', actor, `HTTP ${res.statusCode} on ${req.method} ${loggedPath}`, String(res.statusCode));
    }
  });
  next();
});

app.use('/api', requireCsrfCheck);

// Legacy api.php endpoint locked down (no open reads of accounts/passwords or unauthenticated writes)
app.all('/api.php', (req, res) => {
  const action = typeof req.query.action === 'string' ? req.query.action : 'status';
  if (action === 'pull' || action === 'push') {
    recordLog('security', 'warn', 'anonymous', `Blocked legacy unauthenticated /api.php?action=${action} call.`, 'LEGACY_API_BLOCK');
    return res.status(403).json({
      status: 'error',
      message: 'Direct sync endpoint disabled. Please use the authenticated Hanapin Nimo portal.'
    });
  }
  return res.json({
    status: 'online',
    message: 'Hanapin Nimo Cloud Engine Operational.'
  });
});

// =========================================================
// AUTHENTICATION ENDPOINTS
// =========================================================
app.get('/api/auth/session', (req, res) => {
  const session = getSession(req);
  if (!session) {
    return res.json({ authenticated: false });
  }
  return res.json({
    authenticated: true,
    role: session.role,
    id: session.sub
  });
});

app.get('/api/auth/admin-status', (req, res) => {
  const db = readDb();
  return res.json({
    configured: isAdminConfigured(db)
  });
});

app.post('/api/auth/check', (req, res) => {
  const role = req.body?.role;
  const id = typeof req.body?.id === 'string' ? req.body.id.trim() : '';

  if (role !== 'student' && role !== 'personnel') {
    return res.status(400).json({ status: 'error', message: 'Invalid portal role.' });
  }

  const db = readDb();

  if (role === 'student') {
    if (!/^\d{12}$/.test(id)) {
      return res.status(400).json({ status: 'error', message: 'Invalid LRN. Student LRN must be exactly 12 numeric digits.' });
    }
    if (isStudentSuspended(db, id)) {
      recordLog('security', 'warn', 'student', `Suspended student LRN attempted access: ${id}.`, 'SUSPENDED_BLOCK');
      return res.status(403).json({ status: 'error', message: 'This student LRN has been suspended by the School Administrator.' });
    }
  } else {
    if (!/^\d{7}$/.test(id)) {
      return res.status(400).json({ status: 'error', message: 'Invalid DepEd ID. Personnel ID must be exactly 7 numeric digits.' });
    }
    if (!isDepEdWhitelisted(db, id)) {
      recordLog('security', 'warn', 'personnel', `Unlisted DepEd ID attempted access: ${id}.`, 'UNLISTED_ID');
      return res.status(403).json({ status: 'error', message: 'Unauthorized ID. This DepEd ID is not on the DNIHS Authorized Roster. Contact ICT Admin.' });
    }
  }

  const accKey = `nimo_${role}_${id}`;
  const exists = Boolean(db.accounts[accKey] && (db.accounts[accKey].passwordHash || db.accounts[accKey].password));
  return res.json({ status: 'success', exists });
});

app.post('/api/auth/login', async (req, res) => {
  const role = req.body?.role;
  const id = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (role !== 'student' && role !== 'personnel') {
    return res.status(400).json({ status: 'error', message: 'Invalid portal role.' });
  }
  if (password.length < 4) {
    return res.status(400).json({ status: 'error', message: 'Password must be at least 4 characters long.' });
  }

  const db = readDb();

  if (role === 'student') {
    if (!/^\d{12}$/.test(id)) {
      return res.status(400).json({ status: 'error', message: 'Student LRN must be exactly 12 digits.' });
    }
    if (isStudentSuspended(db, id)) {
      return res.status(403).json({ status: 'error', message: 'This student LRN has been suspended by the School Administrator.' });
    }
  } else {
    if (!/^\d{7}$/.test(id)) {
      return res.status(400).json({ status: 'error', message: 'DepEd ID must be exactly 7 digits.' });
    }
    if (!isDepEdWhitelisted(db, id)) {
      return res.status(403).json({ status: 'error', message: 'Unauthorized DepEd ID.' });
    }
  }

  const accKey = `nimo_${role}_${id}`;
  const account = db.accounts[accKey];
  const valid = Boolean(account && account.passwordHash && await verifyPasswordAsync(password, account.passwordHash));
  if (!valid) {
    recordLog('security', 'warn', role, `Failed login attempt for ${role} ID ${id}.`, 'LOGIN_FAIL');
    return res.status(401).json({ status: 'error', message: 'Incorrect password. Access denied.' });
  }

  setSessionCookie(res, role, id);
  recordLog('security', 'info', role, `${role === 'student' ? 'Student' : 'Personnel'} signed in (${id}).`, 'LOGIN_OK');
  return res.json({ status: 'success', user: { id, role } });
});

app.post('/api/auth/register', async (req, res) => {
  const role = req.body?.role;
  const id = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const privacyConsent = req.body?.privacyConsent === true;

  if (role !== 'student' && role !== 'personnel') {
    return res.status(400).json({ status: 'error', message: 'Invalid portal role.' });
  }
  if (!privacyConsent) {
    return res.status(400).json({ status: 'error', message: 'Please accept the Data Privacy notice (RA 10173) before registering.' });
  }
  if (password.length < 4) {
    return res.status(400).json({ status: 'error', message: 'Password must be at least 4 characters long.' });
  }

  const db = readDb();

  if (role === 'student') {
    if (!/^\d{12}$/.test(id)) {
      return res.status(400).json({ status: 'error', message: 'Student LRN must be exactly 12 digits.' });
    }
    if (isStudentSuspended(db, id)) {
      return res.status(403).json({ status: 'error', message: 'This student LRN has been suspended.' });
    }
  } else {
    if (!/^\d{7}$/.test(id)) {
      return res.status(400).json({ status: 'error', message: 'DepEd ID must be exactly 7 digits.' });
    }
    if (!isDepEdWhitelisted(db, id)) {
      return res.status(403).json({ status: 'error', message: 'Unauthorized DepEd ID.' });
    }
  }

  const accKey = `nimo_${role}_${id}`;
  if (UNSAFE_KEYS.has(accKey)) {
    return res.status(400).json({ status: 'error', message: 'Invalid account identifier.' });
  }
  if (db.accounts[accKey]) {
    return res.status(409).json({ status: 'error', message: 'Account already exists. Please log in instead.' });
  }

  const nowIso = new Date().toISOString();
  db.accounts[accKey] = {
    passwordHash: await hashPasswordAsync(password),
    role,
    id,
    createdAt: nowIso,
    consentAcceptedAt: nowIso
  };
  writeDb(db);

  setSessionCookie(res, role, id);
  recordLog('security', 'info', role, `Registered new ${role} account (${id}) with RA 10173 consent.`, 'REGISTER_OK');
  return res.status(201).json({ status: 'success', user: { id, role } });
});

app.post('/api/auth/admin-setup', async (req, res) => {
  const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
  const confirmPin = typeof req.body?.confirmPin === 'string' ? req.body.confirmPin.trim() : '';

  const db = readDb();
  if (isAdminConfigured(db)) {
    return res.status(409).json({ status: 'error', message: 'Administrator PIN is already configured.' });
  }
  if (pin.length < 4 || pin.length > 32) {
    return res.status(400).json({ status: 'error', message: 'Admin PIN must be between 4 and 32 characters.' });
  }
  if (pin !== confirmPin) {
    return res.status(400).json({ status: 'error', message: 'Admin PIN confirmation does not match.' });
  }

  db.admin_credential = {
    passwordHash: await hashPasswordAsync(pin),
    claimedAt: new Date().toISOString()
  };
  writeDb(db);

  setSessionCookie(res, 'admin', 'admin');
  recordLog('security', 'info', 'admin', 'Initial Administrator PIN configured and hashed on server.', 'ADMIN_SETUP');
  return res.status(201).json({ status: 'success', user: { id: 'admin', role: 'admin' } });
});

app.post('/api/auth/admin-login', async (req, res) => {
  const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
  const db = readDb();

  if (!isAdminConfigured(db)) {
    return res.status(409).json({ status: 'error', message: 'Admin PIN has not been set up yet.' });
  }
  const validPin = Boolean(pin && await verifyAdminPinAsync(pin, db));
  if (!validPin) {
    recordLog('security', 'warn', 'admin', 'Failed Administrator PIN login attempt.', 'ADMIN_LOGIN_FAIL');
    return res.status(401).json({ status: 'error', message: 'Incorrect Administrator PIN.' });
  }

  setSessionCookie(res, 'admin', 'admin');
  recordLog('security', 'info', 'admin', 'Administrator signed in.', 'ADMIN_LOGIN_OK');
  return res.json({ status: 'success', user: { id: 'admin', role: 'admin' } });
});

app.post('/api/auth/logout', (req, res) => {
  const session = getSession(req);
  clearSessionCookie(res);
  if (session) {
    recordLog('security', 'info', session.role, `Signed out (${session.sub}).`, 'LOGOUT');
  }
  return res.json({ status: 'success' });
});

// Client network-recovery reporting (used for SOP 3 Recoverability logs)
app.post('/api/recovery-event', requireRole('student', 'personnel', 'admin'), (req, res) => {
  const offlineMs = Number(req.body?.offlineMs) || 0;
  const clampedSec = Math.min(86400, Math.max(0, Math.round(offlineMs / 1000)));
  if (clampedSec > 0) {
    recordLog('recovery', 'info', req.session.role, `Client reconnected after ~${clampedSec}s offline; live queue state restored.`, 'CLIENT_RECOVER');
  }
  return res.json({ status: 'success' });
});

// =========================================================
// ROLE-MINIMIZED STATE ENDPOINT
// =========================================================
app.get('/api/state', requireRole('student', 'personnel', 'admin'), (req, res) => {
  const db = readDb();
  expireStaleRequests(db);

  const { role, sub } = req.session;

  if (role === 'student') {
    let myActiveTicket = null;
    const directory = db.personnel_directory.map(p => {
      const queue = Array.isArray(p.activeQueue) ? p.activeQueue : [];
      const myIdx = queue.findIndex(t => t && String(t.studentId) === String(sub));
      if (myIdx !== -1) {
        const ticket = queue[myIdx];
        myActiveTicket = {
          personnelId: p.id,
          personnelName: p.name,
          office: p.office,
          ticketNumber: ticket.ticketNumber,
          meetingLocation: ticket.meetingLocation || p.office,
          servingTicket: p.servingTicket || null,
          studentsAhead: myIdx
        };
      }
      return {
        id: p.id,
        name: p.name,
        role: p.role,
        office: p.office,
        currentLocation: p.currentLocation,
        status: p.status,
        photo: p.photo || '',
        services: Array.isArray(p.services) ? p.services : ['General Inquiry'],
        servingTicket: p.servingTicket || null,
        waitingCount: queue.length
      };
    });

    const myRequests = db.requests.filter(r => r && String(r.studentId) === String(sub));
    return res.json({
      personnel_directory: directory,
      my_requests: myRequests,
      my_active_ticket: myActiveTicket
    });
  }

  if (role === 'personnel') {
    const myProfile = db.personnel_directory.find(p => p && String(p.id) === String(sub)) || null;
    const myRequests = db.requests.filter(r => r && String(r.personnelId) === String(sub));
    const redirectTargets = db.personnel_directory
      .filter(p => p && String(p.id) !== String(sub))
      .map(p => ({
        id: p.id,
        name: p.name,
        role: p.role,
        office: p.office,
        status: p.status || 'Available',
        services: Array.isArray(p.services) ? p.services : ['General Inquiry'],
        waitingCount: Array.isArray(p.activeQueue) ? p.activeQueue.length : 0
      }));
    return res.json({
      profile: myProfile,
      requests: myRequests,
      redirect_targets: redirectTargets
    });
  }

  // Admin state
  return res.json({
    personnel_directory: db.personnel_directory.map(p => ({
      id: p.id,
      name: p.name,
      role: p.role,
      office: p.office,
      status: p.status,
      waitingCount: Array.isArray(p.activeQueue) ? p.activeQueue.length : 0
    })),
    whitelist: db.whitelist,
    suspended_students: db.suspended_students
  });
});

// =========================================================
// STUDENT ROUTES (Role: student)
// =========================================================
app.post('/api/student/requests', requireRole('student'), (req, res) => {
  const personnelId = typeof req.body?.personnelId === 'string' ? req.body.personnelId.trim() : '';
  const service = typeof req.body?.service === 'string' ? req.body.service.trim().slice(0, 120) : '';
  const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 260) : '';
  const studentId = req.session.sub;

  if (!personnelId || !service || !note) {
    return res.status(400).json({ status: 'error', message: 'Please select a service and enter a brief note.' });
  }

  const db = readDb();
  expireStaleRequests(db);

  if (isStudentSuspended(db, studentId)) {
    return res.status(403).json({ status: 'error', message: 'Your account is currently suspended.' });
  }

  const commitment = studentHasActiveCommitment(db, studentId);
  if (commitment.active) {
    recordLog('queue', 'warn', 'student', `Blocked duplicate queue/request attempt by LRN ${studentId}.`, 'DUP_BLOCKED');
    return res.status(409).json({
      status: 'error',
      message: 'You already have an active queue ticket or pending request! Please finish or cancel it first.'
    });
  }

  const personnel = db.personnel_directory.find(p => p && String(p.id) === personnelId);
  if (!personnel) {
    return res.status(404).json({ status: 'error', message: 'Selected personnel was not found.' });
  }
  if (personnel.status !== 'Available') {
    return res.status(409).json({ status: 'error', message: 'Selected personnel is currently unavailable.' });
  }

  const newRequest = {
    requestId: `REQ-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
    studentId,
    personnelId,
    service,
    note,
    status: 'pending',
    createdAt: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    timestamp: Date.now()
  };

  db.requests.push(newRequest);
  writeDb(db);
  recordLog('queue', 'info', 'student', `Request submitted by LRN ${studentId} to personnel ${personnelId}.`, 'REQ_CREATED');
  return res.status(201).json({ status: 'success', request: newRequest });
});

app.post('/api/student/requests/:requestId/cancel', requireRole('student'), (req, res) => {
  const { requestId } = req.params;
  const studentId = req.session.sub;
  const db = readDb();

  const target = db.requests.find(r => r && r.requestId === requestId && String(r.studentId) === String(studentId) && r.status === 'pending');
  if (!target) {
    return res.status(404).json({ status: 'error', message: 'No matching pending request found.' });
  }

  target.status = 'cancelled_by_student';
  writeDb(db);
  recordLog('queue', 'info', 'student', `Student LRN ${studentId} cancelled pending request ${requestId}.`, 'REQ_CANCELLED');
  return res.json({ status: 'success' });
});

function removeStudentFromQueues(db, studentId, noteSuffix = '') {
  let removedAny = false;
  for (const p of db.personnel_directory) {
    if (!p || !Array.isArray(p.activeQueue)) continue;
    const removed = p.activeQueue.filter(t => t && String(t.studentId) === String(studentId));
    if (removed.length > 0) {
      removedAny = true;
      if (removed.some(t => t.ticketNumber === p.servingTicket)) {
        p.servingTicket = null;
      }
      p.activeQueue = p.activeQueue.filter(t => !t || String(t.studentId) !== String(studentId));
    }
  }
  if (noteSuffix) {
    for (const r of db.requests) {
      if (r && String(r.studentId) === String(studentId) && (r.status === 'pending' || r.status === 'accepted')) {
        r.status = 'cancelled_by_student';
        r.note = `${r.note || ''}${noteSuffix}`;
      }
    }
  }
  return removedAny;
}

app.post('/api/student/queue/leave', requireRole('student'), (req, res) => {
  const studentId = req.session.sub;
  const db = readDb();
  const removed = removeStudentFromQueues(db, studentId);
  writeDb(db);
  if (removed) {
    recordLog('queue', 'info', 'student', `Student LRN ${studentId} left virtual queue.`, 'QUEUE_LEFT');
  }
  return res.json({ status: 'success' });
});

app.post('/api/student/logout-cleanup', requireRole('student'), (req, res) => {
  const studentId = req.session.sub;
  const db = readDb();
  removeStudentFromQueues(db, studentId, ' [Student Logged Out]');
  writeDb(db);
  clearSessionCookie(res);
  recordLog('security', 'info', 'student', `Student LRN ${studentId} logged out and cleared active commitments.`, 'LOGOUT');
  return res.json({ status: 'success' });
});

// =========================================================
// PERSONNEL ROUTES (Role: personnel — own profile/queue only)
// =========================================================
app.put('/api/personnel/profile', requireRole('personnel'), (req, res) => {
  const personnelId = req.session.sub;
  const name = typeof req.body?.name === 'string' ? req.body.name.trim().slice(0, 120) : '';
  const roleTitle = typeof req.body?.role === 'string' ? req.body.role.trim().slice(0, 120) : '';
  const office = typeof req.body?.office === 'string' ? req.body.office.trim().slice(0, 160) : '';
  const currentLocation = typeof req.body?.currentLocation === 'string' ? req.body.currentLocation.trim().slice(0, 160) : '';
  const rawServices = Array.isArray(req.body?.services) ? req.body.services : [];
  const services = rawServices.map(s => String(s || '').trim().slice(0, 80)).filter(Boolean).slice(0, 20);
  const incomingPhoto = typeof req.body?.photo === 'string' ? req.body.photo.trim() : '';

  if (!name || !roleTitle || !office || !currentLocation || services.length === 0) {
    return res.status(400).json({ status: 'error', message: 'Please complete all profile fields and add at least one service.' });
  }

  let safePhoto = '';
  if (incomingPhoto) {
    if (incomingPhoto.length > MAX_PHOTO_LENGTH || !ALLOWED_PHOTO_RE.test(incomingPhoto)) {
      return res.status(400).json({ status: 'error', message: 'Invalid profile photo format or size (max 1.5MB PNG/JPG).' });
    }
    safePhoto = incomingPhoto;
  }

  const db = readDb();
  const idx = db.personnel_directory.findIndex(p => p && String(p.id) === String(personnelId));
  const existing = idx !== -1 ? db.personnel_directory[idx] : null;

  const updated = {
    id: personnelId,
    name,
    role: roleTitle,
    office,
    currentLocation,
    status: existing && ALLOWED_STATUSES.has(existing.status) ? existing.status : 'Available',
    photo: safePhoto || (existing ? existing.photo || '' : ''),
    services,
    activeQueue: existing && Array.isArray(existing.activeQueue) ? existing.activeQueue : [],
    servingTicket: existing ? existing.servingTicket || null : null,
    lastTicketNumber: existing ? Number(existing.lastTicketNumber) || 0 : 0
  };

  if (idx !== -1) {
    db.personnel_directory[idx] = updated;
  } else {
    db.personnel_directory.push(updated);
  }
  writeDb(db);
  recordLog('security', 'info', 'personnel', `Personnel ${personnelId} saved profile details.`, 'PROFILE_SAVED');
  return res.json({ status: 'success', profile: updated });
});

app.put('/api/personnel/status', requireRole('personnel'), (req, res) => {
  const personnelId = req.session.sub;
  const status = typeof req.body?.status === 'string' ? req.body.status.trim() : '';
  const currentLocation = typeof req.body?.currentLocation === 'string' ? req.body.currentLocation.trim().slice(0, 160) : '';

  if (!ALLOWED_STATUSES.has(status)) {
    return res.status(400).json({ status: 'error', message: 'Invalid availability status.' });
  }
  if (!currentLocation) {
    return res.status(400).json({ status: 'error', message: 'Please enter your current location on campus.' });
  }

  const db = readDb();
  const person = db.personnel_directory.find(p => p && String(p.id) === String(personnelId));
  if (!person) {
    return res.status(404).json({ status: 'error', message: 'Please complete your profile first.' });
  }

  person.status = status;
  person.currentLocation = currentLocation;
  writeDb(db);
  return res.json({ status: 'success', profile: person });
});

app.post('/api/personnel/requests/:requestId/accept', requireRole('personnel'), (req, res) => {
  const personnelId = req.session.sub;
  const { requestId } = req.params;
  const choice = typeof req.body?.choice === 'string' ? req.body.choice : 'office';
  const customLocation = typeof req.body?.customLocation === 'string' ? req.body.customLocation.trim().slice(0, 160) : '';

  const db = readDb();
  expireStaleRequests(db);

  const person = db.personnel_directory.find(p => p && String(p.id) === String(personnelId));
  if (!person) {
    return res.status(404).json({ status: 'error', message: 'Personnel profile not found.' });
  }

  const targetReq = db.requests.find(r => r && r.requestId === requestId && String(r.personnelId) === String(personnelId));
  if (!targetReq) {
    return res.status(404).json({ status: 'error', message: 'Request not found.' });
  }
  if (targetReq.status !== 'pending') {
    return res.status(409).json({ status: 'error', message: 'This request is no longer pending.' });
  }

  if (!Array.isArray(person.activeQueue)) person.activeQueue = [];

  // Guard against duplicate ticket for same student
  const alreadyQueued = db.personnel_directory.some(
    p => p && Array.isArray(p.activeQueue) && p.activeQueue.some(q => q && String(q.studentId) === String(targetReq.studentId))
  );
  if (alreadyQueued) {
    recordLog('queue', 'warn', 'personnel', `Prevented duplicate queue ticket for LRN ${targetReq.studentId}.`, 'DUP_TICKET_BLOCK');
    return res.status(409).json({ status: 'error', message: 'This student already has an active queue ticket.' });
  }

  let finalLocation = person.office;
  if (choice === 'current') {
    finalLocation = person.currentLocation || person.office;
  } else if (choice === 'custom') {
    finalLocation = customLocation || person.office;
  }

  const nextTicketNum = getNextTicketNumber(person);
  targetReq.status = 'accepted';
  targetReq.meetingLocation = finalLocation;
  targetReq.ticketNumber = nextTicketNum;

  person.activeQueue.push({
    ticketNumber: nextTicketNum,
    studentId: targetReq.studentId,
    service: targetReq.service,
    meetingLocation: finalLocation
  });

  writeDb(db);
  recordLog('queue', 'info', 'personnel', `Personnel ${personnelId} accepted request ${requestId} -> Ticket #${nextTicketNum}.`, 'TICKET_ISSUED');
  return res.json({ status: 'success', ticketNumber: nextTicketNum });
});

app.post('/api/personnel/requests/:requestId/decline', requireRole('personnel'), (req, res) => {
  const personnelId = req.session.sub;
  const { requestId } = req.params;
  const db = readDb();

  const targetReq = db.requests.find(r => r && r.requestId === requestId && String(r.personnelId) === String(personnelId));
  if (!targetReq) {
    return res.status(404).json({ status: 'error', message: 'Request not found.' });
  }
  if (targetReq.status !== 'pending') {
    return res.status(409).json({ status: 'error', message: 'This request is no longer pending.' });
  }

  targetReq.status = 'declined';
  writeDb(db);
  recordLog('queue', 'info', 'personnel', `Personnel ${personnelId} declined request ${requestId}.`, 'REQ_DECLINED');
  return res.json({ status: 'success' });
});

app.post('/api/personnel/requests/:requestId/redirect', requireRole('personnel'), (req, res) => {
  const personnelId = String(req.session.sub);
  const { requestId } = req.params;
  const targetPersonnelId = typeof req.body?.targetPersonnelId === 'string' ? req.body.targetPersonnelId.trim() : '';
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 160) : '';

  if (!targetPersonnelId) {
    return res.status(400).json({ status: 'error', message: 'Please select a personnel to redirect this request to.' });
  }
  if (targetPersonnelId === personnelId) {
    return res.status(400).json({ status: 'error', message: 'You cannot redirect a request to yourself.' });
  }

  const db = readDb();
  expireStaleRequests(db);

  const sender = db.personnel_directory.find(p => p && String(p.id) === personnelId);
  if (!sender) {
    return res.status(404).json({ status: 'error', message: 'Your personnel profile was not found.' });
  }

  const targetPerson = db.personnel_directory.find(p => p && String(p.id) === targetPersonnelId);
  if (!targetPerson) {
    return res.status(404).json({ status: 'error', message: 'Selected target personnel was not found.' });
  }
  if (targetPerson.status === 'Out of Office') {
    return res.status(409).json({ status: 'error', message: 'Cannot redirect to personnel who is currently Out of Office.' });
  }

  const targetReq = db.requests.find(r => r && r.requestId === requestId && String(r.personnelId) === personnelId);
  if (!targetReq) {
    return res.status(404).json({ status: 'error', message: 'Request not found.' });
  }
  if (targetReq.status !== 'pending') {
    return res.status(409).json({ status: 'error', message: 'This request is no longer pending.' });
  }

  const prevIds = Array.isArray(targetReq.previousPersonnelIds) ? targetReq.previousPersonnelIds.map(String) : [];
  if (prevIds.includes(targetPersonnelId)) {
    return res.status(409).json({
      status: 'error',
      message: 'This request already came from that personnel and cannot be sent back to avoid loops.'
    });
  }

  if (!prevIds.includes(personnelId)) {
    prevIds.push(personnelId);
  }
  const history = Array.isArray(targetReq.redirectHistory) ? targetReq.redirectHistory : [];
  const timeLabel = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  history.push({
    fromId: personnelId,
    fromName: sender.name,
    toId: targetPersonnelId,
    toName: targetPerson.name,
    reason,
    at: timeLabel
  });

  targetReq.personnelId = targetPersonnelId;
  targetReq.targetPersonnelName = targetPerson.name;
  targetReq.targetOffice = targetPerson.office;
  targetReq.redirectedFromId = personnelId;
  targetReq.redirectedFromName = sender.name;
  targetReq.redirectReason = reason;
  targetReq.previousPersonnelIds = prevIds;
  targetReq.redirectHistory = history;
  targetReq.timestamp = Date.now(); // Fresh 5-minute window for receiving personnel

  writeDb(db);
  recordLog(
    'queue',
    'info',
    'personnel',
    `Redirected request ${requestId} from ${sender.name} (${personnelId}) to ${targetPerson.name} (${targetPersonnelId}).`,
    'REQ_REDIRECTED'
  );
  return res.json({
    status: 'success',
    redirectedTo: {
      id: targetPerson.id,
      name: targetPerson.name,
      office: targetPerson.office
    }
  });
});

app.post('/api/personnel/queue/call-next', requireRole('personnel'), (req, res) => {
  const personnelId = req.session.sub;
  const db = readDb();
  const person = db.personnel_directory.find(p => p && String(p.id) === String(personnelId));
  if (!person) {
    return res.status(404).json({ status: 'error', message: 'Personnel profile not found.' });
  }

  const queue = Array.isArray(person.activeQueue) ? person.activeQueue : [];
  if (queue.length === 0) {
    person.servingTicket = null;
    writeDb(db);
    return res.json({ status: 'empty', message: 'Queue is currently empty.' });
  }

  const currentServing = person.servingTicket;
  if (!currentServing) {
    person.servingTicket = queue[0].ticketNumber;
    recordLog('queue', 'info', 'personnel', `Personnel ${personnelId} called Ticket #${person.servingTicket}.`, 'CALL_NEXT');
  } else {
    const currentIndex = queue.findIndex(t => t && t.ticketNumber === currentServing);
    if (currentIndex === -1) {
      person.servingTicket = queue[0].ticketNumber;
      recordLog('queue', 'info', 'personnel', `Personnel ${personnelId} called front Ticket #${person.servingTicket} after previous ticket left.`, 'CALL_RECOVERY');
    } else if (queue.length > 1) {
      const nextTicket = queue[currentIndex + 1 < queue.length ? currentIndex + 1 : 0];
      person.activeQueue = queue.filter(t => t && t.ticketNumber !== currentServing);
      person.servingTicket = nextTicket.ticketNumber;
      recordLog('queue', 'info', 'personnel', `Personnel ${personnelId} auto-completed Ticket #${currentServing} and called #${nextTicket.ticketNumber}.`, 'AUTO_ADVANCE');
    } else {
      return res.json({
        status: 'last',
        message: 'This is the last student in line. Click Mark Complete when finished.'
      });
    }
  }

  writeDb(db);
  return res.json({ status: 'success', servingTicket: person.servingTicket });
});

app.post('/api/personnel/queue/complete', requireRole('personnel'), (req, res) => {
  const personnelId = req.session.sub;
  const db = readDb();
  const person = db.personnel_directory.find(p => p && String(p.id) === String(personnelId));
  if (!person) {
    return res.status(404).json({ status: 'error', message: 'Personnel profile not found.' });
  }

  const currentTicket = person.servingTicket;
  if (!currentTicket) {
    return res.status(400).json({ status: 'error', message: 'No ticket is currently being served.' });
  }

  const existingQueue = Array.isArray(person.activeQueue) ? person.activeQueue : [];
  person.activeQueue = existingQueue.filter(t => t && t.ticketNumber !== currentTicket);
  person.servingTicket = null;
  writeDb(db);
  recordLog('queue', 'info', 'personnel', `Personnel ${personnelId} marked Ticket #${currentTicket} complete.`, 'TICKET_DONE');
  return res.json({ status: 'success' });
});

// =========================================================
// ADMIN ROUTES (Role: admin)
// =========================================================
app.get('/api/admin/overview', requireRole('admin'), (req, res) => {
  const db = readDb();
  const suspendedSet = new Set(db.suspended_students.map(String));

  const students = [];
  for (const [key, acc] of Object.entries(db.accounts)) {
    if (!key.startsWith('nimo_student_') || !acc || typeof acc !== 'object') continue;
    const lrn = key.replace('nimo_student_', '');
    students.push({
      lrn,
      suspended: suspendedSet.has(lrn),
      passwordStatus: 'Protected (Hashed)',
      createdAt: acc.createdAt || null,
      consentAcceptedAt: acc.consentAcceptedAt || null
    });
  }
  students.sort((a, b) => a.lrn.localeCompare(b.lrn));

  const personnel = db.personnel_directory.map(p => {
    const acc = db.accounts[`nimo_personnel_${p.id}`];
    return {
      id: p.id,
      name: p.name,
      role: p.role,
      office: p.office,
      status: p.status,
      waitingCount: Array.isArray(p.activeQueue) ? p.activeQueue.length : 0,
      passwordStatus: acc && acc.passwordHash ? 'Protected (Hashed)' : 'Not Registered',
      consentAcceptedAt: acc?.consentAcceptedAt || null
    };
  });

  return res.json({
    students,
    whitelist: db.whitelist,
    personnel
  });
});

app.post('/api/admin/students/:lrn/suspend', requireRole('admin'), (req, res) => {
  const lrn = String(req.params.lrn || '').trim();
  if (!/^\d{12}$/.test(lrn)) {
    return res.status(400).json({ status: 'error', message: 'Invalid student LRN.' });
  }
  const db = readDb();
  const list = db.suspended_students.map(String);
  let suspended = false;
  if (list.includes(lrn)) {
    db.suspended_students = list.filter(id => id !== lrn);
    recordLog('security', 'info', 'admin', `Unsuspended student LRN ${lrn}.`, 'UNSUSPEND');
  } else {
    db.suspended_students = [...list, lrn];
    suspended = true;
    recordLog('security', 'warn', 'admin', `Suspended student LRN ${lrn}.`, 'SUSPEND');
  }
  writeDb(db);
  return res.json({ status: 'success', suspended });
});

app.post('/api/admin/accounts/:role/:id/reset-password', requireRole('admin'), async (req, res) => {
  const { role, id } = req.params;
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword.trim() : '';

  if (role !== 'student' && role !== 'personnel') {
    return res.status(400).json({ status: 'error', message: 'Invalid account role.' });
  }
  if (newPassword.length < 4) {
    return res.status(400).json({ status: 'error', message: 'Password must be at least 4 characters.' });
  }

  const accKey = `nimo_${role}_${id}`;
  if (UNSAFE_KEYS.has(accKey)) {
    return res.status(400).json({ status: 'error', message: 'Invalid account ID.' });
  }

  const db = readDb();
  const existing = db.accounts[accKey] && typeof db.accounts[accKey] === 'object' ? db.accounts[accKey] : {};
  db.accounts[accKey] = {
    ...existing,
    role,
    id: String(id),
    passwordHash: await hashPasswordAsync(newPassword),
    passwordResetAt: new Date().toISOString()
  };
  delete db.accounts[accKey].password;
  writeDb(db);
  recordLog('security', 'info', 'admin', `Reset password (re-hashed) for ${role} ${id}.`, 'PWD_RESET');
  return res.json({ status: 'success' });
});

app.delete('/api/admin/accounts/:role/:id', requireRole('admin'), (req, res) => {
  const { role, id } = req.params;
  if (role !== 'student' && role !== 'personnel') {
    return res.status(400).json({ status: 'error', message: 'Invalid account role.' });
  }
  const accKey = `nimo_${role}_${id}`;
  if (UNSAFE_KEYS.has(accKey)) {
    return res.status(400).json({ status: 'error', message: 'Invalid account ID.' });
  }

  const db = readDb();
  delete db.accounts[accKey];
  if (role === 'personnel') {
    db.personnel_directory = db.personnel_directory.filter(p => p && String(p.id) !== String(id));
  } else {
    removeStudentFromQueues(db, id);
    db.suspended_students = db.suspended_students.filter(s => String(s) !== String(id));
  }
  writeDb(db);
  recordLog('security', 'warn', 'admin', `Deleted ${role} account ${id}.`, 'ACCOUNT_DELETE');
  return res.json({ status: 'success' });
});

app.post('/api/admin/students/clear', requireRole('admin'), (req, res) => {
  const db = readDb();
  let removed = 0;
  for (const key of Object.keys(db.accounts)) {
    if (key.startsWith('nimo_student_')) {
      delete db.accounts[key];
      removed += 1;
    }
  }
  db.suspended_students = [];
  for (const p of db.personnel_directory) {
    if (p) {
      p.activeQueue = [];
      p.servingTicket = null;
    }
  }
  db.requests = [];
  writeDb(db);
  recordLog('security', 'warn', 'admin', `Cleared ${removed} student account(s) and active queues.`, 'CLEAR_STUDENTS');
  return res.json({ status: 'success', removed });
});

app.post('/api/admin/whitelist', requireRole('admin'), (req, res) => {
  const id = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
  const name = typeof req.body?.name === 'string' ? req.body.name.trim().slice(0, 120) : '';

  if (!/^\d{7}$/.test(id)) {
    return res.status(400).json({ status: 'error', message: 'DepEd ID must be exactly 7 numeric digits.' });
  }
  if (!name) {
    return res.status(400).json({ status: 'error', message: 'Please enter a personnel name or position.' });
  }

  const db = readDb();
  if (db.whitelist.some(item => item && String(item.id) === id)) {
    return res.status(409).json({ status: 'error', message: 'This DepEd ID is already on the authorized list.' });
  }

  db.whitelist.push({ id, name, assigned: false });
  writeDb(db);
  recordLog('security', 'info', 'admin', `Authorized DepEd ID ${id} (${name}).`, 'WHITELIST_ADD');
  return res.status(201).json({ status: 'success' });
});

app.delete('/api/admin/whitelist/:id', requireRole('admin'), (req, res) => {
  const id = String(req.params.id || '').trim();
  const db = readDb();
  const before = db.whitelist.length;
  db.whitelist = db.whitelist.filter(item => item && String(item.id) !== id);
  if (db.whitelist.length === before) {
    return res.status(404).json({ status: 'error', message: 'DepEd ID not found.' });
  }
  writeDb(db);
  recordLog('security', 'warn', 'admin', `Revoked DepEd ID ${id}.`, 'WHITELIST_REMOVE');
  return res.json({ status: 'success' });
});

app.post('/api/admin/queues/reset', requireRole('admin'), (req, res) => {
  const db = readDb();
  for (const p of db.personnel_directory) {
    if (p) {
      p.activeQueue = [];
      p.servingTicket = null;
    }
  }
  db.requests = [];
  writeDb(db);
  recordLog('queue', 'warn', 'admin', 'Admin reset all active queues and pending requests.', 'QUEUE_RESET_ALL');
  return res.json({ status: 'success' });
});

app.get('/api/admin/logs', requireRole('admin'), (req, res) => {
  const category = typeof req.query.category === 'string' ? req.query.category.trim().toLowerCase() : 'all';
  const validCategories = new Set(['uptime', 'error', 'queue', 'security', 'recovery']);
  const filtered = validCategories.has(category)
    ? logsState.entries.filter(e => e.category === category)
    : logsState.entries;

  return res.json({
    stats: getUptimeSummary(),
    entries: filtered.slice(-300).reverse()
  });
});

app.get('/api/admin/logs.csv', requireRole('admin'), (req, res) => {
  const header = ['Timestamp', 'Category', 'Level', 'Actor Role', 'Code', 'Message'].map(csvCell).join(',');
  const rows = logsState.entries.map(e =>
    [e.timestamp, e.category, e.level, e.actorRole, e.code, e.message].map(csvCell).join(',')
  );
  const csv = `${header}\n${rows.join('\n')}\n`;

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="hanapin-nimo-system-logs.csv"');
  return res.send(csv);
});

app.post('/api/admin/logs/clear', requireRole('admin'), (req, res) => {
  logsState.entries = [];
  recordLog('uptime', 'info', 'admin', 'System log history cleared by administrator.', 'LOGS_CLEARED');
  return res.json({ status: 'success' });
});

// Explicit allowlist of public static files (blocks nimo_cloud_db.json, backup, logs, server.js, .env, etc.)
const PUBLIC_FILES = new Map([
  ['/', 'index.html'],
  ['/index.html', 'index.html'],
  ['/accounts.html', 'accounts.html'],
  ['/student-dashboard.html', 'student-dashboard.html'],
  ['/personnel-dashboard.html', 'personnel-dashboard.html'],
  ['/style.css', 'style.css'],
  ['/script.js', 'script.js'],
  ['/seed-data.js', 'seed-data.js'],
  ['/ui-dialogs.js', 'ui-dialogs.js'],
  ['/cloud-sync.js', 'cloud-sync.js'],
  ['/Logo.png', 'Logo.png'],
  ['/logo.png', 'Logo.png'],
  ['/school-logo.png', 'school-logo.png']
]);

app.use((req, res) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return res.status(405).send('Method Not Allowed');
  }
  const fileName = PUBLIC_FILES.get(req.path);
  if (fileName) {
    return res.sendFile(path.join(__dirname, fileName));
  }
  return res.status(404).send('Not Found');
});

app.listen(PORT, HOST, () => {
  console.log(`Hanapin Nimo server listening on http://${HOST}:${PORT}`);
});
