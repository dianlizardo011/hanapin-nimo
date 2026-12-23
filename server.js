import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const DB_FILE = path.join(__dirname, 'nimo_cloud_db.json');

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
  suspended_students: []
};

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function cloneDefaultDb() {
  return JSON.parse(JSON.stringify(DEFAULT_DB));
}

function readDb() {
  try {
    if (!fs.existsSync(DB_FILE)) {
      const initial = cloneDefaultDb();
      fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), 'utf8');
      return initial;
    }
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return cloneDefaultDb();
    }
    if (!parsed.accounts || typeof parsed.accounts !== 'object' || Array.isArray(parsed.accounts)) {
      parsed.accounts = {};
    }
    return parsed;
  } catch (err) {
    console.warn('Could not read database file, falling back to default:', err.message);
    return cloneDefaultDb();
  }
}

function writeDb(data) {
  const tmpFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpFile, DB_FILE);
}

const app = express();
app.use(express.json({ limit: '10mb' }));

// CORS headers matching api.php
app.use('/api.php', (req, res, next) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
});

// Node.js replacement for api.php
app.all('/api.php', (req, res) => {
  const action = typeof req.query.action === 'string' ? req.query.action : 'pull';

  if (action === 'pull') {
    try {
      const data = readDb();
      return res.json(data);
    } catch {
      return res.json({ status: 'error', message: 'Could not read database' });
    }
  }

  if (action === 'push') {
    const incoming = req.body;
    if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) {
      return res.json({ status: 'error', message: 'Invalid JSON payload' });
    }

    try {
      const current = readDb();

      // Ensure base arrays exist
      if (!Array.isArray(current.personnel_directory)) current.personnel_directory = [];
      if (!Array.isArray(current.requests)) current.requests = [];

      // Sync live directory (incremental merge preferred to avoid overwriting concurrent updates)
      if (Array.isArray(incoming.personnel_deleted_ids) && incoming.personnel_deleted_ids.length > 0) {
        const delIds = new Set(incoming.personnel_deleted_ids.map(String));
        current.personnel_directory = current.personnel_directory.filter(p => p && !delIds.has(String(p.id)));
      }

      if (Array.isArray(incoming.personnel_changed)) {
        for (const updated of incoming.personnel_changed) {
          if (!updated || typeof updated !== 'object' || updated.id === undefined) continue;
          const idx = current.personnel_directory.findIndex(p => p && String(p.id) === String(updated.id));
          if (idx !== -1) {
            current.personnel_directory[idx] = updated;
          } else {
            current.personnel_directory.push(updated);
          }
        }
      } else if (Array.isArray(incoming.personnel_directory)) {
        current.personnel_directory = incoming.personnel_directory;
      }

      // Sync consultation requests (incremental upsert / explicit reset)
      if (incoming.requests_reset === true) {
        current.requests = [];
      } else if (Array.isArray(incoming.requests_changed)) {
        for (const updated of incoming.requests_changed) {
          if (!updated || typeof updated !== 'object' || !updated.requestId) continue;
          const idx = current.requests.findIndex(r => r && r.requestId === updated.requestId);
          if (idx !== -1) {
            current.requests[idx] = updated;
          } else {
            current.requests.push(updated);
          }
        }
      } else if (Array.isArray(incoming.requests)) {
        // Fallback merge by requestId for full-array payloads
        const byId = new Map();
        for (const r of current.requests) {
          if (r && r.requestId) byId.set(r.requestId, r);
        }
        for (const r of incoming.requests) {
          if (r && r.requestId) byId.set(r.requestId, r);
        }
        current.requests = Array.from(byId.values());
      }

      // Sync Whitelist
      if (Array.isArray(incoming.whitelist)) {
        current.whitelist = incoming.whitelist;
      }

      // Sync Suspended Students
      if (Array.isArray(incoming.suspended_students)) {
        current.suspended_students = incoming.suspended_students;
      }

      // Merge accounts so no device overwrites another user's login
      if (incoming.accounts && typeof incoming.accounts === 'object' && !Array.isArray(incoming.accounts)) {
        if (!current.accounts || typeof current.accounts !== 'object' || Array.isArray(current.accounts)) {
          current.accounts = {};
        }
        for (const [accKey, accVal] of Object.entries(incoming.accounts)) {
          if (!UNSAFE_KEYS.has(accKey)) {
            current.accounts[accKey] = accVal;
          }
        }
      }

      // Handle account deletions from admin
      if (Array.isArray(incoming.deleted_accounts)) {
        for (const delKey of incoming.deleted_accounts) {
          if (typeof delKey === 'string' && !UNSAFE_KEYS.has(delKey)) {
            delete current.accounts[delKey];
          }
        }
      }

      writeDb(current);
      return res.json({ status: 'success' });
    } catch (err) {
      console.error('Failed to persist database:', err.message);
      return res.status(500).json({ status: 'error', message: 'Could not save database' });
    }
  }

  return res.json({
    status: 'online',
    message: 'Hanapin Nimo Cloud Engine Operational.'
  });
});

// Explicit allowlist of public static files (prevents serving nimo_cloud_db.json, server.js, package.json, etc.)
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
