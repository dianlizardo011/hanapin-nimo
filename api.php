<?php
// =========================================================
// HANAPIN NIMO: PHP BACKEND API (InfinityFree / Apache)
// Mirrors server.js endpoints with bcrypt password hashing,
// server-side RBAC, RA 10173 privacy minimization, atomic
// backup recovery, and rotating reliability logs.
// =========================================================

error_reporting(0);
ini_set('display_errors', '0');
ob_start();

define('BASE_DIR', __DIR__);
define('DB_FILE', BASE_DIR . '/nimo_cloud_db.json');
define('DB_BACKUP_FILE', BASE_DIR . '/nimo_cloud_db.bak.json');
define('LOG_FILE', BASE_DIR . '/nimo_system_logs.json');
define('SECRET_FILE', BASE_DIR . '/.nimo_secret');

define('SESSION_COOKIE_NAME', 'hanapin_nimo_session');
define('SESSION_TTL_SEC', 86400);
define('REQUEST_EXPIRY_MS', 300000);
define('MAX_LOG_ENTRIES', 5000);
define('MAX_PHOTO_LENGTH', 2200000);

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

// ---------- HELPERS ----------
function json_out($payload, $status = 200) {
    while (ob_get_level() > 0) {
        @ob_end_clean();
    }
    if (!headers_sent()) {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
    }
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

register_shutdown_function(function () {
    $err = error_get_last();
    if ($err && in_array($err['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true)) {
        json_out([
            'status' => 'error',
            'message' => 'Server PHP error (line ' . (int)$err['line'] . '): ' . substr((string)$err['message'], 0, 140)
        ], 500);
    }
});

set_exception_handler(function ($e) {
    json_out([
        'status' => 'error',
        'message' => 'Server exception (line ' . (int)$e->getLine() . '): ' . substr((string)$e->getMessage(), 0, 140)
    ], 500);
});

function get_json_body() {
    $raw = file_get_contents('php://input');
    if (!$raw) return [];
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function is_unsafe_key($k) {
    return $k === '__proto__' || $k === 'constructor' || $k === 'prototype';
}

function default_db() {
    return [
        'personnel_directory' => [],
        'requests' => [],
        'accounts' => new stdClass(),
        'whitelist' => [
            ['id' => '6439240', 'name' => 'Registrar Officer'],
            ['id' => '4201299', 'name' => 'School Librarian'],
            ['id' => '5109823', 'name' => 'SHS Teacher Adviser 1'],
            ['id' => '5109824', 'name' => 'SHS Teacher Adviser 2'],
            ['id' => '7320145', 'name' => 'JHS Teacher Adviser 1'],
            ['id' => '7320146', 'name' => 'ICT Coordinator / Teacher']
        ],
        'suspended_students' => [],
        'admin_credential' => null
    ];
}

function default_logs() {
    return [
        'stats' => [
            'firstStartedAt' => gmdate('c'),
            'lastBootAt' => gmdate('c'),
            'lastHeartbeatAt' => gmdate('c'),
            'totalStarts' => 1,
            'totalUptimeMs' => 0,
            'totalDowntimeMs' => 0,
            'failedRequests' => 0,
            'queueAnomalies' => 0,
            'securityEvents' => 0,
            'recoveryEvents' => 0
        ],
        'entries' => []
    ];
}

function atomic_write_json($path, $data) {
    $tmp = $path . '.tmp';
    $encoded = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($encoded === false) return false;
    $bytes = @file_put_contents($tmp, $encoded, LOCK_EX);
    if ($bytes === false) return false;
    return @rename($tmp, $path);
}

// ---------- LOGGING ----------
function read_logs() {
    if (!file_exists(LOG_FILE)) {
        $init = default_logs();
        atomic_write_json(LOG_FILE, $init);
        return $init;
    }
    $raw = @file_get_contents(LOG_FILE);
    $parsed = $raw ? json_decode($raw, true) : null;
    if (!is_array($parsed)) return default_logs();
    $stats = array_merge(default_logs()['stats'], isset($parsed['stats']) && is_array($parsed['stats']) ? $parsed['stats'] : []);
    $entries = isset($parsed['entries']) && is_array($parsed['entries']) ? $parsed['entries'] : [];
    return ['stats' => $stats, 'entries' => $entries];
}

function record_log($category, $level, $actorRole, $message, $code = '') {
    $logs = read_logs();
    $nowIso = gmdate('c');
    $logs['entries'][] = [
        'id' => 'LOG-' . round(microtime(true) * 1000) . '-' . bin2hex(random_bytes(3)),
        'timestamp' => $nowIso,
        'category' => $category,
        'level' => $level,
        'actorRole' => $actorRole ?: 'system',
        'code' => (string)$code,
        'message' => substr((string)$message, 0, 320)
    ];
    if (count($logs['entries']) > MAX_LOG_ENTRIES) {
        $logs['entries'] = array_slice($logs['entries'], -MAX_LOG_ENTRIES);
    }

    if ($category === 'error') $logs['stats']['failedRequests'] = ($logs['stats']['failedRequests'] ?? 0) + 1;
    if ($category === 'queue' && ($level === 'warn' || $level === 'error')) {
        $logs['stats']['queueAnomalies'] = ($logs['stats']['queueAnomalies'] ?? 0) + 1;
    }
    if ($category === 'security') $logs['stats']['securityEvents'] = ($logs['stats']['securityEvents'] ?? 0) + 1;
    if ($category === 'recovery') $logs['stats']['recoveryEvents'] = ($logs['stats']['recoveryEvents'] ?? 0) + 1;

    // Update uptime heartbeat
    $prevHb = isset($logs['stats']['lastHeartbeatAt']) ? strtotime($logs['stats']['lastHeartbeatAt']) : false;
    $nowSec = time();
    if ($prevHb !== false && $nowSec > $prevHb) {
        $deltaSec = $nowSec - $prevHb;
        if ($deltaSec <= 600) {
            $logs['stats']['totalUptimeMs'] = ($logs['stats']['totalUptimeMs'] ?? 0) + ($deltaSec * 1000);
        } else {
            $logs['stats']['totalUptimeMs'] = ($logs['stats']['totalUptimeMs'] ?? 0) + 60000;
        }
    }
    $logs['stats']['lastHeartbeatAt'] = $nowIso;
    atomic_write_json(LOG_FILE, $logs);
}

function csv_cell($val) {
    $str = $val === null ? '' : (string)$val;
    if (preg_match('/^[=+\-@\t\r]/', $str)) {
        $str = "'" . $str;
    }
    return '"' . str_replace('"', '""', $str) . '"';
}

// ---------- DATABASE WITH BACKUP RECOVERY ----------
function normalize_db($db) {
    if (!is_array($db)) return default_db();
    if (!isset($db['personnel_directory']) || !is_array($db['personnel_directory'])) $db['personnel_directory'] = [];
    if (!isset($db['requests']) || !is_array($db['requests'])) $db['requests'] = [];
    if (!isset($db['accounts']) || !is_array($db['accounts'])) $db['accounts'] = [];
    if (!isset($db['whitelist']) || !is_array($db['whitelist'])) $db['whitelist'] = default_db()['whitelist'];
    if (!isset($db['suspended_students']) || !is_array($db['suspended_students'])) $db['suspended_students'] = [];
    if (!isset($db['admin_credential']) || !is_array($db['admin_credential'])) $db['admin_credential'] = null;
    return $db;
}

function read_db() {
    if (!file_exists(DB_FILE)) {
        if (file_exists(DB_BACKUP_FILE)) {
            $bak = @file_get_contents(DB_BACKUP_FILE);
            $parsed = $bak ? json_decode($bak, true) : null;
            if (is_array($parsed)) {
                $db = normalize_db($parsed);
                atomic_write_json(DB_FILE, $db);
                record_log('recovery', 'warn', 'system', 'Primary data store missing; recovered from rolling backup.', 'DB_RECOVERED');
                return $db;
            }
        }
        $init = normalize_db(default_db());
        $init['accounts'] = [];
        atomic_write_json(DB_FILE, $init);
        return $init;
    }
    $raw = @file_get_contents(DB_FILE);
    $parsed = $raw ? json_decode($raw, true) : null;
    if (!is_array($parsed)) {
        if (file_exists(DB_BACKUP_FILE)) {
            $bak = @file_get_contents(DB_BACKUP_FILE);
            $bakParsed = $bak ? json_decode($bak, true) : null;
            if (is_array($bakParsed)) {
                $db = normalize_db($bakParsed);
                atomic_write_json(DB_FILE, $db);
                record_log('recovery', 'warn', 'system', 'Primary data store unreadable; restored from backup.', 'DB_BACKUP_RESTORE');
                return $db;
            }
        }
        return normalize_db(default_db());
    }
    return normalize_db($parsed);
}

function write_db($db) {
    $db = normalize_db($db);
    // Preserve accounts as JSON object even when empty
    if (empty($db['accounts'])) {
        $db['accounts'] = new stdClass();
    }
    if (file_exists(DB_FILE)) {
        $prev = @file_get_contents(DB_FILE);
        if ($prev && is_array(json_decode($prev, true))) {
            $tmpBak = DB_BACKUP_FILE . '.tmp';
            @file_put_contents($tmpBak, $prev, LOCK_EX);
            @rename($tmpBak, DB_BACKUP_FILE);
        }
    }
    atomic_write_json(DB_FILE, $db);
}

// ---------- PASSWORD HASHING ----------
function hash_pw($plain) {
    return password_hash((string)$plain, PASSWORD_BCRYPT, ['cost' => 8]);
}

function verify_pw($plain, $stored) {
    if (!is_string($plain) || !is_string($stored) || $stored === '') return false;
    // Supports PHP password_hash() hashes ($2y$, $argon2...) directly
    if (strpos($stored, '$2') === 0 || strpos($stored, '$argon2') === 0) {
        return password_verify($plain, $stored);
    }
    // Note: scrypt$ hashes created on Node.js cannot be verified with PHP password_verify()
    return false;
}

function migrate_legacy_passwords(&$db) {
    $changed = 0;
    if (!is_array($db['accounts'])) return;
    foreach ($db['accounts'] as $k => $acc) {
        if (is_unsafe_key($k) || !is_array($acc)) continue;
        if (isset($acc['password']) && is_string($acc['password']) && !isset($acc['passwordHash'])) {
            $db['accounts'][$k]['passwordHash'] = hash_pw($acc['password']);
            unset($db['accounts'][$k]['password']);
            $db['accounts'][$k]['migratedAt'] = gmdate('c');
            $changed++;
        }
    }
    if ($changed > 0) {
        write_db($db);
        record_log('recovery', 'info', 'system', "Upgraded {$changed} account password(s) to salted bcrypt hash.", 'PWD_MIGRATION');
    }
}

function expire_stale_requests(&$db) {
    $nowMs = round(microtime(true) * 1000);
    $changed = false;
    foreach ($db['requests'] as &$r) {
        if (is_array($r) && ($r['status'] ?? '') === 'pending' && isset($r['timestamp']) && ($nowMs - $r['timestamp'] > REQUEST_EXPIRY_MS)) {
            $r['status'] = 'expired';
            $r['expiredAt'] = gmdate('c');
            $changed = true;
        }
    }
    unset($r);
    if ($changed) write_db($db);
}

// ---------- SIGNING SECRET & SESSION COOKIES ----------
function get_session_secret() {
    $env = getenv('SESSION_SECRET');
    if (is_string($env) && strlen($env) >= 16) return $env;
    if (file_exists(SECRET_FILE)) {
        $existing = trim((string)@file_get_contents(SECRET_FILE));
        if (strlen($existing) >= 32) return $existing;
    }
    $generated = bin2hex(random_bytes(32));
    $written = @file_put_contents(SECRET_FILE, $generated, LOCK_EX);
    if ($written === false) {
        // Fallback when directory does not allow dotfile creation on shared host
        return hash('sha256', __FILE__ . '|' . php_uname('n') . '|hanapin-nimo-dnihs');
    }
    return $generated;
}

function b64url_encode($data) {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function b64url_decode($data) {
    $pad = strlen($data) % 4;
    if ($pad) $data .= str_repeat('=', 4 - $pad);
    return base64_decode(strtr($data, '-_', '+/'));
}

function is_https_req() {
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') return true;
    if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') return true;
    return false;
}

function set_session_cookie($role, $sub) {
    $payload = json_encode([
        'sub' => (string)$sub,
        'role' => $role,
        'exp' => time() + SESSION_TTL_SEC
    ]);
    $body = b64url_encode($payload);
    $sig = b64url_encode(hash_hmac('sha256', $body, get_session_secret(), true));
    $token = $body . '.' . $sig;

    $cookie = SESSION_COOKIE_NAME . '=' . rawurlencode($token)
        . '; Path=/; Max-Age=' . SESSION_TTL_SEC
        . '; HttpOnly; SameSite=Lax';
    if (is_https_req()) {
        $cookie .= '; Secure';
    }
    header('Set-Cookie: ' . $cookie);
}

function clear_session_cookie() {
    $cookie = SESSION_COOKIE_NAME . '=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax';
    if (is_https_req()) {
        $cookie .= '; Secure';
    }
    header('Set-Cookie: ' . $cookie);
}

function get_session() {
    $token = isset($_COOKIE[SESSION_COOKIE_NAME]) ? $_COOKIE[SESSION_COOKIE_NAME] : '';
    if (!$token || strpos($token, '.') === false) return null;
    $parts = explode('.', $token, 2);
    if (count($parts) !== 2) return null;
    [$body, $sig] = $parts;
    $expected = b64url_encode(hash_hmac('sha256', $body, get_session_secret(), true));
    if (!hash_equals($expected, $sig)) return null;
    $decoded = json_decode(b64url_decode($body), true);
    if (!is_array($decoded)) return null;
    if (!isset($decoded['exp']) || $decoded['exp'] < time()) return null;
    if (!in_array($decoded['role'] ?? '', ['student', 'personnel', 'admin'], true)) return null;
    return $decoded;
}

function require_role($allowedRoles) {
    $session = get_session();
    if (!$session) {
        json_out(['status' => 'error', 'message' => 'Please sign in to continue.'], 401);
    }
    if (!in_array($session['role'], $allowedRoles, true)) {
        record_log('security', 'warn', $session['role'], 'Blocked unauthorized access attempt.', 'RBAC_DENY');
        json_out(['status' => 'error', 'message' => 'You do not have permission for this action.'], 403);
    }
    return $session;
}

function check_csrf($method) {
    if (!in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) return;
    $custom = isset($_SERVER['HTTP_X_REQUESTED_WITH']) ? $_SERVER['HTTP_X_REQUESTED_WITH'] : '';
    if ($custom === 'HanapinNimo') return;
    $expectedHost = strtolower(trim(explode(',', $_SERVER['HTTP_X_FORWARDED_HOST'] ?? ($_SERVER['HTTP_HOST'] ?? ''))[0]));
    $expectedName = explode(':', $expectedHost)[0];
    foreach (['HTTP_ORIGIN', 'HTTP_REFERER'] as $hdr) {
        $val = isset($_SERVER[$hdr]) ? $_SERVER[$hdr] : '';
        if ($val) {
            $h = strtolower((string)parse_url($val, PHP_URL_HOST));
            $port = parse_url($val, PHP_URL_PORT);
            $full = $port ? ($h . ':' . $port) : $h;
            if ($expectedHost && ($full === $expectedHost || $h === $expectedName)) {
                return;
            }
        }
    }
    record_log('security', 'warn', 'anonymous', 'Blocked cross-origin state-changing request.', 'CSRF_BLOCK');
    json_out(['status' => 'error', 'message' => 'Request blocked by origin security check.'], 403);
}

// ---------- DOMAIN HELPERS ----------
function get_env_admin_pin() {
    $p = getenv('ADMIN_PIN');
    return is_string($p) ? trim($p) : '';
}

function is_admin_configured($db) {
    if (get_env_admin_pin() !== '') return true;
    return is_array($db['admin_credential']) && isset($db['admin_credential']['passwordHash']) && is_string($db['admin_credential']['passwordHash']);
}

function verify_admin_pin($pin, $db) {
    $envPin = get_env_admin_pin();
    if ($envPin !== '') {
        return hash_equals(hash('sha256', $envPin), hash('sha256', $pin));
    }
    if (is_array($db['admin_credential']) && isset($db['admin_credential']['passwordHash'])) {
        return verify_pw($pin, $db['admin_credential']['passwordHash']);
    }
    return false;
}

function is_student_suspended($db, $lrn) {
    foreach ($db['suspended_students'] as $s) {
        if ((string)$s === (string)$lrn) return true;
    }
    return false;
}

function is_whitelisted($db, $id) {
    foreach ($db['whitelist'] as $item) {
        if (is_array($item) && (string)($item['id'] ?? '') === (string)$id) return true;
    }
    return false;
}

function student_has_commitment($db, $lrn) {
    $target = (string)$lrn;
    foreach ($db['requests'] as $r) {
        if (is_array($r) && (string)($r['studentId'] ?? '') === $target && ($r['status'] ?? '') === 'pending') {
            return true;
        }
    }
    foreach ($db['personnel_directory'] as $p) {
        if (!is_array($p) || !isset($p['activeQueue']) || !is_array($p['activeQueue'])) continue;
        foreach ($p['activeQueue'] as $q) {
            if (is_array($q) && (string)($q['studentId'] ?? '') === $target) return true;
        }
    }
    return false;
}

function remove_student_from_queues(&$db, $studentId, $noteSuffix = '') {
    $target = (string)$studentId;
    $removedAny = false;
    foreach ($db['personnel_directory'] as &$p) {
        if (!is_array($p) || !isset($p['activeQueue']) || !is_array($p['activeQueue'])) continue;
        $kept = [];
        $removedServing = false;
        foreach ($p['activeQueue'] as $t) {
            if (is_array($t) && (string)($t['studentId'] ?? '') === $target) {
                $removedAny = true;
                if (isset($p['servingTicket']) && ($t['ticketNumber'] ?? null) === $p['servingTicket']) {
                    $removedServing = true;
                }
            } else {
                $kept[] = $t;
            }
        }
        if ($removedServing) $p['servingTicket'] = null;
        $p['activeQueue'] = $kept;
    }
    unset($p);

    if ($noteSuffix !== '') {
        foreach ($db['requests'] as &$r) {
            if (is_array($r) && (string)($r['studentId'] ?? '') === $target && in_array($r['status'] ?? '', ['pending', 'accepted'], true)) {
                $r['status'] = 'cancelled_by_student';
                $r['note'] = ($r['note'] ?? '') . $noteSuffix;
            }
        }
        unset($r);
    }
    return $removedAny;
}

function get_next_ticket_number(&$person) {
    $queue = isset($person['activeQueue']) && is_array($person['activeQueue']) ? $person['activeQueue'] : [];
    $maxQ = 0;
    foreach ($queue as $t) {
        $num = isset($t['ticketNumber']) ? (int)$t['ticketNumber'] : 0;
        if ($num > $maxQ) $maxQ = $num;
    }
    $prev = isset($person['lastTicketNumber']) ? (int)$person['lastTicketNumber'] : 0;
    $next = max($maxQ, $prev) + 1;
    $person['lastTicketNumber'] = $next;
    return $next;
}

// ---------- ROUTING ----------
$rawRoute = isset($_GET['route']) ? trim((string)$_GET['route']) : '';
// Support '__' separator (avoids %2F / encoded slashes being blocked by Apache/WAF on InfinityFree)
if ($rawRoute !== '') {
    $rawRoute = str_replace('__', '/', $rawRoute);
}
$rawRoute = trim($rawRoute, '/');
if (strpos($rawRoute, '..') !== false || strpos($rawRoute, '\\') !== false) {
    json_out(['status' => 'error', 'message' => 'Invalid API route.'], 400);
}
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
if (isset($_GET['_method']) && in_array(strtoupper($_GET['_method']), ['PUT', 'DELETE', 'PATCH'], true)) {
    $method = strtoupper($_GET['_method']);
} elseif (isset($_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE']) && in_array(strtoupper($_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE']), ['PUT', 'DELETE', 'PATCH'], true)) {
    $method = strtoupper($_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE']);
}

// Legacy action=pull / action=push blocked for security
if ($rawRoute === '' && isset($_GET['action'])) {
    $action = (string)$_GET['action'];
    if ($action === 'pull' || $action === 'push') {
        record_log('security', 'warn', 'anonymous', "Blocked legacy unauthenticated /api.php?action={$action} call.", 'LEGACY_API_BLOCK');
        json_out(['status' => 'error', 'message' => 'Direct sync endpoint disabled. Please use the authenticated Hanapin Nimo portal.'], 403);
    }
    json_out(['status' => 'online', 'message' => 'Hanapin Nimo Cloud Engine Operational.']);
}

if ($rawRoute === '') {
    json_out(['status' => 'online', 'message' => 'Hanapin Nimo Cloud Engine Operational.']);
}

check_csrf($method);

$db = read_db();
if ($method === 'POST' && strpos($rawRoute, 'auth/') === 0) {
    migrate_legacy_passwords($db);
}

// ---------- AUTH ROUTES ----------
if ($rawRoute === 'auth/session' && $method === 'GET') {
    $session = get_session();
    if (!$session) json_out(['authenticated' => false]);
    json_out(['authenticated' => true, 'role' => $session['role'], 'id' => $session['sub']]);
}

if ($rawRoute === 'auth/admin-status' && $method === 'GET') {
    json_out(['configured' => is_admin_configured($db)]);
}

if ($rawRoute === 'auth/check' && $method === 'POST') {
    $body = get_json_body();
    $role = $body['role'] ?? '';
    $id = trim((string)($body['id'] ?? ''));

    if ($role !== 'student' && $role !== 'personnel') {
        json_out(['status' => 'error', 'message' => 'Invalid portal role.'], 400);
    }
    if ($role === 'student') {
        if (!preg_match('/^\d{12}$/', $id)) {
            json_out(['status' => 'error', 'message' => 'Invalid LRN. Student LRN must be exactly 12 numeric digits.'], 400);
        }
        if (is_student_suspended($db, $id)) {
            record_log('security', 'warn', 'student', "Suspended student LRN attempted access: {$id}.", 'SUSPENDED_BLOCK');
            json_out(['status' => 'error', 'message' => 'This student LRN has been suspended by the School Administrator.'], 403);
        }
    } else {
        if (!preg_match('/^\d{7}$/', $id)) {
            json_out(['status' => 'error', 'message' => 'Invalid DepEd ID. Personnel ID must be exactly 7 numeric digits.'], 400);
        }
        if (!is_whitelisted($db, $id)) {
            record_log('security', 'warn', 'personnel', "Unlisted DepEd ID attempted access: {$id}.", 'UNLISTED_ID');
            json_out(['status' => 'error', 'message' => 'Unauthorized ID. This DepEd ID is not on the DNIHS Authorized Roster. Contact ICT Admin.'], 403);
        }
    }

    $accKey = "nimo_{$role}_{$id}";
    $exists = isset($db['accounts'][$accKey]) && is_array($db['accounts'][$accKey]) && (isset($db['accounts'][$accKey]['passwordHash']) || isset($db['accounts'][$accKey]['password']));
    json_out(['status' => 'success', 'exists' => $exists]);
}

if ($rawRoute === 'auth/login' && $method === 'POST') {
    $body = get_json_body();
    $role = $body['role'] ?? '';
    $id = trim((string)($body['id'] ?? ''));
    $password = (string)($body['password'] ?? '');

    if ($role !== 'student' && $role !== 'personnel') {
        json_out(['status' => 'error', 'message' => 'Invalid portal role.'], 400);
    }
    if (strlen($password) < 4) {
        json_out(['status' => 'error', 'message' => 'Password must be at least 4 characters long.'], 400);
    }
    if ($role === 'student') {
        if (!preg_match('/^\d{12}$/', $id)) json_out(['status' => 'error', 'message' => 'Student LRN must be exactly 12 digits.'], 400);
        if (is_student_suspended($db, $id)) json_out(['status' => 'error', 'message' => 'This student LRN has been suspended by the School Administrator.'], 403);
    } else {
        if (!preg_match('/^\d{7}$/', $id)) json_out(['status' => 'error', 'message' => 'DepEd ID must be exactly 7 digits.'], 400);
        if (!is_whitelisted($db, $id)) json_out(['status' => 'error', 'message' => 'Unauthorized DepEd ID.'], 403);
    }

    $accKey = "nimo_{$role}_{$id}";
    $acc = $db['accounts'][$accKey] ?? null;
    if (!is_array($acc) || !isset($acc['passwordHash']) || !verify_pw($password, $acc['passwordHash'])) {
        record_log('security', 'warn', $role, "Failed login attempt for {$role} ID {$id}.", 'LOGIN_FAIL');
        if (is_array($acc) && isset($acc['passwordHash']) && strpos($acc['passwordHash'], 'scrypt$') === 0) {
            json_out(['status' => 'error', 'message' => 'This account password was migrated on Node.js. Ask Admin to Reset Pass once for InfinityFree PHP.'], 401);
        }
        json_out(['status' => 'error', 'message' => 'Incorrect password. Access denied.'], 401);
    }

    set_session_cookie($role, $id);
    record_log('security', 'info', $role, ($role === 'student' ? 'Student' : 'Personnel') . " signed in ({$id}).", 'LOGIN_OK');
    json_out(['status' => 'success', 'user' => ['id' => $id, 'role' => $role]]);
}

if ($rawRoute === 'auth/register' && $method === 'POST') {
    $body = get_json_body();
    $role = $body['role'] ?? '';
    $id = trim((string)($body['id'] ?? ''));
    $password = (string)($body['password'] ?? '');
    $consent = ($body['privacyConsent'] ?? false) === true;

    if ($role !== 'student' && $role !== 'personnel') json_out(['status' => 'error', 'message' => 'Invalid portal role.'], 400);
    if (!$consent) json_out(['status' => 'error', 'message' => 'Please accept the Data Privacy notice (RA 10173) before registering.'], 400);
    if (strlen($password) < 4) json_out(['status' => 'error', 'message' => 'Password must be at least 4 characters long.'], 400);

    if ($role === 'student') {
        if (!preg_match('/^\d{12}$/', $id)) json_out(['status' => 'error', 'message' => 'Student LRN must be exactly 12 digits.'], 400);
        if (is_student_suspended($db, $id)) json_out(['status' => 'error', 'message' => 'This student LRN has been suspended.'], 403);
    } else {
        if (!preg_match('/^\d{7}$/', $id)) json_out(['status' => 'error', 'message' => 'DepEd ID must be exactly 7 digits.'], 400);
        if (!is_whitelisted($db, $id)) json_out(['status' => 'error', 'message' => 'Unauthorized DepEd ID.'], 403);
    }

    $accKey = "nimo_{$role}_{$id}";
    if (isset($db['accounts'][$accKey])) {
        json_out(['status' => 'error', 'message' => 'Account already exists. Please log in instead.'], 409);
    }

    $nowIso = gmdate('c');
    $db['accounts'][$accKey] = [
        'passwordHash' => hash_pw($password),
        'role' => $role,
        'id' => $id,
        'createdAt' => $nowIso,
        'consentAcceptedAt' => $nowIso
    ];
    write_db($db);

    set_session_cookie($role, $id);
    record_log('security', 'info', $role, "Registered new {$role} account ({$id}) with RA 10173 consent.", 'REGISTER_OK');
    json_out(['status' => 'success', 'user' => ['id' => $id, 'role' => $role]], 201);
}

if ($rawRoute === 'auth/admin-setup' && $method === 'POST') {
    if (is_admin_configured($db)) {
        json_out(['status' => 'error', 'message' => 'Administrator PIN is already configured.'], 409);
    }
    $body = get_json_body();
    $pin = trim((string)($body['pin'] ?? ''));
    $confirmPin = trim((string)($body['confirmPin'] ?? ''));

    if (strlen($pin) < 4 || strlen($pin) > 32) {
        json_out(['status' => 'error', 'message' => 'Admin PIN must be between 4 and 32 characters.'], 400);
    }
    if ($pin !== $confirmPin) {
        json_out(['status' => 'error', 'message' => 'Admin PIN confirmation does not match.'], 400);
    }

    $db['admin_credential'] = [
        'passwordHash' => hash_pw($pin),
        'claimedAt' => gmdate('c')
    ];
    write_db($db);

    set_session_cookie('admin', 'admin');
    record_log('security', 'info', 'admin', 'Initial Administrator PIN configured and hashed on server.', 'ADMIN_SETUP');
    json_out(['status' => 'success', 'user' => ['id' => 'admin', 'role' => 'admin']], 201);
}

if ($rawRoute === 'auth/admin-login' && $method === 'POST') {
    $body = get_json_body();
    $pin = trim((string)($body['pin'] ?? ''));
    if (!is_admin_configured($db)) {
        json_out(['status' => 'error', 'message' => 'Admin PIN has not been set up yet.'], 409);
    }
    if ($pin === '' || !verify_admin_pin($pin, $db)) {
        record_log('security', 'warn', 'admin', 'Failed Administrator PIN login attempt.', 'ADMIN_LOGIN_FAIL');
        json_out(['status' => 'error', 'message' => 'Incorrect Administrator PIN.'], 401);
    }
    set_session_cookie('admin', 'admin');
    record_log('security', 'info', 'admin', 'Administrator signed in.', 'ADMIN_LOGIN_OK');
    json_out(['status' => 'success', 'user' => ['id' => 'admin', 'role' => 'admin']]);
}

if ($rawRoute === 'auth/logout' && $method === 'POST') {
    $session = get_session();
    clear_session_cookie();
    if ($session) {
        record_log('security', 'info', $session['role'], "Signed out ({$session['sub']}).", 'LOGOUT');
    }
    json_out(['status' => 'success']);
}

if ($rawRoute === 'recovery-event' && $method === 'POST') {
    $session = require_role(['student', 'personnel', 'admin']);
    $body = get_json_body();
    $offlineMs = (int)($body['offlineMs'] ?? 0);
    $clampedSec = min(86400, max(0, (int)round($offlineMs / 1000)));
    if ($clampedSec > 0) {
        record_log('recovery', 'info', $session['role'], "Client reconnected after ~{$clampedSec}s offline; live queue state restored.", 'CLIENT_RECOVER');
    }
    json_out(['status' => 'success']);
}

// ---------- ROLE-MINIMIZED STATE ----------
if ($rawRoute === 'state' && $method === 'GET') {
    $session = require_role(['student', 'personnel', 'admin']);
    expire_stale_requests($db);
    $role = $session['role'];
    $sub = (string)$session['sub'];

    if ($role === 'student') {
        $myTicket = null;
        $directory = [];
        foreach ($db['personnel_directory'] as $p) {
            if (!is_array($p)) continue;
            $queue = isset($p['activeQueue']) && is_array($p['activeQueue']) ? $p['activeQueue'] : [];
            foreach ($queue as $idx => $t) {
                if (is_array($t) && (string)($t['studentId'] ?? '') === $sub) {
                    $myTicket = [
                        'personnelId' => $p['id'],
                        'personnelName' => $p['name'],
                        'office' => $p['office'],
                        'ticketNumber' => $t['ticketNumber'],
                        'meetingLocation' => $t['meetingLocation'] ?? $p['office'],
                        'servingTicket' => $p['servingTicket'] ?? null,
                        'studentsAhead' => $idx
                    ];
                }
            }
            $directory[] = [
                'id' => $p['id'],
                'name' => $p['name'],
                'role' => $p['role'],
                'office' => $p['office'],
                'currentLocation' => $p['currentLocation'] ?? '',
                'status' => $p['status'] ?? 'Available',
                'photo' => $p['photo'] ?? '',
                'services' => isset($p['services']) && is_array($p['services']) ? $p['services'] : ['General Inquiry'],
                'servingTicket' => $p['servingTicket'] ?? null,
                'waitingCount' => count($queue)
            ];
        }
        $myRequests = array_values(array_filter($db['requests'], function ($r) use ($sub) {
            return is_array($r) && (string)($r['studentId'] ?? '') === $sub;
        }));
        json_out([
            'personnel_directory' => $directory,
            'my_requests' => $myRequests,
            'my_active_ticket' => $myTicket
        ]);
    }

    if ($role === 'personnel') {
        $myProfile = null;
        $redirectTargets = [];
        foreach ($db['personnel_directory'] as $p) {
            if (!is_array($p)) continue;
            if ((string)($p['id'] ?? '') === $sub) {
                $myProfile = $p;
            } else {
                $redirectTargets[] = [
                    'id' => $p['id'],
                    'name' => $p['name'],
                    'role' => $p['role'],
                    'office' => $p['office'],
                    'status' => $p['status'] ?? 'Available',
                    'services' => isset($p['services']) && is_array($p['services']) ? $p['services'] : ['General Inquiry'],
                    'waitingCount' => isset($p['activeQueue']) && is_array($p['activeQueue']) ? count($p['activeQueue']) : 0
                ];
            }
        }
        $myRequests = array_values(array_filter($db['requests'], function ($r) use ($sub) {
            return is_array($r) && (string)($r['personnelId'] ?? '') === $sub;
        }));
        json_out([
            'profile' => $myProfile,
            'requests' => $myRequests,
            'redirect_targets' => $redirectTargets
        ]);
    }

    json_out([
        'personnel_directory' => array_map(function ($p) {
            return [
                'id' => $p['id'],
                'name' => $p['name'],
                'role' => $p['role'],
                'office' => $p['office'],
                'status' => $p['status'] ?? 'Available',
                'waitingCount' => isset($p['activeQueue']) && is_array($p['activeQueue']) ? count($p['activeQueue']) : 0
            ];
        }, $db['personnel_directory']),
        'whitelist' => $db['whitelist'],
        'suspended_students' => $db['suspended_students']
    ]);
}

// ---------- STUDENT ROUTES ----------
if ($rawRoute === 'student/requests' && $method === 'POST') {
    $session = require_role(['student']);
    expire_stale_requests($db);
    $studentId = (string)$session['sub'];
    $body = get_json_body();
    $personnelId = trim((string)($body['personnelId'] ?? ''));
    $service = substr(trim((string)($body['service'] ?? '')), 0, 120);
    $note = substr(trim((string)($body['note'] ?? '')), 0, 260);

    if ($personnelId === '' || $service === '' || $note === '') {
        json_out(['status' => 'error', 'message' => 'Please select a service and enter a brief note.'], 400);
    }
    if (is_student_suspended($db, $studentId)) {
        json_out(['status' => 'error', 'message' => 'Your account is currently suspended.'], 403);
    }
    if (student_has_commitment($db, $studentId)) {
        record_log('queue', 'warn', 'student', "Blocked duplicate queue/request attempt by LRN {$studentId}.", 'DUP_BLOCKED');
        json_out(['status' => 'error', 'message' => 'You already have an active queue ticket or pending request! Please finish or cancel it first.'], 409);
    }

    $targetPerson = null;
    foreach ($db['personnel_directory'] as $p) {
        if (is_array($p) && (string)($p['id'] ?? '') === $personnelId) {
            $targetPerson = $p;
            break;
        }
    }
    if (!$targetPerson) json_out(['status' => 'error', 'message' => 'Selected personnel was not found.'], 404);
    if (($targetPerson['status'] ?? '') !== 'Available') {
        json_out(['status' => 'error', 'message' => 'Selected personnel is currently unavailable.'], 409);
    }

    $newReq = [
        'requestId' => 'REQ-' . round(microtime(true) * 1000) . '-' . bin2hex(random_bytes(2)),
        'studentId' => $studentId,
        'personnelId' => $personnelId,
        'service' => $service,
        'note' => $note,
        'status' => 'pending',
        'createdAt' => date('h:i A'),
        'timestamp' => round(microtime(true) * 1000)
    ];
    $db['requests'][] = $newReq;
    write_db($db);
    record_log('queue', 'info', 'student', "Request submitted by LRN {$studentId} to personnel {$personnelId}.", 'REQ_CREATED');
    json_out(['status' => 'success', 'request' => $newReq], 201);
}

if (preg_match('#^student/requests/([^/]+)/cancel$#', $rawRoute, $m) && $method === 'POST') {
    $session = require_role(['student']);
    $requestId = urldecode($m[1]);
    $studentId = (string)$session['sub'];
    $found = false;
    foreach ($db['requests'] as &$r) {
        if (is_array($r) && ($r['requestId'] ?? '') === $requestId && (string)($r['studentId'] ?? '') === $studentId && ($r['status'] ?? '') === 'pending') {
            $r['status'] = 'cancelled_by_student';
            $found = true;
            break;
        }
    }
    unset($r);
    if (!$found) json_out(['status' => 'error', 'message' => 'No matching pending request found.'], 404);
    write_db($db);
    record_log('queue', 'info', 'student', "Student LRN {$studentId} cancelled pending request {$requestId}.", 'REQ_CANCELLED');
    json_out(['status' => 'success']);
}

if ($rawRoute === 'student/queue/leave' && $method === 'POST') {
    $session = require_role(['student']);
    $studentId = (string)$session['sub'];
    $removed = remove_student_from_queues($db, $studentId);
    write_db($db);
    if ($removed) record_log('queue', 'info', 'student', "Student LRN {$studentId} left virtual queue.", 'QUEUE_LEFT');
    json_out(['status' => 'success']);
}

if ($rawRoute === 'student/logout-cleanup' && $method === 'POST') {
    $session = require_role(['student']);
    $studentId = (string)$session['sub'];
    remove_student_from_queues($db, $studentId, ' [Student Logged Out]');
    write_db($db);
    clear_session_cookie();
    record_log('security', 'info', 'student', "Student LRN {$studentId} logged out and cleared active commitments.", 'LOGOUT');
    json_out(['status' => 'success']);
}

// ---------- PERSONNEL ROUTES ----------
if ($rawRoute === 'personnel/profile' && ($method === 'PUT' || $method === 'POST')) {
    $session = require_role(['personnel']);
    $personnelId = (string)$session['sub'];
    $body = get_json_body();
    $name = substr(trim((string)($body['name'] ?? '')), 0, 120);
    $roleTitle = substr(trim((string)($body['role'] ?? '')), 0, 120);
    $office = substr(trim((string)($body['office'] ?? '')), 0, 160);
    $currentLocation = substr(trim((string)($body['currentLocation'] ?? '')), 0, 160);
    $rawServices = isset($body['services']) && is_array($body['services']) ? $body['services'] : [];
    $services = [];
    foreach ($rawServices as $s) {
        $t = substr(trim((string)$s), 0, 80);
        if ($t !== '') $services[] = $t;
        if (count($services) >= 20) break;
    }
    $incomingPhoto = trim((string)($body['photo'] ?? ''));

    if ($name === '' || $roleTitle === '' || $office === '' || $currentLocation === '' || empty($services)) {
        json_out(['status' => 'error', 'message' => 'Please complete all profile fields and add at least one service.'], 400);
    }

    $safePhoto = '';
    if ($incomingPhoto !== '') {
        if (strlen($incomingPhoto) > MAX_PHOTO_LENGTH || !preg_match('/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+\/=]+$/i', $incomingPhoto)) {
            json_out(['status' => 'error', 'message' => 'Invalid profile photo format or size (max 1.5MB PNG/JPG).'], 400);
        }
        $safePhoto = $incomingPhoto;
    }

    $idx = -1;
    foreach ($db['personnel_directory'] as $i => $p) {
        if (is_array($p) && (string)($p['id'] ?? '') === $personnelId) {
            $idx = $i;
            break;
        }
    }
    $existing = $idx !== -1 ? $db['personnel_directory'][$idx] : null;
    $allowedStatuses = ['Available', 'Busy', 'Out of Office'];
    $status = ($existing && in_array($existing['status'] ?? '', $allowedStatuses, true)) ? $existing['status'] : 'Available';

    $updated = [
        'id' => $personnelId,
        'name' => $name,
        'role' => $roleTitle,
        'office' => $office,
        'currentLocation' => $currentLocation,
        'status' => $status,
        'photo' => $safePhoto !== '' ? $safePhoto : ($existing['photo'] ?? ''),
        'services' => $services,
        'activeQueue' => ($existing && isset($existing['activeQueue']) && is_array($existing['activeQueue'])) ? $existing['activeQueue'] : [],
        'servingTicket' => $existing['servingTicket'] ?? null,
        'lastTicketNumber' => (int)($existing['lastTicketNumber'] ?? 0)
    ];

    if ($idx !== -1) $db['personnel_directory'][$idx] = $updated;
    else $db['personnel_directory'][] = $updated;

    write_db($db);
    record_log('security', 'info', 'personnel', "Personnel {$personnelId} saved profile details.", 'PROFILE_SAVED');
    json_out(['status' => 'success', 'profile' => $updated]);
}

if ($rawRoute === 'personnel/status' && ($method === 'PUT' || $method === 'POST')) {
    $session = require_role(['personnel']);
    $personnelId = (string)$session['sub'];
    $body = get_json_body();
    $status = trim((string)($body['status'] ?? ''));
    $currentLocation = substr(trim((string)($body['currentLocation'] ?? '')), 0, 160);

    if (!in_array($status, ['Available', 'Busy', 'Out of Office'], true)) {
        json_out(['status' => 'error', 'message' => 'Invalid availability status.'], 400);
    }
    if ($currentLocation === '') {
        json_out(['status' => 'error', 'message' => 'Please enter your current location on campus.'], 400);
    }

    $found = null;
    foreach ($db['personnel_directory'] as &$p) {
        if (is_array($p) && (string)($p['id'] ?? '') === $personnelId) {
            $p['status'] = $status;
            $p['currentLocation'] = $currentLocation;
            $found = $p;
            break;
        }
    }
    unset($p);
    if (!$found) json_out(['status' => 'error', 'message' => 'Please complete your profile first.'], 404);
    write_db($db);
    json_out(['status' => 'success', 'profile' => $found]);
}

if (preg_match('#^personnel/requests/([^/]+)/accept$#', $rawRoute, $m) && $method === 'POST') {
    $session = require_role(['personnel']);
    expire_stale_requests($db);
    $personnelId = (string)$session['sub'];
    $requestId = urldecode($m[1]);
    $body = get_json_body();
    $choice = (string)($body['choice'] ?? 'office');
    $customLocation = substr(trim((string)($body['customLocation'] ?? '')), 0, 160);

    $pIdx = -1;
    foreach ($db['personnel_directory'] as $i => $p) {
        if (is_array($p) && (string)($p['id'] ?? '') === $personnelId) { $pIdx = $i; break; }
    }
    if ($pIdx === -1) json_out(['status' => 'error', 'message' => 'Personnel profile not found.'], 404);

    $rIdx = -1;
    foreach ($db['requests'] as $i => $r) {
        if (is_array($r) && ($r['requestId'] ?? '') === $requestId && (string)($r['personnelId'] ?? '') === $personnelId) {
            $rIdx = $i;
            break;
        }
    }
    if ($rIdx === -1) json_out(['status' => 'error', 'message' => 'Request not found.'], 404);
    if (($db['requests'][$rIdx]['status'] ?? '') !== 'pending') {
        json_out(['status' => 'error', 'message' => 'This request is no longer pending.'], 409);
    }

    $stuId = (string)$db['requests'][$rIdx]['studentId'];
    foreach ($db['personnel_directory'] as $p) {
        if (!isset($p['activeQueue']) || !is_array($p['activeQueue'])) continue;
        foreach ($p['activeQueue'] as $q) {
            if ((string)($q['studentId'] ?? '') === $stuId) {
                record_log('queue', 'warn', 'personnel', "Prevented duplicate queue ticket for LRN {$stuId}.", 'DUP_TICKET_BLOCK');
                json_out(['status' => 'error', 'message' => 'This student already has an active queue ticket.'], 409);
            }
        }
    }

    $person = &$db['personnel_directory'][$pIdx];
    $finalLocation = $person['office'];
    if ($choice === 'current') $finalLocation = !empty($person['currentLocation']) ? $person['currentLocation'] : $person['office'];
    elseif ($choice === 'custom') $finalLocation = $customLocation !== '' ? $customLocation : $person['office'];

    if (!isset($person['activeQueue']) || !is_array($person['activeQueue'])) $person['activeQueue'] = [];
    $nextTicketNum = get_next_ticket_number($person);

    $db['requests'][$rIdx]['status'] = 'accepted';
    $db['requests'][$rIdx]['meetingLocation'] = $finalLocation;
    $db['requests'][$rIdx]['ticketNumber'] = $nextTicketNum;

    $person['activeQueue'][] = [
        'ticketNumber' => $nextTicketNum,
        'studentId' => $stuId,
        'service' => $db['requests'][$rIdx]['service'],
        'meetingLocation' => $finalLocation
    ];
    unset($person);

    write_db($db);
    record_log('queue', 'info', 'personnel', "Personnel {$personnelId} accepted request {$requestId} -> Ticket #{$nextTicketNum}.", 'TICKET_ISSUED');
    json_out(['status' => 'success', 'ticketNumber' => $nextTicketNum]);
}

if (preg_match('#^personnel/requests/([^/]+)/decline$#', $rawRoute, $m) && $method === 'POST') {
    $session = require_role(['personnel']);
    $personnelId = (string)$session['sub'];
    $requestId = urldecode($m[1]);
    $found = false;
    foreach ($db['requests'] as &$r) {
        if (is_array($r) && ($r['requestId'] ?? '') === $requestId && (string)($r['personnelId'] ?? '') === $personnelId) {
            if (($r['status'] ?? '') !== 'pending') json_out(['status' => 'error', 'message' => 'This request is no longer pending.'], 409);
            $r['status'] = 'declined';
            $found = true;
            break;
        }
    }
    unset($r);
    if (!$found) json_out(['status' => 'error', 'message' => 'Request not found.'], 404);
    write_db($db);
    record_log('queue', 'info', 'personnel', "Personnel {$personnelId} declined request {$requestId}.", 'REQ_DECLINED');
    json_out(['status' => 'success']);
}

if (preg_match('#^personnel/requests/([^/]+)/redirect$#', $rawRoute, $m) && $method === 'POST') {
    $session = require_role(['personnel']);
    expire_stale_requests($db);
    $personnelId = (string)$session['sub'];
    $requestId = urldecode($m[1]);
    $body = get_json_body();
    $targetPersonnelId = trim((string)($body['targetPersonnelId'] ?? ''));
    $reason = substr(trim((string)($body['reason'] ?? '')), 0, 160);

    if ($targetPersonnelId === '') {
        json_out(['status' => 'error', 'message' => 'Please select a personnel to redirect this request to.'], 400);
    }
    if ($targetPersonnelId === $personnelId) {
        json_out(['status' => 'error', 'message' => 'You cannot redirect a request to yourself.'], 400);
    }

    $sender = null;
    $targetPerson = null;
    foreach ($db['personnel_directory'] as $p) {
        if (!is_array($p)) continue;
        $pid = (string)($p['id'] ?? '');
        if ($pid === $personnelId) $sender = $p;
        if ($pid === $targetPersonnelId) $targetPerson = $p;
    }
    if (!$sender) json_out(['status' => 'error', 'message' => 'Your personnel profile was not found.'], 404);
    if (!$targetPerson) json_out(['status' => 'error', 'message' => 'Selected target personnel was not found.'], 404);
    if (($targetPerson['status'] ?? '') === 'Out of Office') {
        json_out(['status' => 'error', 'message' => 'Cannot redirect to personnel who is currently Out of Office.'], 409);
    }

    $rIdx = -1;
    foreach ($db['requests'] as $i => $r) {
        if (is_array($r) && ($r['requestId'] ?? '') === $requestId && (string)($r['personnelId'] ?? '') === $personnelId) {
            $rIdx = $i;
            break;
        }
    }
    if ($rIdx === -1) json_out(['status' => 'error', 'message' => 'Request not found.'], 404);
    if (($db['requests'][$rIdx]['status'] ?? '') !== 'pending') {
        json_out(['status' => 'error', 'message' => 'This request is no longer pending.'], 409);
    }

    $prevIds = isset($db['requests'][$rIdx]['previousPersonnelIds']) && is_array($db['requests'][$rIdx]['previousPersonnelIds'])
        ? array_map('strval', $db['requests'][$rIdx]['previousPersonnelIds'])
        : [];
    if (in_array($targetPersonnelId, $prevIds, true)) {
        json_out(['status' => 'error', 'message' => 'This request already came from that personnel and cannot be sent back to avoid loops.'], 409);
    }

    if (!in_array($personnelId, $prevIds, true)) $prevIds[] = $personnelId;
    $history = isset($db['requests'][$rIdx]['redirectHistory']) && is_array($db['requests'][$rIdx]['redirectHistory'])
        ? $db['requests'][$rIdx]['redirectHistory']
        : [];
    $history[] = [
        'fromId' => $personnelId,
        'fromName' => $sender['name'] ?? $personnelId,
        'toId' => $targetPersonnelId,
        'toName' => $targetPerson['name'] ?? $targetPersonnelId,
        'reason' => $reason,
        'at' => date('h:i A')
    ];

    $db['requests'][$rIdx]['personnelId'] = $targetPersonnelId;
    $db['requests'][$rIdx]['targetPersonnelName'] = $targetPerson['name'] ?? $targetPersonnelId;
    $db['requests'][$rIdx]['targetOffice'] = $targetPerson['office'] ?? '';
    $db['requests'][$rIdx]['redirectedFromId'] = $personnelId;
    $db['requests'][$rIdx]['redirectedFromName'] = $sender['name'] ?? $personnelId;
    $db['requests'][$rIdx]['redirectReason'] = $reason;
    $db['requests'][$rIdx]['previousPersonnelIds'] = $prevIds;
    $db['requests'][$rIdx]['redirectHistory'] = $history;
    $db['requests'][$rIdx]['timestamp'] = round(microtime(true) * 1000);

    write_db($db);
    $fromName = $sender['name'] ?? $personnelId;
    $toName = $targetPerson['name'] ?? $targetPersonnelId;
    record_log('queue', 'info', 'personnel', "Redirected request {$requestId} from {$fromName} ({$personnelId}) to {$toName} ({$targetPersonnelId}).", 'REQ_REDIRECTED');
    json_out([
        'status' => 'success',
        'redirectedTo' => [
            'id' => $targetPerson['id'],
            'name' => $toName,
            'office' => $targetPerson['office'] ?? ''
        ]
    ]);
}

if ($rawRoute === 'personnel/queue/call-next' && $method === 'POST') {
    $session = require_role(['personnel']);
    $personnelId = (string)$session['sub'];
    $pIdx = -1;
    foreach ($db['personnel_directory'] as $i => $p) {
        if (is_array($p) && (string)($p['id'] ?? '') === $personnelId) { $pIdx = $i; break; }
    }
    if ($pIdx === -1) json_out(['status' => 'error', 'message' => 'Personnel profile not found.'], 404);

    $person = &$db['personnel_directory'][$pIdx];
    $queue = isset($person['activeQueue']) && is_array($person['activeQueue']) ? array_values($person['activeQueue']) : [];
    if (count($queue) === 0) {
        $person['servingTicket'] = null;
        unset($person);
        write_db($db);
        json_out(['status' => 'empty', 'message' => 'Queue is currently empty.']);
    }

    $currentServing = $person['servingTicket'] ?? null;
    if (!$currentServing) {
        $person['servingTicket'] = $queue[0]['ticketNumber'];
        record_log('queue', 'info', 'personnel', "Personnel {$personnelId} called Ticket #{$person['servingTicket']}.", 'CALL_NEXT');
    } else {
        $currentIndex = -1;
        foreach ($queue as $idx => $t) {
            if (($t['ticketNumber'] ?? null) === $currentServing) { $currentIndex = $idx; break; }
        }
        if ($currentIndex === -1) {
            $person['servingTicket'] = $queue[0]['ticketNumber'];
            record_log('queue', 'info', 'personnel', "Personnel {$personnelId} called front Ticket #{$person['servingTicket']} after previous ticket left.", 'CALL_RECOVERY');
        } elseif (count($queue) > 1) {
            $nextIdx = ($currentIndex + 1 < count($queue)) ? ($currentIndex + 1) : 0;
            $nextTicket = $queue[$nextIdx]['ticketNumber'];
            $person['activeQueue'] = array_values(array_filter($queue, function ($t) use ($currentServing) {
                return ($t['ticketNumber'] ?? null) !== $currentServing;
            }));
            $person['servingTicket'] = $nextTicket;
            record_log('queue', 'info', 'personnel', "Personnel {$personnelId} auto-completed Ticket #{$currentServing} and called #{$nextTicket}.", 'AUTO_ADVANCE');
        } else {
            unset($person);
            json_out(['status' => 'last', 'message' => 'This is the last student in line. Click Mark Complete when finished.']);
        }
    }
    $servingNow = $person['servingTicket'];
    unset($person);
    write_db($db);
    json_out(['status' => 'success', 'servingTicket' => $servingNow]);
}

if ($rawRoute === 'personnel/queue/complete' && $method === 'POST') {
    $session = require_role(['personnel']);
    $personnelId = (string)$session['sub'];
    $pIdx = -1;
    foreach ($db['personnel_directory'] as $i => $p) {
        if (is_array($p) && (string)($p['id'] ?? '') === $personnelId) { $pIdx = $i; break; }
    }
    if ($pIdx === -1) json_out(['status' => 'error', 'message' => 'Personnel profile not found.'], 404);
    $person = &$db['personnel_directory'][$pIdx];
    $currentTicket = $person['servingTicket'] ?? null;
    if (!$currentTicket) json_out(['status' => 'error', 'message' => 'No ticket is currently being served.'], 400);

    $queue = isset($person['activeQueue']) && is_array($person['activeQueue']) ? $person['activeQueue'] : [];
    $person['activeQueue'] = array_values(array_filter($queue, function ($t) use ($currentTicket) {
        return ($t['ticketNumber'] ?? null) !== $currentTicket;
    }));
    $person['servingTicket'] = null;
    unset($person);
    write_db($db);
    record_log('queue', 'info', 'personnel', "Personnel {$personnelId} marked Ticket #{$currentTicket} complete.", 'TICKET_DONE');
    json_out(['status' => 'success']);
}

// ---------- ADMIN ROUTES ----------
if ($rawRoute === 'admin/overview' && $method === 'GET') {
    require_role(['admin']);
    $suspendedSet = array_map('strval', $db['suspended_students']);
    $students = [];
    foreach ($db['accounts'] as $key => $acc) {
        if (strpos($key, 'nimo_student_') !== 0 || !is_array($acc)) continue;
        $lrn = substr($key, strlen('nimo_student_'));
        $students[] = [
            'lrn' => $lrn,
            'suspended' => in_array($lrn, $suspendedSet, true),
            'passwordStatus' => 'Protected (Hashed)',
            'createdAt' => $acc['createdAt'] ?? null,
            'consentAcceptedAt' => $acc['consentAcceptedAt'] ?? null
        ];
    }
    usort($students, function ($a, $b) { return strcmp($a['lrn'], $b['lrn']); });

    $personnel = [];
    foreach ($db['personnel_directory'] as $p) {
        if (!is_array($p)) continue;
        $accKey = 'nimo_personnel_' . $p['id'];
        $hasHash = isset($db['accounts'][$accKey]['passwordHash']);
        $personnel[] = [
            'id' => $p['id'],
            'name' => $p['name'],
            'role' => $p['role'],
            'office' => $p['office'],
            'status' => $p['status'] ?? 'Available',
            'waitingCount' => isset($p['activeQueue']) && is_array($p['activeQueue']) ? count($p['activeQueue']) : 0,
            'passwordStatus' => $hasHash ? 'Protected (Hashed)' : 'Not Registered',
            'consentAcceptedAt' => $db['accounts'][$accKey]['consentAcceptedAt'] ?? null
        ];
    }

    json_out([
        'students' => $students,
        'whitelist' => $db['whitelist'],
        'personnel' => $personnel
    ]);
}

if (preg_match('#^admin/students/([^/]+)/suspend$#', $rawRoute, $m) && $method === 'POST') {
    require_role(['admin']);
    $lrn = trim(urldecode($m[1]));
    if (!preg_match('/^\d{12}$/', $lrn)) json_out(['status' => 'error', 'message' => 'Invalid student LRN.'], 400);
    $list = array_map('strval', $db['suspended_students']);
    if (in_array($lrn, $list, true)) {
        $db['suspended_students'] = array_values(array_filter($list, function ($x) use ($lrn) { return $x !== $lrn; }));
        $suspended = false;
        record_log('security', 'info', 'admin', "Unsuspended student LRN {$lrn}.", 'UNSUSPEND');
    } else {
        $list[] = $lrn;
        $db['suspended_students'] = $list;
        $suspended = true;
        record_log('security', 'warn', 'admin', "Suspended student LRN {$lrn}.", 'SUSPEND');
    }
    write_db($db);
    json_out(['status' => 'success', 'suspended' => $suspended]);
}

if (preg_match('#^admin/accounts/(student|personnel)/([^/]+)/reset-password$#', $rawRoute, $m) && $method === 'POST') {
    require_role(['admin']);
    $role = $m[1];
    $id = urldecode($m[2]);
    $body = get_json_body();
    $newPassword = trim((string)($body['newPassword'] ?? ''));
    if (strlen($newPassword) < 4) json_out(['status' => 'error', 'message' => 'Password must be at least 4 characters.'], 400);
    $accKey = "nimo_{$role}_{$id}";
    if (is_unsafe_key($accKey)) json_out(['status' => 'error', 'message' => 'Invalid account ID.'], 400);

    $existing = (isset($db['accounts'][$accKey]) && is_array($db['accounts'][$accKey])) ? $db['accounts'][$accKey] : [];
    $existing['role'] = $role;
    $existing['id'] = $id;
    $existing['passwordHash'] = hash_pw($newPassword);
    $existing['passwordResetAt'] = gmdate('c');
    unset($existing['password']);
    $db['accounts'][$accKey] = $existing;
    write_db($db);
    record_log('security', 'info', 'admin', "Reset password (re-hashed) for {$role} {$id}.", 'PWD_RESET');
    json_out(['status' => 'success']);
}

if (preg_match('#^admin/accounts/(student|personnel)/([^/]+)$#', $rawRoute, $m) && $method === 'DELETE') {
    require_role(['admin']);
    $role = $m[1];
    $id = urldecode($m[2]);
    $accKey = "nimo_{$role}_{$id}";
    if (is_unsafe_key($accKey)) json_out(['status' => 'error', 'message' => 'Invalid account ID.'], 400);

    unset($db['accounts'][$accKey]);
    if ($role === 'personnel') {
        $db['personnel_directory'] = array_values(array_filter($db['personnel_directory'], function ($p) use ($id) {
            return is_array($p) && (string)($p['id'] ?? '') !== $id;
        }));
    } else {
        remove_student_from_queues($db, $id);
        $db['suspended_students'] = array_values(array_filter($db['suspended_students'], function ($s) use ($id) {
            return (string)$s !== $id;
        }));
    }
    write_db($db);
    record_log('security', 'warn', 'admin', "Deleted {$role} account {$id}.", 'ACCOUNT_DELETE');
    json_out(['status' => 'success']);
}

if ($rawRoute === 'admin/students/clear' && $method === 'POST') {
    require_role(['admin']);
    $removed = 0;
    foreach (array_keys($db['accounts']) as $key) {
        if (strpos($key, 'nimo_student_') === 0) {
            unset($db['accounts'][$key]);
            $removed++;
        }
    }
    $db['suspended_students'] = [];
    foreach ($db['personnel_directory'] as &$p) {
        if (is_array($p)) {
            $p['activeQueue'] = [];
            $p['servingTicket'] = null;
        }
    }
    unset($p);
    $db['requests'] = [];
    write_db($db);
    record_log('security', 'warn', 'admin', "Cleared {$removed} student account(s) and active queues.", 'CLEAR_STUDENTS');
    json_out(['status' => 'success', 'removed' => $removed]);
}

if ($rawRoute === 'admin/whitelist' && $method === 'POST') {
    require_role(['admin']);
    $body = get_json_body();
    $id = trim((string)($body['id'] ?? ''));
    $name = substr(trim((string)($body['name'] ?? '')), 0, 120);
    if (!preg_match('/^\d{7}$/', $id)) json_out(['status' => 'error', 'message' => 'DepEd ID must be exactly 7 numeric digits.'], 400);
    if ($name === '') json_out(['status' => 'error', 'message' => 'Please enter a personnel name or position.'], 400);
    if (is_whitelisted($db, $id)) json_out(['status' => 'error', 'message' => 'This DepEd ID is already on the authorized list.'], 409);

    $db['whitelist'][] = ['id' => $id, 'name' => $name, 'assigned' => false];
    write_db($db);
    record_log('security', 'info', 'admin', "Authorized DepEd ID {$id} ({$name}).", 'WHITELIST_ADD');
    json_out(['status' => 'success'], 201);
}

if (preg_match('#^admin/whitelist/([^/]+)$#', $rawRoute, $m) && $method === 'DELETE') {
    require_role(['admin']);
    $id = trim(urldecode($m[1]));
    $before = count($db['whitelist']);
    $db['whitelist'] = array_values(array_filter($db['whitelist'], function ($item) use ($id) {
        return is_array($item) && (string)($item['id'] ?? '') !== $id;
    }));
    if (count($db['whitelist']) === $before) json_out(['status' => 'error', 'message' => 'DepEd ID not found.'], 404);
    write_db($db);
    record_log('security', 'warn', 'admin', "Revoked DepEd ID {$id}.", 'WHITELIST_REMOVE');
    json_out(['status' => 'success']);
}

if ($rawRoute === 'admin/queues/reset' && $method === 'POST') {
    require_role(['admin']);
    foreach ($db['personnel_directory'] as &$p) {
        if (is_array($p)) {
            $p['activeQueue'] = [];
            $p['servingTicket'] = null;
        }
    }
    unset($p);
    $db['requests'] = [];
    write_db($db);
    record_log('queue', 'warn', 'admin', 'Admin reset all active queues and pending requests.', 'QUEUE_RESET_ALL');
    json_out(['status' => 'success']);
}

if ($rawRoute === 'admin/logs' && $method === 'GET') {
    require_role(['admin']);
    $logs = read_logs();
    $cat = strtolower(trim((string)($_GET['category'] ?? 'all')));
    $valid = ['uptime', 'error', 'queue', 'security', 'recovery'];
    $entries = in_array($cat, $valid, true)
        ? array_values(array_filter($logs['entries'], function ($e) use ($cat) { return ($e['category'] ?? '') === $cat; }))
        : $logs['entries'];
    $totalUp = (int)($logs['stats']['totalUptimeMs'] ?? 0);
    $totalDown = (int)($logs['stats']['totalDowntimeMs'] ?? 0);
    $pct = ($totalUp + $totalDown) > 0 ? round(($totalUp / ($totalUp + $totalDown)) * 100, 2) : 100;

    json_out([
        'stats' => [
            'uptimePct' => $pct,
            'totalStarts' => (int)($logs['stats']['totalStarts'] ?? 1),
            'failedRequests' => (int)($logs['stats']['failedRequests'] ?? 0),
            'queueAnomalies' => (int)($logs['stats']['queueAnomalies'] ?? 0),
            'securityEvents' => (int)($logs['stats']['securityEvents'] ?? 0),
            'recoveryEvents' => (int)($logs['stats']['recoveryEvents'] ?? 0)
        ],
        'entries' => array_reverse(array_slice($entries, -300))
    ]);
}

if ($rawRoute === 'admin/logs.csv' && $method === 'GET') {
    require_role(['admin']);
    $logs = read_logs();
    $lines = [implode(',', array_map('csv_cell', ['Timestamp', 'Category', 'Level', 'Actor Role', 'Code', 'Message']))];
    foreach ($logs['entries'] as $e) {
        $lines[] = implode(',', array_map('csv_cell', [
            $e['timestamp'] ?? '',
            $e['category'] ?? '',
            $e['level'] ?? '',
            $e['actorRole'] ?? '',
            $e['code'] ?? '',
            $e['message'] ?? ''
        ]));
    }
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="hanapin-nimo-system-logs.csv"');
    echo implode("\n", $lines) . "\n";
    exit;
}

if ($rawRoute === 'admin/logs/clear' && $method === 'POST') {
    require_role(['admin']);
    $logs = read_logs();
    $logs['entries'] = [];
    atomic_write_json(LOG_FILE, $logs);
    record_log('uptime', 'info', 'admin', 'System log history cleared by administrator.', 'LOGS_CLEARED');
    json_out(['status' => 'success']);
}

record_log('error', 'warn', 'anonymous', "Unknown route requested: {$rawRoute}", '404');
json_out(['status' => 'error', 'message' => 'Endpoint not found.'], 404);
