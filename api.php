<?php
// =========================================================
// HANAPIN NIMO: MULTI-DEVICE CLOUD DATABASE ENGINE (api.php)
// Dayap National Integrated High School (DNIHS)
// =========================================================

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit(0);
}

$dbFile = __DIR__ . '/nimo_cloud_db.json';

// Initialize clean online database with official DNIHS defaults if it doesn't exist
if (!file_exists($dbFile)) {
    $defaultDB = [
        'personnel_directory' => [],
        'requests' => [],
        'accounts' => [],
        'whitelist' => [
            ['id' => '6439240', 'name' => 'Registrar Officer'],
            ['id' => '4201299', 'name' => 'School Librarian'],
            ['id' => '5109823', 'name' => 'SHS Teacher Adviser 1'],
            ['id' => '5109824', 'name' => 'SHS Teacher Adviser 2'],
            ['id' => '7320145', 'name' => 'JHS Teacher Adviser 1'],
            ['id' => '7320146', 'name' => 'ICT Coordinator / Teacher']
        ],
        'suspended_students' => []
    ];
    file_put_contents($dbFile, json_encode($defaultDB, JSON_PRETTY_PRINT));
}

$action = $_GET['action'] ?? 'pull';

// PULL: Any device downloads the latest live data
if ($action === 'pull') {
    $raw = @file_get_contents($dbFile);
    if ($raw === false) {
        echo json_encode(['status' => 'error', 'message' => 'Could not read database']);
    } else {
        echo $raw;
    }
    exit;
}

// PUSH: Any device uploads a new request, status, or queue update
if ($action === 'push') {
    $input = file_get_contents('php://input');
    $incoming = json_decode($input, true);

    if (!is_array($incoming)) {
        echo json_encode(['status' => 'error', 'message' => 'Invalid JSON payload']);
        exit;
    }

    $raw = @file_get_contents($dbFile);
    $current = json_decode($raw, true) ?: [];

    // Sync live directory
    if (isset($incoming['personnel_directory'])) {
        $current['personnel_directory'] = $incoming['personnel_directory'];
    }

    // Sync consultation requests
    if (isset($incoming['requests'])) {
        $current['requests'] = $incoming['requests'];
    }

    // Sync Whitelist
    if (isset($incoming['whitelist'])) {
        $current['whitelist'] = $incoming['whitelist'];
    }

    // Sync Suspended Students
    if (isset($incoming['suspended_students'])) {
        $current['suspended_students'] = $incoming['suspended_students'];
    }

    // Merge accounts so no device overwrites another user's login
    if (isset($incoming['accounts']) && is_array($incoming['accounts'])) {
        if (!isset($current['accounts']) || !is_array($current['accounts'])) {
            $current['accounts'] = [];
        }
        foreach ($incoming['accounts'] as $accKey => $accVal) {
            $current['accounts'][$accKey] = $accVal;
        }
    }

    // Handle account deletions from admin
    if (isset($incoming['deleted_accounts']) && is_array($incoming['deleted_accounts'])) {
        foreach ($incoming['deleted_accounts'] as $delKey) {
            unset($current['accounts'][$delKey]);
        }
    }

    file_put_contents($dbFile, json_encode($current, JSON_PRETTY_PRINT), LOCK_EX);
    echo json_encode(['status' => 'success']);
    exit;
}

echo json_encode(['status' => 'online', 'message' => 'Hanapin Nimo Cloud Engine Operational.']);