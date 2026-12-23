/* =========================================================
   HANAPIN NIMO: MULTI-DEVICE REAL-TIME CLOUD SYNC (cloud-sync.js)
   Dayap National Integrated High School (DNIHS)
   ========================================================= */

(function () {
    let isSyncingFromCloud = false;
    let pushTimeout = null;
    let lastLocalMutationTime = 0; // Mutation lock to prevent reverting actions
    let activePushPromise = null;

    // Dirty change tracking so concurrent devices don't overwrite each other
    let dirtyWhitelist = false;
    let dirtySuspended = false;
    let dirtyRequestsReset = false;
    let dirtyRequestItems = new Map();       // requestId -> request object
    let dirtyPersonnelItems = new Map();     // personnelId -> personnel object
    let deletedPersonnelIds = new Set();     // personnelId strings
    let dirtyAccountItems = new Map();       // storageKey -> account object
    let deletedAccountKeys = new Set();      // storageKey strings

    function safeJsonParse(raw, fallback) {
        try {
            const parsed = JSON.parse(raw);
            return parsed === null || parsed === undefined ? fallback : parsed;
        } catch (e) {
            return fallback;
        }
    }

    function hasPendingChanges() {
        return (
            dirtyWhitelist ||
            dirtySuspended ||
            dirtyRequestsReset ||
            dirtyRequestItems.size > 0 ||
            dirtyPersonnelItems.size > 0 ||
            deletedPersonnelIds.size > 0 ||
            dirtyAccountItems.size > 0 ||
            deletedAccountKeys.size > 0
        );
    }

    function trackLocalChange(k, prevRaw, nextRaw) {
        if (k === 'nimo_personnel_directory') {
            const prevArr = Array.isArray(safeJsonParse(prevRaw, [])) ? safeJsonParse(prevRaw, []) : [];
            const nextArr = Array.isArray(safeJsonParse(nextRaw, [])) ? safeJsonParse(nextRaw, []) : [];

            const prevMap = new Map(prevArr.filter(p => p && p.id !== undefined).map(p => [String(p.id), JSON.stringify(p)]));
            const nextMap = new Map();

            for (const p of nextArr) {
                if (!p || p.id === undefined) continue;
                const idStr = String(p.id);
                const serialized = JSON.stringify(p);
                nextMap.set(idStr, serialized);
                if (prevMap.get(idStr) !== serialized) {
                    deletedPersonnelIds.delete(idStr);
                    dirtyPersonnelItems.set(idStr, p);
                }
            }

            for (const prevId of prevMap.keys()) {
                if (!nextMap.has(prevId)) {
                    dirtyPersonnelItems.delete(prevId);
                    deletedPersonnelIds.add(prevId);
                }
            }
            return;
        }

        if (k === 'nimo_requests') {
            const prevArr = Array.isArray(safeJsonParse(prevRaw, [])) ? safeJsonParse(prevRaw, []) : [];
            const nextArr = Array.isArray(safeJsonParse(nextRaw, [])) ? safeJsonParse(nextRaw, []) : [];

            if (nextArr.length === 0 && prevArr.length > 0) {
                dirtyRequestsReset = true;
                dirtyRequestItems.clear();
                return;
            }

            const prevMap = new Map(prevArr.filter(r => r && r.requestId).map(r => [r.requestId, JSON.stringify(r)]));
            for (const r of nextArr) {
                if (!r || !r.requestId) continue;
                const serialized = JSON.stringify(r);
                if (prevMap.get(r.requestId) !== serialized) {
                    dirtyRequestsReset = false;
                    dirtyRequestItems.set(r.requestId, r);
                }
            }
            return;
        }

        if (k === 'nimo_deped_whitelist') {
            dirtyWhitelist = true;
            return;
        }

        if (k === 'nimo_suspended_students') {
            dirtySuspended = true;
            return;
        }

        if (k.startsWith('nimo_student_') || k.startsWith('nimo_personnel_')) {
            const parsed = safeJsonParse(nextRaw, null);
            if (parsed && typeof parsed === 'object') {
                deletedAccountKeys.delete(k);
                dirtyAccountItems.set(k, parsed);
            }
        }
    }

    function buildDeltaPayload() {
        const payload = {};

        if (dirtyPersonnelItems.size > 0) {
            payload.personnel_changed = Array.from(dirtyPersonnelItems.values());
        }
        if (deletedPersonnelIds.size > 0) {
            payload.personnel_deleted_ids = Array.from(deletedPersonnelIds);
        }
        if (dirtyRequestsReset) {
            payload.requests_reset = true;
        } else if (dirtyRequestItems.size > 0) {
            payload.requests_changed = Array.from(dirtyRequestItems.values());
        }
        if (dirtyWhitelist) {
            payload.whitelist = safeJsonParse(localStorage.getItem('nimo_deped_whitelist') || '[]', []);
        }
        if (dirtySuspended) {
            payload.suspended_students = safeJsonParse(localStorage.getItem('nimo_suspended_students') || '[]', []);
        }
        if (dirtyAccountItems.size > 0) {
            payload.accounts = Object.fromEntries(dirtyAccountItems.entries());
        }
        if (deletedAccountKeys.size > 0) {
            payload.deleted_accounts = Array.from(deletedAccountKeys);
        }

        return payload;
    }

    async function pushToCloudNow() {
        if (isSyncingFromCloud) return;
        if (pushTimeout) {
            clearTimeout(pushTimeout);
            pushTimeout = null;
        }
        if (!hasPendingChanges()) return;

        // Snapshot pending changes so new mutations made during fetch aren't lost
        const snapWhitelist = dirtyWhitelist;
        const snapSuspended = dirtySuspended;
        const snapRequestsReset = dirtyRequestsReset;
        const snapRequests = new Map(dirtyRequestItems);
        const snapPersonnel = new Map(dirtyPersonnelItems);
        const snapDelPersonnel = new Set(deletedPersonnelIds);
        const snapAccounts = new Map(dirtyAccountItems);
        const snapDelAccounts = new Set(deletedAccountKeys);

        const payload = buildDeltaPayload();

        activePushPromise = (async () => {
            try {
                const res = await fetch('api.php?action=push', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                if (!res.ok) return;

                // Clear only entries that haven't been modified again while pushing
                if (snapWhitelist && dirtyWhitelist) dirtyWhitelist = false;
                if (snapSuspended && dirtySuspended) dirtySuspended = false;
                if (snapRequestsReset && dirtyRequestsReset) dirtyRequestsReset = false;

                for (const [id, val] of snapRequests.entries()) {
                    if (dirtyRequestItems.get(id) === val) dirtyRequestItems.delete(id);
                }
                for (const [id, val] of snapPersonnel.entries()) {
                    if (dirtyPersonnelItems.get(id) === val) dirtyPersonnelItems.delete(id);
                }
                for (const id of snapDelPersonnel) {
                    deletedPersonnelIds.delete(id);
                }
                for (const [k, val] of snapAccounts.entries()) {
                    if (dirtyAccountItems.get(k) === val) dirtyAccountItems.delete(k);
                }
                for (const k of snapDelAccounts) {
                    deletedAccountKeys.delete(k);
                }
            } catch (err) {
                // Offline fallback — dirty changes remain queued for next push
            } finally {
                activePushPromise = null;
            }
        })();

        await activePushPromise;
    }

    function schedulePush() {
        lastLocalMutationTime = Date.now(); // Lock incoming pulls for 3 seconds!
        if (pushTimeout) clearTimeout(pushTimeout);
        pushTimeout = setTimeout(pushToCloudNow, 200);
    }

    async function pullFromCloud() {
        // PREVENTS BUTTON REVERT: If an action occurred in the last 3 seconds or is still pushing, do NOT overwrite
        if (activePushPromise || hasPendingChanges() || (Date.now() - lastLocalMutationTime < 3000)) {
            return;
        }

        try {
            const res = await fetch('api.php?action=pull&t=' + Date.now());
            if (!res.ok) return;
            const cloudData = await res.json();
            if (!cloudData || typeof cloudData !== 'object') return;

            // Re-check mutation lock after network await
            if (activePushPromise || hasPendingChanges() || (Date.now() - lastLocalMutationTime < 3000)) {
                return;
            }

            isSyncingFromCloud = true;
            let hasChanged = false;

            // 1. Sync Live Directory
            if (Array.isArray(cloudData.personnel_directory)) {
                const localStr = localStorage.getItem('nimo_personnel_directory');
                const cloudStr = JSON.stringify(cloudData.personnel_directory);
                if (localStr !== cloudStr) {
                    localStorage.setItem('nimo_personnel_directory', cloudStr);
                    hasChanged = true;
                }
            }

            // 2. Sync Requests
            if (Array.isArray(cloudData.requests)) {
                const localStr = localStorage.getItem('nimo_requests');
                const cloudStr = JSON.stringify(cloudData.requests);
                if (localStr !== cloudStr) {
                    localStorage.setItem('nimo_requests', cloudStr);
                    hasChanged = true;
                }
            }

            // 3. Sync Whitelist
            if (Array.isArray(cloudData.whitelist)) {
                const localStr = localStorage.getItem('nimo_deped_whitelist');
                const cloudStr = JSON.stringify(cloudData.whitelist);
                if (localStr !== cloudStr) {
                    localStorage.setItem('nimo_deped_whitelist', cloudStr);
                    hasChanged = true;
                }
            }

            // 4. Sync Suspended Students
            if (Array.isArray(cloudData.suspended_students)) {
                const localStr = localStorage.getItem('nimo_suspended_students');
                const cloudStr = JSON.stringify(cloudData.suspended_students);
                if (localStr !== cloudStr) {
                    localStorage.setItem('nimo_suspended_students', cloudStr);
                    hasChanged = true;
                }
            }

            // 5. Sync Login Accounts (including propagating deletions from other devices)
            if (cloudData.accounts && typeof cloudData.accounts === 'object' && !Array.isArray(cloudData.accounts)) {
                const cloudKeys = new Set(Object.keys(cloudData.accounts));

                for (const [key, val] of Object.entries(cloudData.accounts)) {
                    const localVal = localStorage.getItem(key);
                    const cloudValStr = JSON.stringify(val);
                    if (localVal !== cloudValStr) {
                        localStorage.setItem(key, cloudValStr);
                        hasChanged = true;
                    }
                }

                // Remove deleted accounts that no longer exist on the server
                const toRemove = [];
                for (let i = 0; i < localStorage.length; i++) {
                    const key = localStorage.key(i);
                    if (key && (key.startsWith('nimo_student_') || key.startsWith('nimo_personnel_')) && !cloudKeys.has(key)) {
                        toRemove.push(key);
                    }
                }
                for (const key of toRemove) {
                    localStorage.removeItem(key);
                    hasChanged = true;
                }
            }

            isSyncingFromCloud = false;

            if (hasChanged) {
                if (typeof loadPersonnel === 'function') {
                    const searchEl = document.getElementById('search-input');
                    loadPersonnel(searchEl ? searchEl.value : '', true);
                }
                if (typeof pollState === 'function') pollState();
                if (typeof loadMyProfile === 'function') loadMyProfile();
                if (typeof renderIncomingRequests === 'function') renderIncomingRequests();
                if (typeof renderQueue === 'function') renderQueue();
                if (typeof renderStudents === 'function') renderStudents();
                if (typeof renderWhitelist === 'function') renderWhitelist();
                if (typeof renderPersonnel === 'function') renderPersonnel();
            }
        } catch (err) {
            isSyncingFromCloud = false;
        }
    }

    try {
        const origSet = Storage.prototype.setItem;
        Storage.prototype.setItem = function (k, v) {
            const isLocal = this === window.localStorage;
            const prev = (!isSyncingFromCloud && isLocal && k && k.startsWith('nimo_')) ? localStorage.getItem(k) : null;
            origSet.apply(this, arguments);
            if (!isSyncingFromCloud && isLocal && k && k.startsWith('nimo_')) {
                trackLocalChange(k, prev, String(v));
                schedulePush();
            }
        };

        const origRemove = Storage.prototype.removeItem;
        Storage.prototype.removeItem = function (k) {
            const isLocal = this === window.localStorage;
            origRemove.apply(this, arguments);
            if (!isSyncingFromCloud && isLocal && k && k.startsWith('nimo_')) {
                if (k.startsWith('nimo_student_') || k.startsWith('nimo_personnel_')) {
                    dirtyAccountItems.delete(k);
                    deletedAccountKeys.add(k);
                    schedulePush();
                }
            }
        };
    } catch (e) {}

    const initialPullPromise = pullFromCloud();

    window.CloudSync = {
        pull: pullFromCloud,
        pushNow: pushToCloudNow,
        push: pushToCloudNow,
        ready: initialPullPromise
    };

    setInterval(pullFromCloud, 2000);
})();