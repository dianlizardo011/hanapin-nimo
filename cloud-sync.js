/* =========================================================
   HANAPIN NIMO: MULTI-DEVICE REAL-TIME CLOUD SYNC (cloud-sync.js)
   Dayap National Integrated High School (DNIHS)
   ========================================================= */

(function () {
    let isSyncingFromCloud = false;
    let pushTimeout = null;
    let lastLocalMutationTime = 0; // Mutation lock to prevent reverting actions
    let deletedAccountKeys = [];

    function collectLocalData() {
        const payload = {
            personnel_directory: JSON.parse(localStorage.getItem('nimo_personnel_directory') || '[]'),
            requests: JSON.parse(localStorage.getItem('nimo_requests') || '[]'),
            whitelist: JSON.parse(localStorage.getItem('nimo_deped_whitelist') || '[]'),
            suspended_students: JSON.parse(localStorage.getItem('nimo_suspended_students') || '[]'),
            accounts: {},
            deleted_accounts: deletedAccountKeys
        };

        for (let i = 0; i < localStorage.length; i++) {
            const key = localStorage.key(i);
            if (key && (key.startsWith('nimo_student_') || key.startsWith('nimo_personnel_'))) {
                try {
                    payload.accounts[key] = JSON.parse(localStorage.getItem(key));
                } catch (e) {}
            }
        }
        return payload;
    }

    async function pushToCloudNow() {
        if (isSyncingFromCloud) return;
        try {
            const payload = collectLocalData();
            await fetch('api.php?action=push', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            deletedAccountKeys = [];
        } catch (err) {
            // Offline fallback
        }
    }

    function schedulePush() {
        lastLocalMutationTime = Date.now(); // Lock incoming pulls for 3 seconds!
        if (pushTimeout) clearTimeout(pushTimeout);
        pushTimeout = setTimeout(pushToCloudNow, 200);
    }

    async function pullFromCloud() {
        // PREVENTS BUTTON REVERT: If an action occurred in the last 3 seconds, do NOT overwrite with stale cloud data
        if (Date.now() - lastLocalMutationTime < 3000) {
            return;
        }

        try {
            const res = await fetch('api.php?action=pull&t=' + Date.now());
            if (!res.ok) return;
            const cloudData = await res.json();
            if (!cloudData || typeof cloudData !== 'object') return;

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

            // 5. Sync Login Accounts
            if (cloudData.accounts && typeof cloudData.accounts === 'object') {
                for (const [key, val] of Object.entries(cloudData.accounts)) {
                    const localVal = localStorage.getItem(key);
                    const cloudValStr = JSON.stringify(val);
                    if (localVal !== cloudValStr) {
                        localStorage.setItem(key, cloudValStr);
                        hasChanged = true;
                    }
                }
            }

            isSyncingFromCloud = false;

            if (hasChanged) {
                if (typeof loadPersonnel === 'function') loadPersonnel('', true);
                if (typeof pollState === 'function') pollState();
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
            origSet.apply(this, arguments);
            if (!isSyncingFromCloud && k && k.startsWith('nimo_')) {
                schedulePush();
            }
        };

        const origRemove = Storage.prototype.removeItem;
        Storage.prototype.removeItem = function (k) {
            origRemove.apply(this, arguments);
            if (!isSyncingFromCloud && k && k.startsWith('nimo_')) {
                deletedAccountKeys.push(k);
                schedulePush();
            }
        };
    } catch (e) {}

    window.CloudSync = {
        pull: pullFromCloud,
        pushNow: pushToCloudNow
    };

    pullFromCloud();
    setInterval(pullFromCloud, 2000);
})();