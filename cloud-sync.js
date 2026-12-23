/* =========================================================
   HANAPIN NIMO: AUTHENTICATED API & RECOVERY ENGINE (cloud-sync.js)
   Dayap National Integrated High School (DNIHS)
   ========================================================= */

(function () {
    // Purge any legacy client-side password or admin-flag keys from localStorage
    try {
        const legacyKeys = [];
        for (let i = 0; i < localStorage.length; i++) {
            const k = localStorage.key(i);
            if (
                k &&
                (k.startsWith('nimo_student_') ||
                    k.startsWith('nimo_personnel_') ||
                    k === 'hanapin_nimo_admin_authenticated')
            ) {
                legacyKeys.push(k);
            }
        }
        legacyKeys.forEach((k) => localStorage.removeItem(k));
    } catch (e) {
        // Ignore storage errors
    }

    // Track browser offline -> online transitions for reliability recovery logs
    let offlineSince = null;

    window.addEventListener('offline', () => {
        if (!offlineSince) {
            offlineSince = Date.now();
        }
    });

    async function apiRequest(url, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        const headers = Object.assign(
            {
                'X-Requested-With': 'HanapinNimo'
            },
            options.headers || {}
        );

        let body = options.body;
        if (body !== undefined && typeof body !== 'string') {
            headers['Content-Type'] = 'application/json';
            body = JSON.stringify(body);
        }

        const res = await fetch(url, {
            method,
            headers,
            body,
            credentials: 'same-origin',
            cache: 'no-store'
        });

        let data = null;
        const contentType = res.headers.get('content-type') || '';
        if (contentType.includes('application/json')) {
            try {
                data = await res.json();
            } catch {
                data = null;
            }
        }

        return { ok: res.ok, status: res.status, data, res };
    }

    async function reportReconnect(offlineMs) {
        try {
            await apiRequest('/api/recovery-event', {
                method: 'POST',
                body: { offlineMs }
            });
        } catch {
            // Silent fallback if user is not signed in
        }
    }

    window.addEventListener('online', () => {
        if (offlineSince) {
            const elapsed = Date.now() - offlineSince;
            offlineSince = null;
            if (elapsed > 1500) {
                reportReconnect(elapsed);
            }
        }
    });

    async function getSession() {
        try {
            const { ok, data } = await apiRequest('/api/auth/session');
            if (ok && data && data.authenticated) {
                return data;
            }
        } catch {
            // Offline or network hiccup
        }
        return { authenticated: false };
    }

    async function getState() {
        return apiRequest('/api/state');
    }

    window.NimoApi = {
        request: apiRequest,
        getSession,
        getState,
        reportReconnect
    };

    // Compatibility shim
    window.CloudSync = {
        pull: getState,
        pushNow: async () => {},
        push: async () => {},
        ready: Promise.resolve()
    };
})();