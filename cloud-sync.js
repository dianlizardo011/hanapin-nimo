/* =========================================================
   HANAPIN NIMO: AUTHENTICATED API & RECOVERY ENGINE (cloud-sync.js)
   Dayap National Integrated High School (DNIHS)
   Works identically on InfinityFree (PHP api.php) and Node.js.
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

    // Map '/api/foo/bar?x=1' -> 'api.php?route=foo__bar&x=1'
    // Using '__' avoids %2F encoded slashes that InfinityFree/Apache WAF can block.
    function toApiUrl(url, methodOverride) {
        if (typeof url === 'string' && url.startsWith('/api/')) {
            const qIndex = url.indexOf('?');
            const pathPart = qIndex !== -1 ? url.slice(5, qIndex) : url.slice(5);
            const safeRoute = pathPart.replace(/^\/+|\/+$/g, '').replace(/\//g, '__');
            const existingQuery = qIndex !== -1 ? url.slice(qIndex + 1) : '';
            const params = new URLSearchParams(existingQuery);
            params.set('route', safeRoute);
            if (methodOverride) {
                params.set('_method', methodOverride);
            }
            return 'api.php?' + params.toString();
        }
        return url;
    }

    // Track browser offline -> online transitions for reliability recovery logs
    let offlineSince = null;

    window.addEventListener('offline', () => {
        if (!offlineSince) {
            offlineSince = Date.now();
        }
    });

    async function apiRequest(url, options = {}) {
        const origMethod = (options.method || 'GET').toUpperCase();
        // Use POST + _method override for PUT/DELETE so shared hosts (InfinityFree) never block them
        const sendOverride = (origMethod === 'PUT' || origMethod === 'DELETE' || origMethod === 'PATCH');
        const fetchMethod = sendOverride ? 'POST' : origMethod;
        const targetUrl = toApiUrl(url, sendOverride ? origMethod : null);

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

        let res;
        try {
            res = await fetch(targetUrl, {
                method: fetchMethod,
                headers,
                body,
                credentials: 'same-origin',
                cache: 'no-store'
            });
        } catch (err) {
            const reason = err && err.message ? err.message : 'Network blocked';
            return {
                ok: false,
                status: 0,
                data: {
                    status: 'error',
                    message: `Unable to reach api.php (${reason}). Please refresh the page and check your connection.`
                },
                res: null
            };
        }

        let data = null;
        const contentType = (res.headers.get('content-type') || '').toLowerCase();
        if (contentType.includes('application/json')) {
            try {
                data = await res.json();
            } catch {
                data = {
                    status: 'error',
                    message: `Server sent invalid JSON (HTTP ${res.status}).`
                };
            }
        } else if (!contentType.includes('text/csv') && res.status !== 204) {
            let textSnippet = '';
            try {
                textSnippet = (await res.text()).slice(0, 400);
            } catch {
                textSnippet = '';
            }
            if (textSnippet.includes('aes.js') || textSnippet.includes('__test')) {
                data = {
                    status: 'error',
                    message: 'InfinityFree security check intercepted the request. Please refresh this page once and try again.'
                };
            } else {
                data = {
                    status: 'error',
                    message: `Server returned an unexpected response (HTTP ${res.status}). Make sure api.php is uploaded properly.`
                };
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