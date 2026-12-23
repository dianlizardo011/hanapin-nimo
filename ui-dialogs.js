/* =========================================================
   HANAPIN NIMO: CUSTOM DIALOG SYSTEM & LINE ICONS (ui-dialogs.js)
   Replaces browser alert(), confirm(), and prompt()
   ========================================================= */

// HTML escaping utility to prevent XSS across all pages
function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function sanitizeImageSrc(src, fallback) {
    if (typeof src !== 'string') return fallback;
    const trimmed = src.trim();
    if (/^data:image\/(png|jpeg|jpg|webp|gif|svg\+xml)[;,]/i.test(trimmed)) {
        return trimmed;
    }
    if (/^https?:\/\//i.test(trimmed)) {
        return trimmed;
    }
    return fallback;
}

// Crisp minimal Lucide-style inline SVG line icons
const NIMO_ICONS = {
    info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    success: '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
    warning: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    error: '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
    edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
    trash: '<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
    ban: '<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>',
    clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    bell: '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    mapPin: '<path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/>',
    building: '<rect width="16" height="20" x="4" y="2" rx="2" ry="2"/><path d="M9 22v-4h6v4"/><path d="M8 6h.01"/><path d="M16 6h.01"/><path d="M12 6h.01"/><path d="M12 10h.01"/><path d="M12 14h.01"/><path d="M16 10h.01"/><path d="M16 14h.01"/><path d="M8 10h.01"/><path d="M8 14h.01"/>',
    users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    ticket: '<path d="M2 9a3 3 0 0 1 0 6v2a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-2a3 3 0 0 1 0-6V7a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z"/><path d="M13 5v2"/><path d="M13 17v2"/><path d="M13 11v2"/>',
    inbox: '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
    settings: '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
    logOut: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/>',
    arrowLeft: '<path d="m12 19-7-7 7-7"/><path d="M19 12H5"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    clipboardList: '<rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><path d="M12 11h4"/><path d="M12 16h4"/><path d="M8 11h.01"/><path d="M8 16h.01"/>',
    activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>',
    lock: '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>'
};

function nimoIcon(name, sizeClass = 'icon-sm') {
    const paths = NIMO_ICONS[name] || NIMO_ICONS.info;
    return `<svg class="icon ${sizeClass}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
}

// Map legacy emoji or semantic key to clean icon + tone
function resolveDialogVisual(iconInput) {
    switch (iconInput) {
        case '✅':
        case 'success':
            return { name: 'success', tone: 'is-success' };
        case '❌':
        case 'error':
            return { name: 'error', tone: 'is-error' };
        case '🚫':
        case 'ban':
            return { name: 'ban', tone: 'is-error' };
        case '⚠️':
        case 'warning':
            return { name: 'warning', tone: 'is-warning' };
        case '🗑️':
        case 'trash':
            return { name: 'trash', tone: 'is-error' };
        case '✏️':
        case 'edit':
            return { name: 'edit', tone: 'is-orange' };
        case 'ℹ️':
        case 'info':
        default:
            return { name: 'info', tone: '' };
    }
}

// 1. In-App Confirmation Modal (Yes / Cancel)
function customConfirm(message, onConfirmCallback, title = "Confirm Action", confirmBtnText = "Yes, Proceed", cancelBtnText = "Cancel") {
    removeExistingDialog();

    const overlay = document.createElement('div');
    overlay.id = 'nimo-dialog-overlay';
    overlay.className = 'dialog-overlay';

    overlay.innerHTML = `
        <div class="dialog-box">
            <div class="dialog-icon is-warning">${nimoIcon('warning', 'icon-lg')}</div>
            <h3 class="dialog-title">${escapeHtml(title)}</h3>
            <p class="dialog-message">${escapeHtml(message)}</p>
            <div class="dialog-actions">
                <button type="button" id="dialog-cancel-btn" class="dialog-btn dialog-btn-cancel">${escapeHtml(cancelBtnText)}</button>
                <button type="button" id="dialog-confirm-btn" class="dialog-btn dialog-btn-confirm">${escapeHtml(confirmBtnText)}</button>
            </div>
        </div>
    `;

    document.body.appendChild(overlay);

    document.getElementById('dialog-cancel-btn').onclick = () => {
        removeExistingDialog();
    };

    document.getElementById('dialog-confirm-btn').onclick = () => {
        removeExistingDialog();
        if (typeof onConfirmCallback === 'function') {
            onConfirmCallback();
        }
    };
}

// 2. In-App Prompt Modal (Text Input + Save / Cancel)
function customPrompt(message, onConfirmCallback, title = "Input Required", placeholder = "Enter text...", defaultValue = "") {
    removeExistingDialog();

    const overlay = document.createElement('div');
    overlay.id = 'nimo-dialog-overlay';
    overlay.className = 'dialog-overlay';

    overlay.innerHTML = `
        <div class="dialog-box">
            <div class="dialog-icon is-orange">${nimoIcon('edit', 'icon-lg')}</div>
            <h3 class="dialog-title">${escapeHtml(title)}</h3>
            <p class="dialog-message">${escapeHtml(message)}</p>
            <input type="text" id="dialog-input-field" class="dialog-input">
            <div class="dialog-actions">
                <button type="button" id="dialog-cancel-btn" class="dialog-btn dialog-btn-cancel">Cancel</button>
                <button type="button" id="dialog-confirm-btn" class="dialog-btn dialog-btn-confirm">Submit</button>
            </div>
        </div>
    `;

    document.body.appendChild(overlay);
    const input = document.getElementById('dialog-input-field');
    input.placeholder = placeholder;
    input.value = defaultValue;
    input.focus();

    const submitValue = () => {
        const val = input.value.trim();
        removeExistingDialog();
        if (typeof onConfirmCallback === 'function') {
            onConfirmCallback(val);
        }
    };

    input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            submitValue();
        }
    });

    document.getElementById('dialog-cancel-btn').onclick = () => {
        removeExistingDialog();
    };

    document.getElementById('dialog-confirm-btn').onclick = submitValue;
}

// 3. In-App Alert Modal (Info / Success / Error)
function customAlert(message, title = "Hanapin Nimo", icon = "info") {
    removeExistingDialog();

    const visual = resolveDialogVisual(icon);
    const overlay = document.createElement('div');
    overlay.id = 'nimo-dialog-overlay';
    overlay.className = 'dialog-overlay';

    overlay.innerHTML = `
        <div class="dialog-box">
            <div class="dialog-icon ${visual.tone}">${nimoIcon(visual.name, 'icon-lg')}</div>
            <h3 class="dialog-title">${escapeHtml(title)}</h3>
            <p class="dialog-message">${escapeHtml(message)}</p>
            <div class="dialog-actions">
                <button type="button" id="dialog-ok-btn" class="dialog-btn dialog-btn-confirm" style="width: 100%;">OK</button>
            </div>
        </div>
    `;

    document.body.appendChild(overlay);

    document.getElementById('dialog-ok-btn').onclick = () => {
        removeExistingDialog();
    };
}

function removeExistingDialog() {
    const existing = document.getElementById('nimo-dialog-overlay');
    if (existing) {
        existing.remove();
    }
}

// Universal Logo Fail-Safe: Automatically resolves Logo.png vs logo.png
function handleLogoError(img) {
    if (!img.dataset.triedUpper) {
        img.dataset.triedUpper = "true";
        img.src = "Logo.png";
    } else if (!img.dataset.triedLower) {
        img.dataset.triedLower = "true";
        img.src = "logo.png";
    } else {
        // Fallback to inline SVG clownfish so it never breaks or shows placeholder text
        img.onerror = null;
        img.src = "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><circle cx='50' cy='50' r='45' fill='%23ea580c'/><path d='M30,50 Q45,25 70,50 Q45,75 30,50 Z' fill='white'/><circle cx='62' cy='45' r='5' fill='%230f172a'/></svg>";
    }
}