/* =========================================================
   HANAPIN NIMO: CUSTOM DIALOG SYSTEM (ui-dialogs.js)
   Replaces buggy browser alert(), confirm(), and prompt()
   ========================================================= */

// 1. In-App Confirmation Modal (Yes / Cancel)
function customConfirm(message, onConfirmCallback, title = "Confirm Action", confirmBtnText = "Yes, Proceed", cancelBtnText = "Cancel") {
    removeExistingDialog();

    const overlay = document.createElement('div');
    overlay.id = 'nimo-dialog-overlay';
    overlay.className = 'dialog-overlay';

    overlay.innerHTML = `
        <div class="dialog-box">
            <div class="dialog-icon">⚠️</div>
            <h3 class="dialog-title">${title}</h3>
            <p class="dialog-message">${message}</p>
            <div class="dialog-actions">
                <button type="button" id="dialog-cancel-btn" class="dialog-btn dialog-btn-cancel">${cancelBtnText}</button>
                <button type="button" id="dialog-confirm-btn" class="dialog-btn dialog-btn-confirm">${confirmBtnText}</button>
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
            <div class="dialog-icon">✏️</div>
            <h3 class="dialog-title">${title}</h3>
            <p class="dialog-message">${message}</p>
            <input type="text" id="dialog-input-field" class="dialog-input" placeholder="${placeholder}" value="${defaultValue}">
            <div class="dialog-actions">
                <button type="button" id="dialog-cancel-btn" class="dialog-btn dialog-btn-cancel">Cancel</button>
                <button type="button" id="dialog-confirm-btn" class="dialog-btn dialog-btn-confirm">Submit</button>
            </div>
        </div>
    `;

    document.body.appendChild(overlay);
    const input = document.getElementById('dialog-input-field');
    input.focus();

    document.getElementById('dialog-cancel-btn').onclick = () => {
        removeExistingDialog();
    };

    document.getElementById('dialog-confirm-btn').onclick = () => {
        const val = input.value.trim();
        removeExistingDialog();
        if (typeof onConfirmCallback === 'function') {
            onConfirmCallback(val);
        }
    };
}

// 3. In-App Alert Modal (Info / Success / Error)
function customAlert(message, title = "Hanapin Nimo", icon = "ℹ️") {
    removeExistingDialog();

    const overlay = document.createElement('div');
    overlay.id = 'nimo-dialog-overlay';
    overlay.className = 'dialog-overlay';

    overlay.innerHTML = `
        <div class="dialog-box">
            <div class="dialog-icon">${icon}</div>
            <h3 class="dialog-title">${title}</h3>
            <p class="dialog-message">${message}</p>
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

// Universal Logo Fail-Safe: Automatically resolves logo.png vs Logo.png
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
        img.src = "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><circle cx='50' cy='50' r='45' fill='%23ff7a18'/><path d='M30,50 Q45,25 70,50 Q45,75 30,50 Z' fill='white'/><circle cx='62' cy='45' r='5' fill='%230f172a'/></svg>";
    }
}