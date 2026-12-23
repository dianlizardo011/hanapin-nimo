/* =========================================================
   HANAPIN NIMO: AUTHENTICATION & WHITELIST CONTROLLER (script.js)
   Dayap National Integrated High School (DNIHS)
   ========================================================= */

let currentRole = 'student';
let isExistingAccount = false;
let currentIdentifier = '';

function switchRole(role) {
    currentRole = role;
    resetForm();

    const btnStudent = document.getElementById('btn-student');
    const btnPersonnel = document.getElementById('btn-personnel');
    const btnAdmin = document.getElementById('btn-admin');
    const portalTitle = document.getElementById('portal-title');
    const portalSubtitle = document.getElementById('portal-subtitle');
    const inputLabel = document.getElementById('input-label');
    const idInput = document.getElementById('idNumber');
    const actionBtn = document.getElementById('action-btn');

    btnStudent.className = 'role-btn';
    btnPersonnel.className = 'role-btn';
    btnAdmin.className = 'role-btn';

    if (role === 'student') {
        btnStudent.classList.add('active');
        portalTitle.textContent = "Student Portal";
        portalSubtitle.textContent = "Enter your 12-digit LRN to locate DNIHS personnel";
        inputLabel.textContent = "LRN (Learner Reference Number)";
        idInput.placeholder = "e.g. 109876543210 (12 digits)";
        actionBtn.textContent = "Confirm & Check LRN";
    } else if (role === 'personnel') {
        btnPersonnel.classList.add('active');
        portalTitle.textContent = "Personnel Portal";
        portalSubtitle.textContent = "Enter your 7-digit DepEd Employee ID Number";
        inputLabel.textContent = "DepEd Employee ID Number";
        idInput.placeholder = "e.g. 6439240 (7 digits)";
        actionBtn.textContent = "Confirm DepEd ID";
    } else if (role === 'admin') {
        btnAdmin.classList.add('admin-tab-active');
        portalTitle.textContent = "Administrator Suite";
        portalSubtitle.textContent = "Enter 4-Digit Administrator Security PIN";
        inputLabel.textContent = "Master Admin PIN";
        idInput.placeholder = "Enter PIN (Default: 1234)";
        idInput.type = "password";
        actionBtn.textContent = "Authenticate Admin";
    }
}

function showStatus(message, type) {
    const statusBox = document.getElementById('form-status');
    statusBox.className = `form-status ${type}`;
    statusBox.textContent = message;
    statusBox.classList.remove('hidden');
}

function hideStatus() {
    const statusBox = document.getElementById('form-status');
    statusBox.classList.add('hidden');
}

function handleAuthFlow(event) {
    event.preventDefault();
    hideStatus();

    const idInput = document.getElementById('idNumber');
    const passwordInput = document.getElementById('passwordInput');
    const stepPasswordContainer = document.getElementById('step-password-container');
    const backBtn = document.getElementById('back-btn');
    const actionBtn = document.getElementById('action-btn');
    const passwordHint = document.getElementById('password-hint');

    // 1. ADMIN DIRECT ACCESS PIN VERIFICATION
    if (currentRole === 'admin') {
        const enteredPin = idInput.value.trim();
        if (enteredPin === "1234") {
            showStatus("✅ PIN verified! Entering Administrator Suite...", "success");
            localStorage.setItem('hanapin_nimo_admin_authenticated', 'true');
            setTimeout(() => { window.location.href = 'accounts.html'; }, 500);
        } else {
            showStatus("❌ Incorrect Administrator PIN!", "error");
            idInput.value = '';
        }
        return;
    }

    // 2. STEP 1: ID VALIDATION & TROLL PROTECTION
    if (stepPasswordContainer.classList.contains('hidden')) {
        const idVal = idInput.value.trim();

        if (currentRole === 'student') {
            if (!/^\d{12}$/.test(idVal)) {
                showStatus("❌ Invalid LRN! Student LRN must be exactly 12 numeric digits.", "error");
                return;
            }

            // Check if student is suspended by Admin
            const suspendedList = JSON.parse(localStorage.getItem('nimo_suspended_students')) || [];
            if (suspendedList.includes(idVal)) {
                showStatus("🚫 This student LRN has been SUSPENDED by the School Administrator.", "error");
                return;
            }
        } else if (currentRole === 'personnel') {
            if (!/^\d{7}$/.test(idVal)) {
                showStatus("❌ Invalid DepEd ID! Personnel ID must be exactly 7 numeric digits.", "error");
                return;
            }

            // Check Admin DepEd Whitelist: Prevents student trolls from creating fake staff accounts!
            const whitelist = JSON.parse(localStorage.getItem('nimo_deped_whitelist')) || [];
            const isApproved = whitelist.some(item => item.id === idVal);
            if (!isApproved) {
                showStatus("🚫 Unauthorized ID. This DepEd ID is not on the DNIHS Authorized Roster. Contact ICT Admin.", "error");
                return;
            }
        }

        currentIdentifier = idVal;
        const storageKey = `nimo_${currentRole}_${idVal}`;
        const existingData = localStorage.getItem(storageKey);

        stepPasswordContainer.classList.remove('hidden');
        backBtn.classList.remove('hidden');
        idInput.disabled = true;

        if (existingData) {
            isExistingAccount = true;
            passwordHint.textContent = "Enter your registered password to log in.";
            actionBtn.textContent = "Log In";
            showStatus("Account recognized! Enter your password.", "info");
        } else {
            isExistingAccount = false;
            passwordHint.textContent = "First time? Set your permanent password (min. 4 characters).";
            actionBtn.textContent = "Register & Continue";
            showStatus("New account detected! Create a password to register.", "info");
        }
        passwordInput.focus();
        return;
    }

    // 3. STEP 2: PASSWORD VERIFICATION
    const enteredPassword = passwordInput.value.trim();
    if (enteredPassword.length < 4) {
        showStatus("❌ Password must be at least 4 characters long.", "error");
        return;
    }

    const storageKey = `nimo_${currentRole}_${currentIdentifier}`;

    if (isExistingAccount) {
        const account = JSON.parse(localStorage.getItem(storageKey));
        if (account.password === enteredPassword) {
            sessionStorage.setItem('nimo_active_user', JSON.stringify({
                id: currentIdentifier,
                role: currentRole
            }));
            showStatus("✅ Login successful! Redirecting...", "success");
            setTimeout(() => {
                window.location.href = currentRole === 'student' ? 'student-dashboard.html' : 'personnel-dashboard.html';
            }, 600);
        } else {
            showStatus("❌ Incorrect password. Access denied.", "error");
            passwordInput.value = '';
            passwordInput.focus();
        }
    } else {
        localStorage.setItem(storageKey, JSON.stringify({ password: enteredPassword }));
        sessionStorage.setItem('nimo_active_user', JSON.stringify({
            id: currentIdentifier,
            role: currentRole
        }));
        showStatus("✅ Account registered! Welcome to DNIHS Hanapin Nimo.", "success");
        setTimeout(() => {
            window.location.href = currentRole === 'student' ? 'student-dashboard.html' : 'personnel-dashboard.html';
        }, 700);
    }
}

function resetForm() {
    const idInput = document.getElementById('idNumber');
    const passwordInput = document.getElementById('passwordInput');
    const stepPasswordContainer = document.getElementById('step-password-container');
    const backBtn = document.getElementById('back-btn');
    const actionBtn = document.getElementById('action-btn');

    idInput.disabled = false;
    idInput.value = '';
    idInput.type = "text";
    passwordInput.value = '';
    stepPasswordContainer.classList.add('hidden');
    backBtn.classList.add('hidden');
    actionBtn.textContent = currentRole === 'student' ? "Confirm & Check LRN" : "Confirm DepEd ID";
    hideStatus();
}