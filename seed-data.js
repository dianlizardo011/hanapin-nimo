/* =========================================================
   HANAPIN NIMO: SYSTEM DATABASE & WHITELIST ENGINE (seed-data.js)
   Dayap National Integrated High School (DNIHS)
   ========================================================= */

(function initDNIHSUnifiedDatabase() {
    // 1. Official DNIHS Authorized DepEd Employee ID Whitelist
    // Only IDs in this list can register as School Personnel
    if (!localStorage.getItem('nimo_deped_whitelist')) {
        const initialApprovedDepEdIDs = [
            { id: "1082661", name: "System Developer", assigned: false }
        ];
        localStorage.setItem('nimo_deped_whitelist', JSON.stringify(initialApprovedDepEdIDs));
    }

    // 2. Initialize Personnel Directory
    if (!localStorage.getItem('nimo_personnel_directory')) {
        localStorage.setItem('nimo_personnel_directory', JSON.stringify([]));
    }

    // 3. Initialize Shared Consultation Requests
    if (!localStorage.getItem('nimo_requests')) {
        localStorage.setItem('nimo_requests', JSON.stringify([]));
    }
})();