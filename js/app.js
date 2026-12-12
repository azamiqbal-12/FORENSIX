/* ---------------------------------------------------------
   Academic project: FORENSIX | KFUEIT, Rahim Yar Khan
   Supervisor: Mr Huzaifa Maqbool
   -- Azam Iqbal
   --------------------------------------------------------- */

/* =========================================================
   FORENSIX - DIGITAL FORENSICS PLATFORM
   Main Application Logic | Redesigned Interface
   ========================================================= */

"use strict";

/* 1. STORAGE AND CONFIGURATION */
const STORAGE_KEYS = {
    evidence: "forensix_evidence",
    activity: "forensix_activity",
    reports: "forensix_reports",
    analysisCount: "forensix_analysis_count",
    integrityCount: "forensix_integrity_count"
};
const MAX_ACTIVITY = 30;

let evidenceRecords = loadData(STORAGE_KEYS.evidence, []);
let activityRecords = loadData(STORAGE_KEYS.activity, []);
let reportsGenerated = Number(localStorage.getItem(STORAGE_KEYS.reports) || 0);
let analysisCount = Number(localStorage.getItem(STORAGE_KEYS.analysisCount) || 0);
let integrityCount = Number(localStorage.getItem(STORAGE_KEYS.integrityCount) || 0);

/* 2. GENERAL HELPERS */
function loadData(key, fallback) {
    try {
        const value = localStorage.getItem(key);
        return value ? JSON.parse(value) : fallback;
    } catch (error) {
        console.error("Storage read error:", error);
        return fallback;
    }
}

function saveData(key, value) {
    try {
        localStorage.setItem(key, JSON.stringify(value));
        return true;
    } catch (error) {
        console.error("Storage write error:", error);
        showToast("Unable to save data. Browser storage may be full.", "error");
        return false;
    }
}

function formatSize(bytes) {
    if (bytes === 0) return "0 Bytes";
    const units = ["Bytes", "KB", "MB", "GB", "TB"];
    const index = Math.min(
        Math.floor(Math.log(bytes) / Math.log(1024)),
        units.length - 1
    );
    return `${(bytes / Math.pow(1024, index)).toFixed(2)} ${units[index]}`;
}

function formatDate(date) {
    return new Date(date).toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit"
    });
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}

function generateEvidenceID() {
    return `EV-${Date.now().toString().slice(-8)}-${Math.floor(100 + Math.random() * 900)}`;
}

function showToast(message, type = "success") {
    const container = document.getElementById("toastContainer");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;

    container.appendChild(toast);
    window.setTimeout(() => toast.remove(), 3500);
}

function showResults(elementId, html) {
    const element = document.getElementById(elementId);
    if (!element) return;

    element.innerHTML = html;
    element.classList.add("show");
}

function hideResults(elementId) {
    const element = document.getElementById(elementId);
    if (!element) return;

    element.innerHTML = "";
    element.classList.remove("show");
}

function addActivity(title, description) {
    activityRecords.unshift({
        title,
        description,
        date: new Date().toISOString()
    });

    activityRecords = activityRecords.slice(0, MAX_ACTIVITY);

    saveData(STORAGE_KEYS.activity, activityRecords);
    renderActivity();
}

function persistCounter(key, value) {
    try {
        localStorage.setItem(key, String(value));
    } catch (error) {
        console.error("Counter storage error:", error);
        showToast("Unable to update browser storage.", "error");
    }
}

/* 3. SHA-256 */
async function calculateSHA256(file) {
    if (!window.crypto?.subtle) {
        throw new Error(
            "SHA-256 requires a secure browser context. Open FORENSIX using http://localhost:5500."
        );
    }

    const buffer = await file.arrayBuffer();
    const digest = await window.crypto.subtle.digest("SHA-256", buffer);

    return Array.from(new Uint8Array(digest))
        .map(byte => byte.toString(16).padStart(2, "0"))
        .join("");
}

/* 4. FILE SIGNATURE DETECTION */
function detectFileType(bytes, fileName) {
    const ascii = (start, end) =>
        String.fromCharCode(...bytes.slice(start, end));

    const signatures = [
        {
            name: "PNG Image",
            mime: "image/png",
            extension: "png",
            check: b => b[0] === 0x89 &&
                b[1] === 0x50 &&
                b[2] === 0x4E &&
                b[3] === 0x47
        },
        {
            name: "JPEG Image",
            mime: "image/jpeg",
            extension: "jpg",
            check: b => b[0] === 0xFF &&
                b[1] === 0xD8 &&
                b[2] === 0xFF
        },
        {
            name: "GIF Image",
            mime: "image/gif",
            extension: "gif",
            check: b => ascii(0, 6) === "GIF87a" ||
                ascii(0, 6) === "GIF89a"
        },
        {
            name: "PDF Document",
            mime: "application/pdf",
            extension: "pdf",
            check: b => ascii(0, 5) === "%PDF-"
        },
        {
            name: "ZIP Archive",
            mime: "application/zip",
            extension: "zip",
            check: b => b[0] === 0x50 &&
                b[1] === 0x4B &&
                [0x03, 0x05, 0x07].includes(b[2]) &&
                [0x04, 0x06, 0x08].includes(b[3])
        },
        {
            name: "RAR Archive",
            mime: "application/vnd.rar",
            extension: "rar",
            check: b => ascii(0, 4) === "Rar!"
        },
        {
            name: "7-Zip Archive",
            mime: "application/x-7z-compressed",
            extension: "7z",
            check: b => b[0] === 0x37 &&
                b[1] === 0x7A &&
                b[2] === 0xBC &&
                b[3] === 0xAF
        },
        {
            name: "Windows Executable",
            mime: "application/vnd.microsoft.portable-executable",
            extension: "exe",
            check: b => b[0] === 0x4D && b[1] === 0x5A
        },
        {
            name: "ELF Executable",
            mime: "application/x-elf",
            extension: "elf",
            check: b => b[0] === 0x7F &&
                b[1] === 0x45 &&
                b[2] === 0x4C &&
                b[3] === 0x46
        },
        {
            name: "SQLite Database",
            mime: "application/vnd.sqlite3",
            extension: "sqlite",
            check: b => ascii(0, 16) === "SQLite format 3\u0000"
        },
        {
            name: "MP3 Audio",
            mime: "audio/mpeg",
            extension: "mp3",
            check: b => ascii(0, 3) === "ID3" ||
                (b[0] === 0xFF && (b[1] & 0xE0) === 0xE0)
        },
        {
            name: "WAV Audio",
            mime: "audio/wav",
            extension: "wav",
            check: b => ascii(0, 4) === "RIFF" &&
                ascii(8, 12) === "WAVE"
        },
        {
            name: "MP4 Video",
            mime: "video/mp4",
            extension: "mp4",
            check: b => ascii(4, 8) === "ftyp"
        },
        {
            name: "Windows Cabinet",
            mime: "application/vnd.ms-cab-compressed",
            extension: "cab",
            check: b => ascii(0, 4) === "MSCF"
        }
    ];

    const detected = signatures.find(signature => {
        try {
            return signature.check(bytes);
        } catch {
            return false;
        }
    });

    if (detected) {
        return {
            name: detected.name,
            mime: detected.mime,
            extension: detected.extension,
            method: "File Signature",
            matched: true
        };
    }

    const extension = fileName.includes(".")
        ? fileName.split(".").pop().toLowerCase()
        : "unknown";

    const sample = bytes.slice(0, Math.min(bytes.length, 512));

    const isText = sample.length > 0 && sample.every(byte =>
        byte === 9 ||
        byte === 10 ||
        byte === 13 ||
        (byte >= 32 && byte <= 126) ||
        byte >= 128
    );

    if (isText) {
        return {
            name: "Text / Unknown Text-Based File",
            mime: "text/plain",
            extension,
            method: "Content Inspection",
            matched: true
        };
    }

    return {
        name: "Unknown / Unrecognized File",
        mime: "application/octet-stream",
        extension,
        method: "Signature Not Recognized",
        matched: false
    };
}

/* 5. FILE INFORMATION */
function getFileInformation(file) {
    return {
        name: file.name,
        size: formatSize(file.size),
        rawSize: file.size,
        mime: file.type || "Not provided by browser",
        lastModified: file.lastModified
            ? formatDate(file.lastModified)
            : "Not available",
        extension: file.name.includes(".")
            ? file.name.split(".").pop().toLowerCase()
            : "No extension"
    };
}

async function inspectFile(file) {
    const bytes = new Uint8Array(
        await file.slice(0, 64).arrayBuffer()
    );

    const type = detectFileType(bytes, file.name);
    const information = getFileInformation(file);
    const hash = await calculateSHA256(file);

    return {
        information,
        type,
        hash
    };
}

/* 6–7. PAGE NAVIGATION AND OVERLAY MENU */
const pageNames = {
    dashboard: "Dashboard",
    evidence: "Evidence Files",
    analysis: "File Analysis",
    integrity: "Integrity Check",
    reports: "Investigation Reports",
    hashing: "Hash Generator",
    metadata: "Metadata Viewer"
};

function openNavigationMenu() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("menuBackdrop");
    const toggle = document.getElementById("menuToggle");

    if (!sidebar || !backdrop || !toggle) return;

    sidebar.classList.add("open");
    backdrop.classList.add("open");

    sidebar.setAttribute("aria-hidden", "false");
    toggle.setAttribute("aria-expanded", "true");
    toggle.setAttribute("aria-label", "Close navigation menu");

    backdrop.setAttribute("tabindex", "0");
}

function closeMobileSidebar() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("menuBackdrop");
    const toggle = document.getElementById("menuToggle");

    if (sidebar) {
        sidebar.classList.remove("open");
        sidebar.setAttribute("aria-hidden", "true");
    }

    if (backdrop) {
        backdrop.classList.remove("open");
        backdrop.setAttribute("tabindex", "-1");
    }

    if (toggle) {
        toggle.setAttribute("aria-expanded", "false");
        toggle.setAttribute("aria-label", "Open navigation menu");
    }
}

function navigateToPage(page) {
    if (!pageNames[page]) return;

    document.querySelectorAll(".nav-link").forEach(link => {
        const active = link.dataset.page === page;

        link.classList.toggle("active", active);

        if (active) {
            link.setAttribute("aria-current", "page");
        } else {
            link.removeAttribute("aria-current");
        }
    });

    document.querySelectorAll(".page-section").forEach(section => {
        section.classList.remove("active");
    });

    const target = document.getElementById(`${page}Page`);

    if (target) {
        target.classList.add("active");
    }

    const breadcrumb = document.getElementById("breadcrumbCurrent");

    if (breadcrumb) {
        breadcrumb.textContent = pageNames[page];
    }

    closeMobileSidebar();

    if (page === "dashboard") renderDashboard();
    if (page === "evidence") renderEvidenceTable();
    if (page === "reports") renderDashboard();
}

function setupNavigation() {
    document.querySelectorAll(
        ".nav-link, .topbar-brand[data-page]"
    ).forEach(link => {
        link.addEventListener("click", event => {
            event.preventDefault();
            navigateToPage(link.dataset.page);
        });
    });

    document.querySelectorAll("[data-action]").forEach(button => {
        button.addEventListener("click", () => {
            const action = button.dataset.action;

            if (action === "upload") {
                document.getElementById("globalFileInput")?.click();
            } else {
                navigateToPage(action);
            }
        });
    });
}

function setupMobileMenu() {
    const toggle = document.getElementById("menuToggle");
    const close = document.getElementById("menuClose");
    const backdrop = document.getElementById("menuBackdrop");

    if (!toggle) return;

    toggle.addEventListener("click", () => {
        const sidebar = document.getElementById("sidebar");

        if (sidebar?.classList.contains("open")) {
            closeMobileSidebar();
        } else {
            openNavigationMenu();
        }
    });

    close?.addEventListener("click", closeMobileSidebar);
    backdrop?.addEventListener("click", closeMobileSidebar);

    document.addEventListener("keydown", event => {
        if (event.key === "Escape") {
            closeMobileSidebar();
        }
    });
}

/* 8. AUTOMATIC DATE DISPLAY */
function updateDate() {
    const element = document.getElementById("currentDate");

    if (!element) return;

    const currentDate = new Date();

    element.textContent = currentDate.toLocaleDateString("en-PK", {
        weekday: "short",
        day: "numeric",
        month: "short",
        year: "numeric"
    });
}

function setupAutomaticDate() {
    updateDate();

    // Recheck the date every minute.
    // This automatically updates the displayed date after midnight.
    window.setInterval(updateDate, 60 * 1000);
}

/* 9–10. DASHBOARD AND ACTIVITY */
function renderDashboard() {
    const total = document.getElementById("totalEvidence");
    const analyzed = document.getElementById("filesAnalyzed");
    const verified = document.getElementById("integrityVerified");
    const reports = document.getElementById("reportsGenerated");

    if (total) total.textContent = evidenceRecords.length;
    if (analyzed) analyzed.textContent = analysisCount;
    if (verified) verified.textContent = integrityCount;
    if (reports) reports.textContent = reportsGenerated;

    renderRecentEvidence();
    renderActivity();
}

function renderRecentEvidence() {
    const body = document.getElementById("recentEvidenceBody");

    if (!body) return;

    if (!evidenceRecords.length) {
        body.innerHTML = `
            <tr class="empty-row">
                <td colspan="6">
                    <div class="empty-state">
                        <span class="empty-icon">▤</span>
                        <strong>No evidence registered yet</strong>
                        <small>Register your first file to begin an investigation.</small>
                    </div>
                </td>
            </tr>
        `;
        return;
    }

    body.innerHTML = evidenceRecords.slice(0, 5).map(record => `
        <tr>
            <td>${escapeHTML(record.id)}</td>
            <td>${escapeHTML(record.name)}</td>
            <td>${escapeHTML(record.fileType)}</td>
            <td>${escapeHTML(record.size)}</td>
            <td>${escapeHTML(formatDate(record.dateAdded))}</td>
            <td>
                <span class="status-badge success">Registered</span>
            </td>
        </tr>
    `).join("");
}

function renderActivity() {
    const container = document.getElementById("activityList");

    if (!container) return;

    if (!activityRecords.length) {
        container.innerHTML = `
            <div class="empty-activity">
                No activity recorded yet.
            </div>
        `;
        return;
    }

    container.innerHTML = activityRecords.slice(0, 6).map(item => `
        <div class="activity-item">
            <span class="activity-marker"></span>
            <div class="activity-content">
                <strong>${escapeHTML(item.title)}</strong>
                <small>
                    ${escapeHTML(item.description)} ·
                    ${escapeHTML(formatDate(item.date))}
                </small>
            </div>
        </div>
    `).join("");
}

/* 11. EVIDENCE REGISTRATION */
async function registerEvidence(file) {
    if (!file) return;

    if (evidenceRecords.some(record =>
        record.name === file.name &&
        record.sizeBytes === file.size &&
        record.lastModified === file.lastModified
    )) {
        showToast("This file is already registered.", "warning");
        return;
    }

    showToast("Examining file and generating SHA-256...");

    try {
        const examination = await inspectFile(file);

        const record = {
            id: generateEvidenceID(),
            name: file.name,
            fileType: examination.type.name,
            mime: examination.type.mime,
            extension: examination.type.extension,
            size: formatSize(file.size),
            sizeBytes: file.size,
            dateAdded: new Date().toISOString(),
            lastModified: file.lastModified,
            sha256: examination.hash,
            detectionMethod: examination.type.method
        };

        evidenceRecords.unshift(record);

        if (!saveData(STORAGE_KEYS.evidence, evidenceRecords)) {
            evidenceRecords.shift();
            return;
        }

        addActivity(
            "Evidence registered",
            `${file.name} (${record.id})`
        );

        renderDashboard();
        renderEvidenceTable();

        showToast(`Evidence registered successfully: ${record.id}`);

    } catch (error) {
        console.error(error);
        showToast(
            error.message || "Evidence registration failed.",
            "error"
        );
    }
}

function setupEvidenceRegistration() {
    const globalInput = document.getElementById("globalFileInput");
    const uploadButton = document.getElementById("uploadEvidenceBtn");
    const newButton = document.getElementById("newInvestigationBtn");

    globalInput?.addEventListener("change", async () => {
        const file = globalInput.files?.[0];

        if (file) {
            await registerEvidence(file);
        }

        globalInput.value = "";
    });

    uploadButton?.addEventListener("click", () => {
        globalInput?.click();
    });

    newButton?.addEventListener("click", () => {
        navigateToPage("reports");

        document.getElementById("investigationTitle")?.focus();
    });
}

/* 12. EVIDENCE TABLE, DETAILS AND DELETE */
function renderEvidenceTable() {
    const body = document.getElementById("evidenceTableBody");

    if (!body) return;

    if (!evidenceRecords.length) {
        body.innerHTML = `
            <tr>
                <td colspan="6">
                    <div class="empty-state">
                        <span class="empty-icon">▤</span>
                        <strong>No evidence available</strong>
                        <small>Use Register Evidence to add a file.</small>
                    </div>
                </td>
            </tr>
        `;

        removeEvidenceDetails();
        return;
    }

    body.innerHTML = evidenceRecords.map(record => `
        <tr>
            <td>${escapeHTML(record.id)}</td>
            <td>${escapeHTML(record.name)}</td>
            <td>${escapeHTML(record.fileType)}</td>
            <td>${escapeHTML(record.size)}</td>
            <td>${escapeHTML(formatDate(record.dateAdded))}</td>
            <td>
                <button
                    class="table-action-btn"
                    data-view-evidence="${escapeHTML(record.id)}"
                >Details</button>

                <button
                    class="table-action-btn delete"
                    data-delete-evidence="${escapeHTML(record.id)}"
                >Delete</button>
            </td>
        </tr>
    `).join("");

    body.querySelectorAll("[data-view-evidence]").forEach(button => {
        button.addEventListener("click", () => {
            const record = evidenceRecords.find(
                item => item.id === button.dataset.viewEvidence
            );

            if (record) {
                showEvidenceDetails(record);
            }
        });
    });

    body.querySelectorAll("[data-delete-evidence]").forEach(button => {
        button.addEventListener("click", () => {
            deleteEvidence(button.dataset.deleteEvidence);
        });
    });
}

function removeEvidenceDetails() {
    document.getElementById("evidenceDetailsPanel")?.remove();
}

function showEvidenceDetails(record) {
    const tablePanel = document.querySelector("#evidencePage .panel");

    if (!tablePanel) return;

    let panel = document.getElementById("evidenceDetailsPanel");

    if (!panel) {
        panel = document.createElement("div");
        panel.id = "evidenceDetailsPanel";
        panel.className = "results-container show";
        tablePanel.appendChild(panel);
    }

    panel.innerHTML = `
        <div class="panel-heading">
            <div>
                <h3>Evidence Record Details</h3>
                <p>Stored examination record</p>
            </div>

            <button
                class="table-action-btn"
                id="closeEvidenceDetails"
                type="button"
            >Close</button>
        </div>

        <div class="result-grid">
            <div class="result-item">
                <span>Evidence ID</span>
                <strong>${escapeHTML(record.id)}</strong>
            </div>

            <div class="result-item">
                <span>File Name</span>
                <strong>${escapeHTML(record.name)}</strong>
            </div>

            <div class="result-item">
                <span>Detected Type</span>
                <strong>${escapeHTML(record.fileType)}</strong>
            </div>

            <div class="result-item">
                <span>File Size</span>
                <strong>${escapeHTML(record.size)}</strong>
            </div>

            <div class="result-item">
                <span>Date Registered</span>
                <strong>${escapeHTML(formatDate(record.dateAdded))}</strong>
            </div>

            <div class="result-item">
                <span>Detection Method</span>
                <strong>${escapeHTML(record.detectionMethod || "Not recorded")}</strong>
            </div>
        </div>

        <p class="result-label">SHA-256 Fingerprint</p>

        <div class="hash-value">
            ${escapeHTML(record.sha256)}
        </div>

        <button
            class="secondary-btn"
            id="copyEvidenceHash"
            type="button"
        >Copy Hash</button>
    `;

    document.getElementById("closeEvidenceDetails")
        ?.addEventListener("click", removeEvidenceDetails);

    document.getElementById("copyEvidenceHash")
        ?.addEventListener("click", () => {
            copyToClipboard(record.sha256);
        });

    panel.scrollIntoView({
        behavior: "smooth",
        block: "nearest"
    });
}

function deleteEvidence(id) {
    const record = evidenceRecords.find(item => item.id === id);

    if (!record) return;

    if (!confirm(`Delete evidence record ${id} (${record.name})?`)) {
        return;
    }

    const previous = evidenceRecords;

    evidenceRecords = evidenceRecords.filter(item => item.id !== id);

    if (!saveData(STORAGE_KEYS.evidence, evidenceRecords)) {
        evidenceRecords = previous;
        return;
    }

    removeEvidenceDetails();

    addActivity(
        "Evidence record deleted",
        `${record.name} (${record.id})`
    );

    renderEvidenceTable();
    renderDashboard();

    showToast("Evidence record deleted.");
}

/* 13. FILE ANALYSIS */
async function analyzeSelectedFile(file) {
    if (!file) return;

    const results = document.getElementById("analysisResults");

    if (!results) return;

    results.innerHTML = `
        <h3 class="result-heading">Examining file...</h3>
        <p>Reading file signature and calculating SHA-256.</p>
    `;

    results.classList.add("show");

    try {
        const examination = await inspectFile(file);
        const info = examination.information;
        const type = examination.type;

        analysisCount++;

        persistCounter(
            STORAGE_KEYS.analysisCount,
            analysisCount
        );

        renderDashboard();

        addActivity(
            "File analyzed",
            `${file.name} - ${type.name}`
        );

        const message = type.matched
            ? "File signature recognized"
            : "No matching signature found";

        const status = type.matched ? "success" : "warning";

        showResults("analysisResults", `
            <h3 class="result-heading">File Examination Results</h3>

            <div class="result-grid">
                <div class="result-item">
                    <span>File Name</span>
                    <strong>${escapeHTML(info.name)}</strong>
                </div>

                <div class="result-item">
                    <span>Detected File Type</span>
                    <strong>${escapeHTML(type.name)}</strong>
                </div>

                <div class="result-item">
                    <span>Actual MIME Type</span>
                    <strong>${escapeHTML(type.mime)}</strong>
                </div>

                <div class="result-item">
                    <span>File Extension</span>
                    <strong>${escapeHTML(info.extension)}</strong>
                </div>

                <div class="result-item">
                    <span>File Size</span>
                    <strong>${escapeHTML(info.size)}</strong>
                </div>

                <div class="result-item">
                    <span>Signature Detection</span>
                    <strong>${escapeHTML(type.method)}</strong>
                </div>

                <div class="result-item">
                    <span>Browser MIME Type</span>
                    <strong>${escapeHTML(info.mime)}</strong>
                </div>

                <div class="result-item">
                    <span>Last Modified</span>
                    <strong>${escapeHTML(info.lastModified)}</strong>
                </div>
            </div>

            <div class="result-message ${status}">
                ${message}
            </div>

            <p class="result-label">SHA-256 Fingerprint</p>

            <div class="hash-value">
                ${escapeHTML(examination.hash)}
            </div>

            <button
                class="secondary-btn"
                id="copyAnalysisHash"
                type="button"
            >Copy Hash</button>
        `);

        document.getElementById("copyAnalysisHash")
            ?.addEventListener("click", () => {
                copyToClipboard(examination.hash);
            });

    } catch (error) {
        showResults("analysisResults", `
            <div class="result-message error">
                ${escapeHTML(error.message)}
            </div>
        `);
    }
}

function setupFileAnalysis() {
    const input = document.getElementById("analysisFileInput");
    const browse = document.getElementById("analysisBrowseBtn");
    const zone = document.getElementById("analysisDropZone");

    browse?.addEventListener("click", () => {
        input?.click();
    });

    input?.addEventListener("change", async () => {
        const file = input.files?.[0];

        if (file) {
            await analyzeSelectedFile(file);
        }

        input.value = "";
    });

    if (!zone) return;

    zone.addEventListener("dragover", event => {
        event.preventDefault();

        zone.classList.add("drag-over");
        zone.style.borderColor = "#6498d9";
    });

    zone.addEventListener("dragleave", () => {
        zone.classList.remove("drag-over");
        zone.style.borderColor = "";
    });

    zone.addEventListener("drop", async event => {
        event.preventDefault();

        zone.classList.remove("drag-over");
        zone.style.borderColor = "";

        const file = event.dataTransfer?.files?.[0];

        if (file) {
            await analyzeSelectedFile(file);
        }
    });
}

/* 14. HASH GENERATOR */
async function generateFileHash(file) {
    if (!file) return;

    showResults("hashResults", `
        <h3 class="result-heading">Generating SHA-256...</h3>
        <p>Processing selected file.</p>
    `);

    try {
        const hash = await calculateSHA256(file);

        addActivity("SHA-256 generated", file.name);

        showResults("hashResults", `
            <h3 class="result-heading">SHA-256 Result</h3>

            <div class="result-grid">
                <div class="result-item">
                    <span>File Name</span>
                    <strong>${escapeHTML(file.name)}</strong>
                </div>

                <div class="result-item">
                    <span>File Size</span>
                    <strong>${escapeHTML(formatSize(file.size))}</strong>
                </div>
            </div>

            <p class="result-label">Generated SHA-256 Hash</p>

            <div class="hash-value">
                ${escapeHTML(hash)}
            </div>

            <button
                class="secondary-btn"
                id="copyGeneratedHash"
                type="button"
            >Copy Hash</button>
        `);

        document.getElementById("copyGeneratedHash")
            ?.addEventListener("click", () => {
                copyToClipboard(hash);
            });

        showToast("SHA-256 generated successfully.");

    } catch (error) {
        showResults("hashResults", `
            <div class="result-message error">
                ${escapeHTML(error.message)}
            </div>
        `);
    }
}

function setupHashGenerator() {
    const input = document.getElementById("hashFileInput");

    document.getElementById("hashBrowseBtn")
        ?.addEventListener("click", () => {
            input?.click();
        });

    input?.addEventListener("change", async () => {
        const file = input.files?.[0];

        if (file) {
            await generateFileHash(file);
        }

        input.value = "";
    });
}

/* 15. INTEGRITY VERIFICATION */
async function verifyFileIntegrity() {
    const input = document.getElementById("integrityFileInput");
    const referenceInput = document.getElementById("referenceHash");

    const file = input?.files?.[0];
    const referenceHash = referenceInput?.value.trim().toLowerCase() || "";

    if (!file) {
        showToast("Please select an evidence file.", "warning");
        return;
    }

    if (!/^[a-f0-9]{64}$/.test(referenceHash)) {
        showToast("Enter a valid 64-character SHA-256 hash.", "warning");
        referenceInput?.focus();
        return;
    }

    showResults("integrityResults", `
        <h3 class="result-heading">Verifying file integrity...</h3>
    `);

    try {
        const currentHash = await calculateSHA256(file);
        const isMatch = currentHash === referenceHash;

        if (isMatch) {
            integrityCount++;

            persistCounter(
                STORAGE_KEYS.integrityCount,
                integrityCount
            );
        }

        renderDashboard();

        addActivity(
            "Integrity verification completed",
            isMatch
                ? `${file.name} - Hash matched`
                : `${file.name} - Hash mismatch`
        );

        showResults("integrityResults", `
            <h3 class="result-heading">Integrity Verification Result</h3>

            <div class="result-message ${isMatch ? "success" : "error"}">
                <strong>
                    ${isMatch ? "INTEGRITY VERIFIED" : "INTEGRITY MISMATCH"}
                </strong>
                <br>
                ${isMatch
                    ? "The calculated SHA-256 hash matches the supplied reference hash."
                    : "The calculated SHA-256 hash does not match the supplied reference hash."}
            </div>

            <p class="result-label">Reference SHA-256</p>

            <div class="hash-value">
                ${escapeHTML(referenceHash)}
            </div>

            <p class="result-label">Calculated SHA-256</p>

            <div class="hash-value">
                ${escapeHTML(currentHash)}
            </div>

            <div class="result-grid" style="margin-top:15px">
                <div class="result-item">
                    <span>File Name</span>
                    <strong>${escapeHTML(file.name)}</strong>
                </div>

                <div class="result-item">
                    <span>Comparison Result</span>
                    <strong>${isMatch ? "MATCH" : "NO MATCH"}</strong>
                </div>
            </div>
        `);

        showToast(
            isMatch ? "Integrity verified." : "Hash mismatch detected.",
            isMatch ? "success" : "error"
        );

    } catch (error) {
        showResults("integrityResults", `
            <div class="result-message error">
                ${escapeHTML(error.message)}
            </div>
        `);
    }
}

function setupIntegrityChecker() {
    document.getElementById("verifyIntegrityBtn")
        ?.addEventListener("click", verifyFileIntegrity);
}

/* 16. METADATA VIEWER */
async function displayMetadata(file) {
    if (!file) return;

    if (!window.ForensixMeta) {
        showResults("metadataResults", `
            <div class="result-message error">
                The metadata module (js/metadata.js) did not load.
            </div>
        `);
        return;
    }

    showResults("metadataResults", `
        <div class="meta-loading">Reading ${escapeHTML(file.name)}…</div>
    `);

    try {
        const result = await ForensixMeta.analyze(file);

        showResults("metadataResults", ForensixMeta.render(result));
        ForensixMeta.bind(
            document.getElementById("metadataResults"),
            result,
            { copy: copyToClipboard }
        );

        addActivity("File metadata viewed", file.name);

    } catch (error) {
        console.error(error);
        showResults("metadataResults", `
            <div class="result-message error">
                ${escapeHTML(error.message)}
            </div>
        `);
    }
}

function setupMetadataViewer() {
    const input = document.getElementById("metadataFileInput");
    const zone = document.getElementById("metadataDropZone");

    document.getElementById("metadataBrowseBtn")
        ?.addEventListener("click", () => {
            input?.click();
        });

    input?.addEventListener("change", async () => {
        const file = input.files?.[0];

        if (file) {
            await displayMetadata(file);
        }

        input.value = "";
    });

    if (!zone) return;

    zone.addEventListener("dragover", event => {
        event.preventDefault();
        zone.classList.add("dragover");
    });

    zone.addEventListener("dragleave", () => {
        zone.classList.remove("dragover");
    });

    zone.addEventListener("drop", async event => {
        event.preventDefault();
        zone.classList.remove("dragover");

        const file = event.dataTransfer?.files?.[0];

        if (file) {
            await displayMetadata(file);
        }
    });
}

/* 17. INVESTIGATION REPORT GENERATION */
function generateInvestigationReport() {
    const titleInput = document.getElementById("investigationTitle");
    const descriptionInput = document.getElementById("caseDescription");

    const title = titleInput?.value.trim() || "";
    const description = descriptionInput?.value.trim() || "";

    if (!title) {
        showToast("Enter an investigation title.", "warning");
        titleInput?.focus();
        return;
    }

    const reportDate = new Date();
    const reportID = `RPT-${Date.now().toString().slice(-9)}`;

    const evidenceRows = evidenceRecords.length
        ? evidenceRecords.map((record, index) => `
            <tr>
                <td>${index + 1}</td>
                <td>${escapeHTML(record.id)}</td>
                <td>${escapeHTML(record.name)}</td>
                <td>${escapeHTML(record.fileType)}</td>
                <td>${escapeHTML(record.size)}</td>
                <td class="hash-cell">${escapeHTML(record.sha256)}</td>
                <td>${escapeHTML(formatDate(record.dateAdded))}</td>
            </tr>
        `).join("")
        : `<tr><td colspan="7">No evidence records available.</td></tr>`;

    const reportHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>${escapeHTML(title)} - FORENSIX Report</title>

<style>
body {
    font-family: Arial, sans-serif;
    margin: 40px;
    color: #202b39;
    line-height: 1.6;
}

h1 {
    color: #183c62;
}

h2 {
    margin-top: 30px;
    color: #244f78;
    border-bottom: 1px solid #ccd5df;
    padding-bottom: 7px;
}

.meta {
    background: #f0f4f8;
    padding: 15px;
    margin: 20px 0;
}

table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 15px;
    font-size: 11px;
}

th, td {
    padding: 9px;
    border: 1px solid #ccd5df;
    text-align: left;
    vertical-align: top;
}

th {
    background: #e9eff6;
}

.hash-cell {
    overflow-wrap: anywhere;
    font-family: monospace;
}

.notice {
    margin-top: 30px;
    padding: 12px;
    background: #fff4df;
    border: 1px solid #e6d2a8;
    font-size: 12px;
}

footer {
    margin-top: 50px;
    padding-top: 12px;
    border-top: 1px solid #ccd5df;
    font-size: 11px;
    color: #657386;
}

@media print {
    body {
        margin: 15mm;
    }
}
</style>
</head>

<body>

<h1>FORENSIX</h1>
<p>Digital Forensics &amp; Evidence Investigation Platform</p>

<h2>Investigation Report</h2>

<div class="meta">
    <p><strong>Report ID:</strong> ${reportID}</p>
    <p><strong>Investigation Title:</strong> ${escapeHTML(title)}</p>
    <p><strong>Report Date:</strong> ${escapeHTML(formatDate(reportDate))}</p>
    <p><strong>Total Evidence Records:</strong> ${evidenceRecords.length}</p>
</div>

<h2>Case Description</h2>
<p>${escapeHTML(description || "No case description provided.")}</p>

<h2>Evidence Register</h2>

<table>
<thead>
<tr>
    <th>No.</th>
    <th>Evidence ID</th>
    <th>File Name</th>
    <th>Detected Type</th>
    <th>Size</th>
    <th>SHA-256</th>
    <th>Date Registered</th>
</tr>
</thead>

<tbody>
${evidenceRows}
</tbody>
</table>

<h2>Examination Summary</h2>

<ul>
    <li>Total registered evidence: ${evidenceRecords.length}</li>
    <li>File analysis operations: ${analysisCount}</li>
    <li>Successful integrity comparisons: ${integrityCount}</li>
    <li>Reports generated before this report: ${reportsGenerated}</li>
</ul>

<div class="notice">
    <strong>Methodology Note:</strong>
    This report is generated from records stored in the FORENSIX browser application.
    SHA-256 values identify the file content at the time of examination.
    This report alone does not establish a certified chain of custody or prove the authenticity of evidence.
</div>

<footer>
    Generated by FORENSIX Academic Digital Forensics Platform.
    <br>
    Report ID: ${reportID}
</footer>

</body>
</html>`;

    const blob = new Blob([reportHTML], {
        type: "text/html;charset=utf-8"
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `${reportID}.html`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    window.setTimeout(() => URL.revokeObjectURL(url), 1000);

    reportsGenerated++;

    persistCounter(
        STORAGE_KEYS.reports,
        reportsGenerated
    );

    renderDashboard();

    addActivity(
        "Investigation report generated",
        `${title} (${reportID})`
    );

    showResults("reportResults", `
        <div class="result-message success">
            <strong>Report generated successfully.</strong>
            <br>
            Report ID: ${escapeHTML(reportID)}
            <br>
            Your investigation report has been downloaded as an HTML file. You can open it in your browser and print it as PDF.
        </div>
    `);

    showToast("Investigation report downloaded.");
}

function setupReportGenerator() {
    document.getElementById("generateReportBtn")
        ?.addEventListener("click", generateInvestigationReport);
}

/* 18. CLIPBOARD */
async function copyToClipboard(value) {
    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(value);
        } else {
            const textarea = document.createElement("textarea");

            textarea.value = value;
            textarea.style.position = "fixed";
            textarea.style.opacity = "0";

            document.body.appendChild(textarea);
            textarea.select();

            const copied = document.execCommand("copy");

            textarea.remove();

            if (!copied) {
                throw new Error("Copy operation failed.");
            }
        }

        showToast("Copied to clipboard.");

    } catch (error) {
        console.error(error);
        showToast(
            "Unable to copy. Please select and copy manually.",
            "error"
        );
    }
}

/* 19. INITIALIZATION */
function initializeFORENSIX() {
    setupAutomaticDate();

    setupNavigation();
    setupMobileMenu();

    setupEvidenceRegistration();
    setupFileAnalysis();
    setupHashGenerator();
    setupIntegrityChecker();
    setupMetadataViewer();
    setupReportGenerator();

    renderDashboard();
    renderEvidenceTable();

    console.log("------------------------------------");
    console.log("FORENSIX Digital Forensics Platform");
    console.log("Application initialized successfully.");
    console.log("Version: 1.0.0");
    console.log("------------------------------------");
}

document.addEventListener("DOMContentLoaded", initializeFORENSIX);
