# FORENSIX - Digital Forensics & Evidence Investigation Platform

> **Find - Analyze - Verify**

FORENSIX is a web-based digital forensics workspace built as an academic project at the **Department of Information Technology, Khwaja Fareed University of Engineering & Information Technology (KFUEIT), Rahim Yar Khan**.

It lets an investigator register digital evidence, fingerprint it with cryptographic hashes, inspect file types and embedded metadata, verify file integrity and generate an investigation report. Everything runs **locally in the browser**. Files are never uploaded to a server.

---

## Table of Contents

1. [Credits](#credits)
2. [Repository Contents](#repository-contents)
3. [Installation and Setup Guide](#installation-and-setup-guide)
4. [Core Capabilities](#core-capabilities)
5. [Supported File Signatures](#supported-file-signatures)
6. [Local Storage Keys](#local-storage-keys)
7. [Technology](#technology)
8. [Academic and Non-Certified Limitations](#academic-and-non-certified-limitations)
9. [Troubleshooting](#troubleshooting)
10. [Disclaimer](#disclaimer)
11. [Sign-off](#sign-off)

---

## Credits

| Role | Name |
|---|---|
| **Project Author / Repository Owner** | **Azam Iqbal** |
| Supervisor | Mr Huzaifa Maqbool |
| Group Members | Azam Iqbal, Adeel Iqbal, M. Muneeb, M. Ahmad Ayub |

Institution: Department of Information Technology, KFUEIT, Rahim Yar Khan.

---

## Repository Contents

```
FORENSIX/
├── index.html          # Application layout and all pages
├── css/
│   └── style.css       # Dark forensic theme, responsive layout
├── js/
│   ├── app.js          # Navigation, evidence, hashing, integrity, reports
│   └── metadata.js     # Metadata engine (EXIF/GPS/XMP/IPTC/ICC, hashes, entropy)
├── assets/             # Static assets folder (kept in Git via .gitkeep)
├── .gitignore          # Ignores OS files, generated reports, real evidence
└── README.md           # This documentation
```

| Lab requirement | Where it lives |
|---|---|
| Working source code | `index.html`, `css/style.css`, `js/app.js`, `js/metadata.js`, `assets/` |
| Installation and setup guide | [Installation and Setup Guide](#installation-and-setup-guide) |
| Detailed documentation | [Core Capabilities](#core-capabilities) to [Local Storage Keys](#local-storage-keys) |
| Name and signature | [Credits](#credits), [Sign-off](#sign-off), and the header of `index.html`, `js/app.js`, `js/metadata.js` |

---

## Installation and Setup Guide

FORENSIX needs no build step, no framework and no package install. It only has to be **served over `localhost` or HTTPS**.

> **Why not open `index.html` directly?**
> SHA-256 hashing uses the **Web Crypto API** (`crypto.subtle`), which browsers only expose in a *secure context* (`https://` or `http://localhost`). Opening the file through `file://` can make hashing fail. Always serve the folder.

### Option A: VS Code Live Server

1. Install **VS Code** and the **Live Server** extension (Ritwick Dey).
2. Open the `FORENSIX` folder in VS Code (*File > Open Folder*).
3. Right-click `index.html` and choose **Open with Live Server**.
4. The browser opens at **http://localhost:5500**.

### Option B: Python

```bash
cd FORENSIX
python -m http.server 5500
```

(Use `python3` on Linux or macOS if `python` is not found.) Then open <http://localhost:5500>.

### Requirements

- A modern browser: Chrome, Edge, Firefox or Safari (current versions).
- JavaScript and Local Storage enabled.
- Python 3 **or** VS Code with Live Server (only to serve the files).

---

## Core Capabilities

The sidebar groups the platform into **Workspace** pages (Dashboard, Evidence Files, File Analysis, Integrity Check, Investigation Reports) and **Tools** (Hash Generator, Metadata Viewer).

### 1. Evidence Registration

*Page: Evidence Files*

- Upload a file to register it as a piece of evidence.
- Each record stores an **Evidence ID** in the form `EV-########-###`, the file name and size, the **detected file type** (from its signature) and the file's **SHA-256** fingerprint.
- Registered records appear in the evidence table and on the dashboard, and persist in the browser's Local Storage.

### 2. File Analysis and Hashing

*Pages: File Analysis, Hash Generator*

- Reads the first bytes of the file and matches them against the [supported file signatures](#supported-file-signatures) to find the **real file type**, even when the extension was changed.
- If no signature matches, a content check classifies printable data as text; anything else is reported as *Unknown / Unrecognized*.
- Reports file properties (name, size, MIME type, extension, last modified) and generates the **SHA-256** hash through the Web Crypto API.
- Hash Generator produces a standalone SHA-256 fingerprint for any file.

### 3. Metadata Extraction

*Page: Metadata Viewer*

The metadata engine (`js/metadata.js`) reads data directly from the file's bytes:

| Category | What is extracted |
|---|---|
| **EXIF** | Camera make and model, lens, exposure data, software, date and time tags |
| **GPS** | Latitude, longitude, altitude and related GPS tags, when present |
| **XMP** | Embedded XML packets (creator tool, edit history and similar fields) |
| **IPTC** | Caption, keywords, credit and copyright style fields |
| **ICC** | Colour profile information |
| **Container details** | PNG chunks, GIF / WebP / BMP / TIFF headers, image dimensions, structure |
| **Hashes** | **MD5**, **SHA-1** and **SHA-256** |
| **Entropy** | Shannon byte entropy (bits per byte); values above 7.9 are flagged as compressed or encrypted data |
| **Observations** | Forensic notes derived from the findings |

- **Deep parsing formats:** JPEG, PNG, GIF, WebP, BMP, TIFF and HEIC (AVIF and generic ISO media files are also recognised).
- **Export:** results can be copied or exported as **JSON** or **plain text**.
- MD5 is calculated in JavaScript; SHA-1 and SHA-256 use the Web Crypto API, so they also need localhost or HTTPS.

### 4. Integrity Verification

*Page: Integrity Check*

1. Paste the trusted **original SHA-256** hash.
2. Select the file to verify.
3. FORENSIX calculates the file's SHA-256 and compares it with the reference.
4. The result is **Match** (file unchanged) or **Mismatch** (file altered or the wrong file / hash).

Even a one-bit change produces a completely different hash, so a match is strong evidence the file is unmodified.

### 5. Forensic Report Generation

*Page: Investigation Reports*

- Enter a **report title** and **description**.
- FORENSIX builds an HTML investigation report listing all registered evidence with IDs, types and hashes.
- The report is downloaded as `RPT-#########.html`. Open it in a browser and use *Print > Save as PDF* for a PDF copy.
- Each generated report is counted on the dashboard.

---

## Supported File Signatures

File type detection in `js/app.js` checks the leading bytes ("magic numbers") in this order:

| File type | Extension | MIME type | Signature checked |
|---|---|---|---|
| PNG Image | `.png` | `image/png` | `89 50 4E 47` |
| JPEG Image | `.jpg` | `image/jpeg` | `FF D8 FF` |
| GIF Image | `.gif` | `image/gif` | ASCII `GIF87a` or `GIF89a` |
| PDF Document | `.pdf` | `application/pdf` | ASCII `%PDF-` |
| ZIP Archive | `.zip` | `application/zip` | `50 4B` followed by `03/05/07` and `04/06/08` |
| RAR Archive | `.rar` | `application/vnd.rar` | ASCII `Rar!` |
| 7-Zip Archive | `.7z` | `application/x-7z-compressed` | `37 7A BC AF` |
| Windows Executable | `.exe` | `application/vnd.microsoft.portable-executable` | `4D 5A` (`MZ`) |
| ELF Executable | `.elf` | `application/x-elf` | `7F 45 4C 46` |
| SQLite Database | `.sqlite` | `application/vnd.sqlite3` | ASCII `SQLite format 3` + null byte |
| MP3 Audio | `.mp3` | `audio/mpeg` | ASCII `ID3`, or MPEG frame sync `FF Ex` |
| WAV Audio | `.wav` | `audio/wav` | `RIFF` at offset 0 and `WAVE` at offset 8 |
| MP4 Video | `.mp4` | `video/mp4` | `ftyp` at offset 4 |
| Windows Cabinet | `.cab` | `application/vnd.ms-cab-compressed` | ASCII `MSCF` |
| Text / unknown text | by name | `text/plain` | Content inspection of the first 512 bytes (no signature) |

**Metadata engine format sniffing** (`js/metadata.js`): JPEG, PNG, GIF, WebP (`RIFF` + `WEBP`), BMP, TIFF (`II*\0` / `MM\0*`), HEIC / HEIF, AVIF and generic ISO base media files.

> Several formats share a signature (for example, DOCX, XLSX and JAR files are ZIP containers and are reported as *ZIP Archive*). The `.exe` signature `MZ` also covers DLL and other PE files.

---

## Local Storage Keys

All data stays in the investigator's own browser. FORENSIX uses these keys:

| Key | Type | Purpose |
|---|---|---|
| `forensix_evidence` | JSON array | Registered evidence records (ID, file details, type, SHA-256) |
| `forensix_activity` | JSON array | Recent activity log shown on the dashboard (latest 30 entries) |
| `forensix_reports` | Number | Count of investigation reports generated |
| `forensix_analysis_count` | Number | Count of file analyses performed |
| `forensix_integrity_count` | Number | Count of integrity checks performed |

**Inspect or reset:** open browser DevTools, go to *Application > Local Storage > http://localhost:5500*, and view or delete the `forensix_*` keys. Clearing site data removes all records.

---

## Technology

HTML5, CSS3, vanilla JavaScript (ES6+), Web Crypto API, File API and browser Local Storage. No frameworks, no dependencies and no build step.

---

## Academic and Non-Certified Limitations

FORENSIX is a **learning and demonstration project**. It is **not certified forensic software**.

- Not validated or accredited for court use; it must not replace validated tools (for example FTK, EnCase or Autopsy) in legal proceedings.
- Records live in **one browser's Local Storage**: no multi-user support, no sync, and they are lost if site data is cleared.
- No authentication, no digital signing and **no tamper-proof audit trail**; records and logs can be edited by anyone with access to the browser.
- Reports are exported as **plain HTML**, not signed PDFs, and carry no cryptographic seal.
- No chain-of-custody workflow, write-blocking or disk imaging: it analyses individual files only.
- Signature detection covers a **limited list of formats**; unlisted formats appear as text or unrecognised.
- Deep metadata parsing covers **image formats only**; other files receive hashes, entropy and structure information.
- MD5 and SHA-1 are shown for compatibility and comparison; they are cryptographically weak, and SHA-256 should be used as the reference hash.
- Very large files are read into browser memory, so performance depends on the device.
- Detection results are indicators, not proof; a matching signature does not guarantee a file is valid or harmless.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| Hashing fails or SHA-256 is blank | You are probably on `file://`. Serve the project via Live Server or `python -m http.server 5500`. |
| `python` not recognised | Use `python3 -m http.server 5500`, or `py -m http.server 5500` on Windows. |
| Port 5500 already in use | Pick another port, for example `python -m http.server 8080`, and open `http://localhost:8080`. |
| Records disappeared | Browser site data was cleared, or a different browser / origin (port) is being used. Local Storage is per origin. |
| Metadata shows little data | The file has no embedded metadata, or the platform that shared it (chat apps, social media) stripped it. |

---

## Disclaimer

FORENSIX is an academic project for learning and demonstration. It is not certified forensic software and should not replace validated tools in legal proceedings. **Do not commit real evidence files to this repository.**

---

## Sign-off

Prepared and maintained by **Azam Iqbal** under the supervision of **Mr Huzaifa Maqbool**, with group members Azam Iqbal, Adeel Iqbal, M. Muneeb and M. Ahmad Ayub.

**— Azam Iqbal**
