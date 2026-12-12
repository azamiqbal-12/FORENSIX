/* ---------------------------------------------------------
   Academic project: FORENSIX | KFUEIT, Rahim Yar Khan
   Supervisor: Mr Huzaifa Maqbool
   -- Azam Iqbal
   --------------------------------------------------------- */

/* =========================================================
   FORENSIX - METADATA EXTRACTION MODULE
   Reads embedded metadata directly from file bytes:
   EXIF, GPS, XMP, IPTC, ICC, PNG chunks, GIF / WebP / BMP / TIFF
   headers, file structure, hashes and forensic observations.
   Everything runs locally in the browser.
   ========================================================= */

"use strict";

(function (root) {

    /* ---------- small helpers ---------- */
    const LATIN1 = new TextDecoder("latin1");
    const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    const hex4 = n => "0x" + n.toString(16).toUpperCase().padStart(4, "0");
    const latin1 = bytes => LATIN1.decode(bytes);

    function utf8OrLatin1(bytes) {
        try {
            return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        } catch {
            return latin1(bytes);
        }
    }

    function clean(text) {
        return String(text).replace(/\u0000+$/g, "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").trim();
    }

    function esc(value) {
        return String(value ?? "").replace(/[&<>"']/g, c => ({
            "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
        })[c]);
    }

    function fmtBytes(n) {
        if (n === 0) return "0 Bytes";
        const units = ["Bytes", "KB", "MB", "GB", "TB"];
        const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
        return `${(n / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
    }

    function mpText(w, h) {
        const mp = w * h / 1e6;
        return mp < 0.01 ? "< 0.01 MP" : `${trimNumber(mp, 2)} MP`;
    }

    function trimNumber(n, digits = 2) {
        return String(Number(n.toFixed(digits)));
    }

    function startsWith(u8, offset, text) {
        if (offset + text.length > u8.length) return false;
        for (let i = 0; i < text.length; i++) {
            if (u8[offset + i] !== text.charCodeAt(i)) return false;
        }
        return true;
    }

    function readAscii(u8, offset, length) {
        return latin1(u8.subarray(offset, Math.min(offset + length, u8.length)));
    }

    function printablePrefix(u8, offset, max = 24) {
        let s = "";
        for (let i = offset; i < u8.length && s.length < max; i++) {
            const b = u8[i];
            if (b === 0) break;
            if (b < 32 || b > 126) return s;
            s += String.fromCharCode(b);
        }
        return s;
    }

    /* ---------- hashes and entropy ---------- */
    function md5(bytes) {
        const s = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
            5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
        const K = new Int32Array(64);
        for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;

        let a0 = 0x67452301 | 0, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476 | 0;
        const M = new Int32Array(16);

        function block(buf, off) {
            for (let i = 0; i < 16; i++) {
                const j = off + i * 4;
                M[i] = buf[j] | (buf[j + 1] << 8) | (buf[j + 2] << 16) | (buf[j + 3] << 24);
            }
            let A = a0, B = b0, C = c0, D = d0;
            for (let i = 0; i < 64; i++) {
                let F, g;
                if (i < 16) { F = (B & C) | (~B & D); g = i; }
                else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
                else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; }
                else { F = C ^ (B | ~D); g = (7 * i) & 15; }
                F = (F + A + K[i] + M[g]) | 0;
                A = D; D = C; C = B;
                B = (B + ((F << s[i]) | (F >>> (32 - s[i])))) | 0;
            }
            a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
        }

        const len = bytes.length;
        const full = len - (len % 64);
        for (let o = 0; o < full; o += 64) block(bytes, o);

        const rem = len - full;
        const tail = new Uint8Array(rem < 56 ? 64 : 128);
        tail.set(bytes.subarray(full));
        tail[rem] = 0x80;
        const bits = len * 8;
        const tv = new DataView(tail.buffer);
        tv.setUint32(tail.length - 8, bits >>> 0, true);
        tv.setUint32(tail.length - 4, Math.floor(bits / 4294967296), true);
        for (let o = 0; o < tail.length; o += 64) block(tail, o);

        const out = new Uint8Array(16);
        const ov = new DataView(out.buffer);
        ov.setInt32(0, a0, true); ov.setInt32(4, b0, true);
        ov.setInt32(8, c0, true); ov.setInt32(12, d0, true);
        return hex(out);
    }

    async function subtleHash(name, buffer) {
        if (!root.crypto?.subtle) return null;
        const digest = await root.crypto.subtle.digest(name, buffer);
        return hex(new Uint8Array(digest));
    }

    function shannonEntropy(u8) {
        const counts = new Uint32Array(256);
        for (let i = 0; i < u8.length; i++) counts[u8[i]]++;
        let h = 0;
        for (let i = 0; i < 256; i++) {
            if (!counts[i]) continue;
            const p = counts[i] / u8.length;
            h -= p * Math.log2(p);
        }
        return h;
    }

    const CRC_TABLE = (() => {
        const t = new Uint32Array(256);
        for (let n = 0; n < 256; n++) {
            let c = n;
            for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
            t[n] = c >>> 0;
        }
        return t;
    })();

    function crc32(u8, start, end) {
        let c = 0xFFFFFFFF;
        for (let i = start; i < end; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8);
        return (c ^ 0xFFFFFFFF) >>> 0;
    }

    async function inflate(bytes, cap = 4 * 1024 * 1024) {
        if (typeof DecompressionStream === "undefined") return null;
        try {
            const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate"));
            const reader = stream.getReader();
            const parts = [];
            let total = 0;
            while (total < cap) {
                const { done, value } = await reader.read();
                if (done) break;
                parts.push(value);
                total += value.length;
            }
            reader.cancel().catch(() => { });
            const out = new Uint8Array(Math.min(total, cap));
            let pos = 0;
            for (const p of parts) {
                const slice = p.subarray(0, Math.min(p.length, out.length - pos));
                out.set(slice, pos);
                pos += slice.length;
                if (pos >= out.length) break;
            }
            return out;
        } catch {
            return null;
        }
    }

    /* ---------- analysis context ---------- */
    const SECTION_ORDER = [
        ["device", "Camera & Device"],
        ["capture", "Capture Settings"],
        ["time", "Date & Time"],
        ["gps", "GPS Location"],
        ["image", "Image Properties"],
        ["author", "Description & Authorship"],
        ["text", "Embedded Text"],
        ["xmp", "XMP Metadata"],
        ["iptc", "IPTC Metadata"],
        ["icc", "Color Profile"],
        ["thumb", "Embedded Thumbnail"],
        ["unknown", "Unrecognized EXIF Tags"]
    ];

    function newContext(file, u8) {
        return {
            file, u8,
            format: "Unknown",
            dim: null,
            sections: {},
            structure: [],
            times: [],
            softwares: [],
            xmp: {},
            exif: null,
            hasExif: false,
            trailing: null,
            truncated: false,
            crcErrors: 0,
            c2pa: false,
            textChunks: [],
            thumb: null,
            thumbDim: null,
            gps: null,
            notes: []
        };
    }

    function row(ctx, section, key, value, source, opts = {}) {
        if (value === undefined || value === null || value === "") return;
        (ctx.sections[section] ||= []).push({ k: key, v: String(value), src: source || "", mono: !!opts.mono });
    }

    function addTime(ctx, label, value, source, date) {
        if (!value) return;
        ctx.times.push({ label, value, source, date: date || null });
    }

    function addSegment(ctx, offset, length, label, detail) {
        ctx.structure.push({ offset, length, label, detail: detail || "" });
    }

    /* ---------- format detection ---------- */
    function sniff(u8) {
        if (u8.length >= 3 && u8[0] === 0xFF && u8[1] === 0xD8 && u8[2] === 0xFF) return "JPEG";
        if (u8.length >= 8 && u8[0] === 0x89 && startsWith(u8, 1, "PNG\r\n") && u8[6] === 0x1A) return "PNG";
        if (startsWith(u8, 0, "GIF87a") || startsWith(u8, 0, "GIF89a")) return "GIF";
        if (startsWith(u8, 0, "RIFF") && startsWith(u8, 8, "WEBP")) return "WebP";
        if (u8.length > 26 && u8[0] === 0x42 && u8[1] === 0x4D && [12, 40, 52, 56, 64, 108, 124].includes(u8[14] | (u8[15] << 8))) return "BMP";
        if (u8.length > 8 && ((u8[0] === 0x49 && u8[1] === 0x49 && u8[2] === 0x2A && u8[3] === 0) ||
            (u8[0] === 0x4D && u8[1] === 0x4D && u8[2] === 0 && u8[3] === 0x2A))) return "TIFF";
        if (startsWith(u8, 4, "ftyp")) {
            const brand = readAscii(u8, 8, 4);
            if (["heic", "heix", "hevc", "hevx", "mif1", "msf1", "heim", "heis"].includes(brand)) return "HEIC";
            if (["avif", "avis"].includes(brand)) return "AVIF";
            return "ISOBMFF";
        }
        return "Unknown";
    }

    const FORMAT_INFO = {
        JPEG: { name: "JPEG Image", mime: "image/jpeg", exts: ["jpg", "jpeg", "jpe", "jfif"] },
        PNG: { name: "PNG Image", mime: "image/png", exts: ["png"] },
        GIF: { name: "GIF Image", mime: "image/gif", exts: ["gif"] },
        WebP: { name: "WebP Image", mime: "image/webp", exts: ["webp"] },
        BMP: { name: "BMP Image", mime: "image/bmp", exts: ["bmp", "dib"] },
        TIFF: { name: "TIFF Image", mime: "image/tiff", exts: ["tif", "tiff"] },
        HEIC: { name: "HEIC / HEIF Image", mime: "image/heic", exts: ["heic", "heif"] },
        AVIF: { name: "AVIF Image", mime: "image/avif", exts: ["avif"] },
        ISOBMFF: { name: "ISO Base Media (video / other)", mime: "video/mp4", exts: ["mp4", "mov", "m4v", "m4a", "3gp"] },
        Unknown: { name: "Unrecognized", mime: "application/octet-stream", exts: [] }
    };

    /* ---------- EXIF / TIFF tag dictionaries ---------- */
    const TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8 };

    const rat = r => (r && r.d ? r.n / r.d : 0);
    const first = e => e.vals[0];
    const bytesOf = e => (e.vals[0] instanceof Uint8Array ? e.vals[0] : (e.type === 1 || e.type === 7 ? Uint8Array.from(e.vals) : null));

    const enumFmt = (map, fallback) => e => {
        const v = first(e);
        return map[v] !== undefined ? map[v] : (fallback ? fallback(v) : String(v));
    };

    const versionFmt = e => {
        const b = bytesOf(e);
        if (b) {
            const t = latin1(b);
            if (/^\d{4}$/.test(t)) return `${parseInt(t.slice(0, 2), 10)}.${t.slice(2)}`;
            return t;
        }
        return String(first(e));
    };

    function charsetText(bytes) {
        if (!(bytes instanceof Uint8Array)) return "";
        if (bytes.length < 8) return clean(latin1(bytes));
        const code = latin1(bytes.subarray(0, 8)).replace(/\0+$/, "");
        const body = bytes.subarray(8);
        if (code === "UNICODE") {
            try { return clean(new TextDecoder("utf-16be").decode(body)); } catch { /* fall through */ }
        }
        if (code === "ASCII" || code === "") return clean(latin1(body));
        if (code === "JIS") return clean(latin1(body));
        return clean(utf8OrLatin1(bytes));
    }

    const xpText = e => {
        const b = bytesOf(e);
        return b ? clean(new TextDecoder("utf-16le").decode(b)) : "";
    };

    const exposureTime = e => {
        const v = rat(first(e));
        if (!v) return "0 s";
        return v >= 1 ? `${trimNumber(v, 1)} s` : `1/${Math.round(1 / v)} s`;
    };

    const bias = e => {
        const v = rat(first(e));
        return `${v > 0 ? "+" : ""}${trimNumber(v, 2)} EV`;
    };

    const flashFmt = e => {
        const v = first(e);
        const fired = v & 1;
        const mode = (v >> 3) & 3;
        const ret = (v >> 1) & 3;
        const parts = [fired ? "Flash fired" : "Flash did not fire"];
        if (mode === 1) parts.push("compulsory");
        if (mode === 2) parts.push("compulsory off");
        if (mode === 3) parts.push("auto mode");
        if (ret === 2) parts.push("return not detected");
        if (ret === 3) parts.push("return detected");
        if ((v >> 6) & 1) parts.push("red-eye reduction");
        if ((v >> 5) & 1) parts.push("no flash function");
        return parts.join(", ");
    };

    const COMPONENTS = { 0: "-", 1: "Y", 2: "Cb", 3: "Cr", 4: "R", 5: "G", 6: "B" };

    const IFD0_TAGS = {
        0x0100: ["Image Width", "image"],
        0x0101: ["Image Height", "image"],
        0x0102: ["Bits Per Sample", "image"],
        0x0103: ["Compression", "image", enumFmt({ 1: "Uncompressed", 5: "LZW", 6: "JPEG (old)", 7: "JPEG", 8: "Deflate", 32773: "PackBits" })],
        0x0106: ["Photometric Interpretation", "image", enumFmt({ 0: "WhiteIsZero", 1: "BlackIsZero", 2: "RGB", 3: "Palette", 5: "CMYK", 6: "YCbCr", 8: "CIELab" })],
        0x010E: ["Image Description", "author"],
        0x010F: ["Camera Make", "device"],
        0x0110: ["Camera Model", "device"],
        0x0112: ["Orientation", "image", enumFmt({
            1: "Normal (0°)", 2: "Mirrored horizontally", 3: "Rotated 180°", 4: "Mirrored vertically",
            5: "Mirrored, rotated 270° CW", 6: "Rotated 90° CW", 7: "Mirrored, rotated 90° CW", 8: "Rotated 270° CW"
        })],
        0x0115: ["Samples Per Pixel", "image"],
        0x011A: ["X Resolution", "image", e => `${trimNumber(rat(first(e)), 2)}`],
        0x011B: ["Y Resolution", "image", e => `${trimNumber(rat(first(e)), 2)}`],
        0x0128: ["Resolution Unit", "image", enumFmt({ 1: "None", 2: "Inches", 3: "Centimetres" })],
        0x0131: ["Software", "device"],
        0x0132: ["Modified Date/Time", "time"],
        0x013B: ["Artist / Author", "author"],
        0x013C: ["Host Computer", "device"],
        0x0213: ["YCbCr Positioning", "image", enumFmt({ 1: "Centered", 2: "Co-sited" })],
        0x8298: ["Copyright", "author"],
        0x9C9B: ["Windows Title", "author", xpText],
        0x9C9C: ["Windows Comment", "author", xpText],
        0x9C9D: ["Windows Author", "author", xpText],
        0x9C9E: ["Windows Keywords", "author", xpText],
        0x9C9F: ["Windows Subject", "author", xpText]
    };

    const EXIF_TAGS = {
        0x829A: ["Exposure Time", "capture", exposureTime],
        0x829D: ["Aperture (F-Number)", "capture", e => `f/${trimNumber(rat(first(e)), 1)}`],
        0x8822: ["Exposure Program", "capture", enumFmt({ 0: "Not defined", 1: "Manual", 2: "Program AE", 3: "Aperture priority", 4: "Shutter priority", 5: "Creative", 6: "Action", 7: "Portrait", 8: "Landscape" })],
        0x8827: ["ISO Speed", "capture"],
        0x9000: ["EXIF Version", "image", versionFmt],
        0x9003: ["Date/Time Original (captured)", "time"],
        0x9004: ["Date/Time Digitized", "time"],
        0x9010: ["Offset Time (modified)", "time"],
        0x9011: ["Offset Time (original)", "time"],
        0x9012: ["Offset Time (digitized)", "time"],
        0x9101: ["Components Configuration", "image", e => {
            const b = bytesOf(e);
            return b ? Array.from(b, x => COMPONENTS[x] ?? x).join(", ") : String(first(e));
        }],
        0x9102: ["Compressed Bits Per Pixel", "image", e => trimNumber(rat(first(e)), 2)],
        0x9201: ["Shutter Speed (APEX)", "capture", e => {
            const t = Math.pow(2, -rat(first(e)));
            return t >= 1 ? `${trimNumber(t, 1)} s` : `1/${Math.round(1 / t)} s`;
        }],
        0x9202: ["Aperture (APEX)", "capture", e => `f/${trimNumber(Math.pow(2, rat(first(e)) / 2), 1)}`],
        0x9203: ["Brightness", "capture", e => trimNumber(rat(first(e)), 2)],
        0x9204: ["Exposure Compensation", "capture", bias],
        0x9205: ["Max Aperture", "capture", e => `f/${trimNumber(Math.pow(2, rat(first(e)) / 2), 1)}`],
        0x9206: ["Subject Distance", "capture", e => {
            const v = rat(first(e));
            return v === 0 ? "Unknown" : v === 0xFFFFFFFF ? "Infinity" : `${trimNumber(v, 2)} m`;
        }],
        0x9207: ["Metering Mode", "capture", enumFmt({ 0: "Unknown", 1: "Average", 2: "Center-weighted", 3: "Spot", 4: "Multi-spot", 5: "Pattern", 6: "Partial", 255: "Other" })],
        0x9208: ["Light Source", "capture", enumFmt({
            0: "Unknown", 1: "Daylight", 2: "Fluorescent", 3: "Tungsten", 4: "Flash", 9: "Fine weather", 10: "Cloudy",
            11: "Shade", 12: "Daylight fluorescent", 13: "Day white fluorescent", 14: "Cool white fluorescent",
            15: "White fluorescent", 17: "Standard light A", 18: "Standard light B", 19: "Standard light C",
            20: "D55", 21: "D65", 22: "D75", 23: "D50", 24: "ISO studio tungsten", 255: "Other"
        })],
        0x9209: ["Flash", "capture", flashFmt],
        0x920A: ["Focal Length", "capture", e => `${trimNumber(rat(first(e)), 1)} mm`],
        0x9286: ["User Comment", "author", e => charsetText(bytesOf(e))],
        0x9290: ["Sub-second (modified)", "time"],
        0x9291: ["Sub-second (original)", "time"],
        0x9292: ["Sub-second (digitized)", "time"],
        0xA000: ["Flashpix Version", "image", versionFmt],
        0xA001: ["Color Space", "image", enumFmt({ 1: "sRGB", 2: "Adobe RGB", 0xFFFF: "Uncalibrated" })],
        0xA002: ["EXIF Image Width", "image"],
        0xA003: ["EXIF Image Height", "image"],
        0xA217: ["Sensing Method", "capture", enumFmt({ 1: "Not defined", 2: "One-chip color area", 3: "Two-chip color area", 4: "Three-chip color area", 5: "Color sequential area", 7: "Trilinear", 8: "Color sequential linear" })],
        0xA300: ["File Source", "device", e => {
            const b = bytesOf(e);
            const v = b ? b[0] : first(e);
            return { 1: "Film scanner", 2: "Reflection print scanner", 3: "Digital camera" }[v] ?? String(v);
        }],
        0xA301: ["Scene Type", "capture", e => {
            const b = bytesOf(e);
            const v = b ? b[0] : first(e);
            return v === 1 ? "Directly photographed" : String(v);
        }],
        0xA401: ["Custom Rendered", "capture", enumFmt({ 0: "Normal", 1: "Custom", 3: "HDR", 6: "Panorama", 8: "Portrait" })],
        0xA402: ["Exposure Mode", "capture", enumFmt({ 0: "Auto", 1: "Manual", 2: "Auto bracket" })],
        0xA403: ["White Balance", "capture", enumFmt({ 0: "Auto", 1: "Manual" })],
        0xA404: ["Digital Zoom", "capture", e => {
            const v = rat(first(e));
            return v === 0 ? "Not used" : `×${trimNumber(v, 2)}`;
        }],
        0xA405: ["Focal Length (35mm equiv.)", "capture", e => `${first(e)} mm`],
        0xA406: ["Scene Capture Type", "capture", enumFmt({ 0: "Standard", 1: "Landscape", 2: "Portrait", 3: "Night scene" })],
        0xA407: ["Gain Control", "capture", enumFmt({ 0: "None", 1: "Low gain up", 2: "High gain up", 3: "Low gain down", 4: "High gain down" })],
        0xA408: ["Contrast", "capture", enumFmt({ 0: "Normal", 1: "Low", 2: "High" })],
        0xA409: ["Saturation", "capture", enumFmt({ 0: "Normal", 1: "Low", 2: "High" })],
        0xA40A: ["Sharpness", "capture", enumFmt({ 0: "Normal", 1: "Soft", 2: "Hard" })],
        0xA40C: ["Subject Distance Range", "capture", enumFmt({ 0: "Unknown", 1: "Macro", 2: "Close", 3: "Distant" })],
        0xA420: ["Image Unique ID", "device"],
        0xA430: ["Camera Owner Name", "author"],
        0xA431: ["Body Serial Number", "device"],
        0xA432: ["Lens Specification", "device", e => {
            const v = e.vals.map(rat);
            if (v.length < 4) return "";
            const f = (a, b) => (a === b ? trimNumber(a, 1) : `${trimNumber(a, 1)}-${trimNumber(b, 1)}`);
            return `${f(v[0], v[1])} mm, f/${f(v[2], v[3])}`;
        }],
        0xA433: ["Lens Make", "device"],
        0xA434: ["Lens Model", "device"],
        0xA435: ["Lens Serial Number", "device"],
        0xA460: ["Composite Image", "capture", enumFmt({ 0: "Unknown", 1: "Not a composite image", 2: "General composite image", 3: "Composite captured while shooting" })]
    };

    const GPS_TAGS = {
        0x0000: ["GPS Version", "gps", e => e.vals.join(".")],
        0x0005: ["Altitude Reference", "gps", e => ({ 0: "Above sea level", 1: "Below sea level" }[first(e)] ?? String(first(e)))],
        0x0009: ["GPS Status", "gps", e => ({ A: "Measurement active", V: "Measurement void" }[first(e)] ?? String(first(e)))],
        0x000A: ["Measure Mode", "gps", e => ({ 2: "2-D", 3: "3-D" }[first(e)] ?? String(first(e)))],
        0x000B: ["GPS DOP (precision)", "gps", e => trimNumber(rat(first(e)), 2)],
        0x000C: ["Speed Unit", "gps", e => ({ K: "km/h", M: "mph", N: "knots" }[first(e)] ?? String(first(e)))],
        0x000D: ["GPS Speed", "gps", e => trimNumber(rat(first(e)), 2)],
        0x000E: ["Direction Reference", "gps", e => ({ T: "True north", M: "Magnetic north" }[first(e)] ?? String(first(e)))],
        0x000F: ["Track", "gps", e => `${trimNumber(rat(first(e)), 1)}°`],
        0x0010: ["Image Direction Reference", "gps", e => ({ T: "True north", M: "Magnetic north" }[first(e)] ?? String(first(e)))],
        0x0011: ["Image Direction", "gps", e => `${trimNumber(rat(first(e)), 1)}°`],
        0x0012: ["Map Datum", "gps"],
        0x001B: ["GPS Processing Method", "gps", e => charsetText(bytesOf(e))],
        0x001C: ["GPS Area Information", "gps", e => charsetText(bytesOf(e))],
        0x001D: ["GPS Date", "gps"]
    };

    const INTEROP_TAGS = {
        0x0001: ["Interoperability Index", "image"],
        0x0002: ["Interoperability Version", "image", versionFmt]
    };

    function defaultFmt(e) {
        if (!e.vals || !e.vals.length) return "";
        if (e.type === 2) return clean(String(e.vals[0]));
        if (e.vals[0] instanceof Uint8Array) {
            const b = e.vals[0];
            const preview = hex(b.subarray(0, 16)).replace(/(..)/g, "$1 ").trim();
            return b.length > 16 ? `${preview} … (${b.length} bytes)` : preview;
        }
        if (typeof e.vals[0] === "object") {
            return e.vals.slice(0, 8).map(r => trimNumber(rat(r), 4)).join(", ");
        }
        const shown = e.vals.slice(0, 12).join(", ");
        return e.vals.length > 12 ? `${shown} …` : shown;
    }

    /* ---------- TIFF / EXIF parser ---------- */
    function parseTiff(u8, base, limit) {
        if (base < 0 || base + 8 > limit || limit > u8.length) return null;

        let le;
        if (u8[base] === 0x49 && u8[base + 1] === 0x49) le = true;
        else if (u8[base] === 0x4D && u8[base + 1] === 0x4D) le = false;
        else return null;

        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        if (dv.getUint16(base + 2, le) !== 42) return null;

        const seen = new Set();

        function readValues(type, count, off) {
            const vals = [];
            if (type === 2) {
                const raw = u8.subarray(off, off + count);
                return [clean(utf8OrLatin1(raw))];
            }
            if (type === 7 || (type === 1 && count > 64)) return [u8.slice(off, off + count)];
            const n = Math.min(count, 256);
            const size = TYPE_SIZE[type];
            for (let i = 0; i < n; i++) {
                const p = off + i * size;
                switch (type) {
                    case 1: vals.push(u8[p]); break;
                    case 3: vals.push(dv.getUint16(p, le)); break;
                    case 4: vals.push(dv.getUint32(p, le)); break;
                    case 5: vals.push({ n: dv.getUint32(p, le), d: dv.getUint32(p + 4, le) }); break;
                    case 6: vals.push(dv.getInt8(p)); break;
                    case 8: vals.push(dv.getInt16(p, le)); break;
                    case 9: vals.push(dv.getInt32(p, le)); break;
                    case 10: vals.push({ n: dv.getInt32(p, le), d: dv.getInt32(p + 4, le) }); break;
                    case 11: vals.push(dv.getFloat32(p, le)); break;
                    case 12: vals.push(dv.getFloat64(p, le)); break;
                    default: break;
                }
            }
            return vals;
        }

        function readIFD(rel, name) {
            const off = base + rel;
            if (rel < 8 || off + 2 > limit || seen.has(off)) return { entries: [], next: 0 };
            seen.add(off);

            const n = dv.getUint16(off, le);
            const entries = [];

            for (let i = 0; i < n && i < 512; i++) {
                const p = off + 2 + i * 12;
                if (p + 12 > limit) break;

                const tag = dv.getUint16(p, le);
                const type = dv.getUint16(p + 2, le);
                const count = dv.getUint32(p + 4, le);
                const size = TYPE_SIZE[type];
                if (!size) continue;

                const total = size * count;
                const dataOff = total > 4 ? base + dv.getUint32(p + 8, le) : p + 8;
                if (dataOff < base || dataOff + total > limit || total > 8 * 1024 * 1024) {
                    entries.push({ tag, type, count, vals: [], bad: true, ifd: name });
                    continue;
                }

                entries.push({
                    tag, type, count, ifd: name,
                    vals: readValues(type, count, dataOff),
                    valueOffset: dataOff, byteLength: total
                });
            }

            const nextPos = off + 2 + n * 12;
            const next = n <= 512 && nextPos + 4 <= limit ? dv.getUint32(nextPos, le) : 0;
            return { entries, next };
        }

        const result = { le, ifd0: [], exif: [], gps: [], interop: [], ifd1: [], pages: 1, thumb: null, makerNote: null };

        const ifd0 = readIFD(dv.getUint32(base + 4, le), "IFD0");
        result.ifd0 = ifd0.entries;

        const pointer = (list, tag) => list.find(e => e.tag === tag && e.vals.length)?.vals[0];

        const exifPtr = pointer(result.ifd0, 0x8769);
        if (typeof exifPtr === "number") {
            result.exif = readIFD(exifPtr, "EXIF").entries;
            const interopPtr = pointer(result.exif, 0xA005);
            if (typeof interopPtr === "number") result.interop = readIFD(interopPtr, "Interop").entries;
        }

        const gpsPtr = pointer(result.ifd0, 0x8825);
        if (typeof gpsPtr === "number") result.gps = readIFD(gpsPtr, "GPS").entries;

        if (ifd0.next) {
            const ifd1 = readIFD(ifd0.next, "IFD1");
            result.ifd1 = ifd1.entries;

            const tOff = pointer(ifd1.entries, 0x0201);
            const tLen = pointer(ifd1.entries, 0x0202);
            if (typeof tOff === "number" && typeof tLen === "number" && tLen > 4) {
                const s = base + tOff;
                if (s + tLen <= limit && u8[s] === 0xFF && u8[s + 1] === 0xD8) {
                    result.thumb = u8.slice(s, s + tLen);
                }
            }

            // count extra pages for multi-page TIFF files
            let next = ifd1.next;
            let pages = 2;
            while (next && pages < 64) {
                const more = readIFD(next, "IFDn");
                if (!more.entries.length) break;
                pages++;
                next = more.next;
            }
            result.pages = pages;
        }

        const mk = result.exif.find(e => e.tag === 0x927C);
        if (mk && mk.valueOffset !== undefined) {
            result.makerNote = {
                size: mk.byteLength,
                signature: printablePrefix(u8, mk.valueOffset, 16)
            };
        }

        return result;
    }

    function gpsToDecimal(list) {
        const get = tag => list.find(e => e.tag === tag);
        const latRef = get(1), lat = get(2), lonRef = get(3), lon = get(4);
        if (!lat || !lon || lat.vals.length < 3 || lon.vals.length < 3) return null;

        const dec = v => rat(v[0]) + rat(v[1]) / 60 + rat(v[2]) / 3600;
        let la = dec(lat.vals);
        let lo = dec(lon.vals);
        const laRef = String(latRef?.vals[0] || "N").toUpperCase();
        const loRef = String(lonRef?.vals[0] || "E").toUpperCase();
        if (laRef === "S") la = -la;
        if (loRef === "W") lo = -lo;

        const dms = (v, ref) => `${trimNumber(rat(v[0]), 0)}° ${trimNumber(rat(v[1]), 0)}′ ${trimNumber(rat(v[2]), 2)}″ ${ref}`;

        const altE = get(6);
        const altRef = get(5);
        let alt = null;
        if (altE && altE.vals.length) {
            alt = rat(altE.vals[0]);
            if (altRef && altRef.vals[0] === 1) alt = -alt;
        }

        return {
            lat: la, lon: lo, alt,
            latDMS: dms(lat.vals, laRef),
            lonDMS: dms(lon.vals, loRef),
            valid: Math.abs(la) <= 90 && Math.abs(lo) <= 180 && !(la === 0 && lo === 0)
        };
    }

    function parseExifDate(text, offset) {
        const m = /^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(text || "");
        if (!m) return null;
        const [y, mo, d, h, mi, s] = m.slice(1).map(Number);
        if (y < 1800 || mo < 1 || mo > 12) return null;
        const naive = Date.UTC(y, mo - 1, d, h, mi, s);
        const om = /^([+-])(\d{2}):(\d{2})$/.exec(offset || "");
        if (om) {
            const sign = om[1] === "-" ? -1 : 1;
            return { ms: naive - sign * (Number(om[2]) * 60 + Number(om[3])) * 60000, naive, exactZone: true };
        }
        return { ms: new Date(y, mo - 1, d, h, mi, s).getTime(), naive, exactZone: false };
    }

    function applyTiff(ctx, tiff, label) {
        ctx.hasExif = true;
        ctx.exif = tiff;

        const groups = [
            [tiff.ifd0, IFD0_TAGS, "IFD0"],
            [tiff.exif, EXIF_TAGS, "EXIF"],
            [tiff.gps, GPS_TAGS, "GPS"],
            [tiff.interop, INTEROP_TAGS, "Interop"]
        ];

        const skipTags = new Set([0x8769, 0x8825, 0xA005, 0x927C, 0x0201, 0x0202, 0x0111, 0x0117, 0x0116, 0x011C,
            0x8773, 0x02BC, 0x83BB, 0x0214, 0x0211, 0x0212, 0xC4A5, 0x0129, 0x8649, 0xA20E, 0xA20F, 0xA210]);

        const times = {};
        let unknownCount = 0;

        for (const [list, dict, ifdName] of groups) {
            for (const e of list) {
                if (e.bad) continue;
                const src = `${ifdName === "GPS" || ifdName === "Interop" ? ifdName : (label || "EXIF")} ${hex4(e.tag)}`;

                // GPS reference / coordinate tags are combined below
                if (ifdName === "GPS" && e.tag >= 1 && e.tag <= 8) continue;
                if (!dict[e.tag] && skipTags.has(e.tag)) continue;

                const def = dict[e.tag];
                if (def) {
                    let value;
                    try { value = def[2] ? def[2](e) : defaultFmt(e); } catch { value = defaultFmt(e); }
                    if (value === "" || value === undefined) continue;

                    if (def[1] === "time" && (e.tag === 0x9003 || e.tag === 0x9004 || e.tag === 0x0132)) {
                        times[e.tag] = String(value);
                    }
                    if (e.tag === 0x9011 || e.tag === 0x9010 || e.tag === 0x9012) times[e.tag] = String(value);

                    if (e.tag === 0x0131 || e.tag === 0x013C) ctx.softwares.push(String(value));

                    row(ctx, def[1], def[0], value, src, { mono: e.tag === 0xA420 || e.tag === 0xA431 });
                } else if (ifdName !== "Interop" && unknownCount < 60 && !skipTags.has(e.tag)) {
                    const value = defaultFmt(e);
                    if (value) {
                        row(ctx, "unknown", `Tag ${hex4(e.tag)} (${ifdName})`, value, src);
                        unknownCount++;
                    }
                }
            }
        }

        // resolution row with unit
        const xr = tiff.ifd0.find(e => e.tag === 0x011A);
        const yr = tiff.ifd0.find(e => e.tag === 0x011B);
        const ru = tiff.ifd0.find(e => e.tag === 0x0128);
        if (xr && yr && xr.vals[0] && yr.vals[0]) {
            const unit = ru ? ({ 2: "dpi", 3: "dpcm" }[ru.vals[0]] || "") : "dpi";
            const sections = ctx.sections.image || [];
            ctx.sections.image = sections.filter(r => r.k !== "X Resolution" && r.k !== "Y Resolution" && r.k !== "Resolution Unit");
            row(ctx, "image", "Resolution", `${trimNumber(rat(xr.vals[0]), 0)} × ${trimNumber(rat(yr.vals[0]), 0)} ${unit}`.trim(), `${label || "EXIF"} 0x011A`);
        }

        // ISO with sensitivity/others kept via dictionary

        // GPS
        const gps = gpsToDecimal(tiff.gps);
        if (gps) {
            ctx.gps = gps;
            const gpsRows = [];
            gpsRows.push({ k: "Latitude", v: `${gps.lat.toFixed(6)}  (${gps.latDMS})`, src: "GPS 0x0002", mono: true });
            gpsRows.push({ k: "Longitude", v: `${gps.lon.toFixed(6)}  (${gps.lonDMS})`, src: "GPS 0x0004", mono: true });
            if (gps.alt !== null) gpsRows.push({ k: "Altitude", v: `${trimNumber(gps.alt, 1)} m`, src: "GPS 0x0006" });
            ctx.sections.gps = gpsRows.concat(ctx.sections.gps || []);

            const t = tiff.gps.find(e => e.tag === 7);
            const d = tiff.gps.find(e => e.tag === 0x1D);
            if (t && t.vals.length >= 3) {
                const pad = n => String(Math.floor(rat(n))).padStart(2, "0");
                const stamp = `${pad(t.vals[0])}:${pad(t.vals[1])}:${pad(t.vals[2])} UTC`;
                row(ctx, "gps", "GPS Time", stamp, "GPS 0x0007");
                addTime(ctx, "GPS Time", `${d ? d.vals[0] + " " : ""}${stamp}`, "EXIF GPS");
            }
        } else if (tiff.gps.length) {
            row(ctx, "gps", "GPS Block", "Present, but no usable coordinates", "GPS");
        }

        // Dates (collected for observations)
        const orig = times[0x9003];
        const dig = times[0x9004];
        const mod = times[0x0132];
        const subOrig = tiff.exif.find(e => e.tag === 0x9291)?.vals[0];
        const origOffset = times[0x9011] || "";

        ctx.exifTimes = {
            original: orig ? parseExifDate(orig, origOffset) : null,
            digitized: dig ? parseExifDate(dig, times[0x9012]) : null,
            modified: mod ? parseExifDate(mod, times[0x9010]) : null,
            originalText: orig, digitizedText: dig, modifiedText: mod
        };

        if (orig) addTime(ctx, "Captured (DateTimeOriginal)", orig + (subOrig ? `.${subOrig}` : "") + (origOffset ? ` ${origOffset}` : ""), "EXIF");
        if (dig) addTime(ctx, "Digitized", dig + (times[0x9012] ? ` ${times[0x9012]}` : ""), "EXIF");
        if (mod) addTime(ctx, "Last modified (EXIF)", mod + (times[0x9010] ? ` ${times[0x9010]}` : ""), "EXIF");

        // Maker note
        if (tiff.makerNote) {
            row(ctx, "device", "Maker Note", `Present (${fmtBytes(tiff.makerNote.size)}${tiff.makerNote.signature ? `, signature "${tiff.makerNote.signature}"` : ""})`, "EXIF 0x927C");
        }

        // Pixel dimensions from EXIF
        const pxX = tiff.exif.find(e => e.tag === 0xA002)?.vals[0];
        const pxY = tiff.exif.find(e => e.tag === 0xA003)?.vals[0];
        if (pxX && pxY) ctx.exifDim = { w: pxX, h: pxY };

        const orientation = tiff.ifd0.find(e => e.tag === 0x0112)?.vals[0];
        if (orientation) ctx.orientation = orientation;

        // Thumbnail
        if (tiff.thumb) {
            ctx.thumb = tiff.thumb;
            ctx.thumbDim = jpegSize(tiff.thumb);
            row(ctx, "thumb", "Thumbnail Size", fmtBytes(tiff.thumb.length), "EXIF IFD1");
            if (ctx.thumbDim) row(ctx, "thumb", "Thumbnail Dimensions", `${ctx.thumbDim.w} × ${ctx.thumbDim.h} px`, "EXIF IFD1");
        }

        // XMP packet inside TIFF files
        const xmpTag = tiff.ifd0.find(e => e.tag === 0x02BC);
        if (xmpTag && xmpTag.vals[0] instanceof Uint8Array) {
            parseXMP(ctx, utf8OrLatin1(xmpTag.vals[0]));
        }

        // IPTC inside TIFF files
        const iptcTag = tiff.ifd0.find(e => e.tag === 0x83BB);
        if (iptcTag && iptcTag.vals[0] instanceof Uint8Array) {
            parseIPTC(ctx, iptcTag.vals[0]);
        }
    }

    /* ---------- tiny JPEG size reader (used for thumbnails) ---------- */
    function jpegSize(u8) {
        let p = 2;
        while (p + 4 < u8.length) {
            if (u8[p] !== 0xFF) { p++; continue; }
            const m = u8[p + 1];
            if (m === 0xFF) { p++; continue; }
            if (m >= 0xC0 && m <= 0xCF && ![0xC4, 0xC8, 0xCC].includes(m)) {
                return { h: (u8[p + 5] << 8) | u8[p + 6], w: (u8[p + 7] << 8) | u8[p + 8] };
            }
            if (m === 0xD8 || (m >= 0xD0 && m <= 0xD7) || m === 0x01) { p += 2; continue; }
            p += 2 + ((u8[p + 2] << 8) | u8[p + 3]);
        }
        return null;
    }

    /* ---------- XMP ---------- */
    const RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";

    function parseXMP(ctx, text) {
        if (ctx.xmpParsed) return;
        const start = text.indexOf("<");
        if (start < 0) return;

        let doc;
        try {
            doc = new DOMParser().parseFromString(text.slice(start).replace(/<\?xpacket[^>]*\?>/g, ""), "application/xml");
        } catch {
            return;
        }
        if (doc.getElementsByTagName("parsererror").length) {
            row(ctx, "xmp", "XMP Packet", "Present but could not be parsed as XML", "XMP");
            return;
        }
        ctx.xmpParsed = true;

        const short = name => name.split(":").pop();
        const skipAttr = name => /^xmlns/.test(name) || /^rdf:/.test(name) || name === "x:xmptk";
        const out = [];

        const structText = el => {
            const parts = [];
            for (const a of Array.from(el.attributes)) {
                if (!skipAttr(a.name)) parts.push(`${short(a.name)}=${a.value}`);
            }
            for (const c of Array.from(el.children)) {
                if (c.localName === "Description" && c.namespaceURI === RDF_NS) {
                    parts.push(structText(c));
                } else if (c.children.length === 0 && c.textContent.trim()) {
                    parts.push(`${short(c.tagName)}=${c.textContent.trim()}`);
                } else if (c.children.length) {
                    parts.push(`${short(c.tagName)}=${containerText(c) || structText(c)}`);
                }
            }
            return parts.filter(Boolean).join(", ");
        };

        const containerText = el => {
            const cont = Array.from(el.children).find(c => c.namespaceURI === RDF_NS && ["Seq", "Bag", "Alt"].includes(c.localName));
            if (!cont) return "";
            return Array.from(cont.children).map(li => {
                const s = structText(li);
                return s || li.textContent.trim();
            }).filter(Boolean).join(" | ");
        };

        for (const desc of Array.from(doc.getElementsByTagNameNS(RDF_NS, "Description"))) {
            for (const a of Array.from(desc.attributes)) {
                if (!skipAttr(a.name) && a.value) out.push([a.name, a.value]);
            }
            for (const el of Array.from(desc.children)) {
                const name = el.tagName;
                const container = containerText(el);
                if (container) out.push([name, container]);
                else if (el.children.length === 0) {
                    const t = el.textContent.trim();
                    if (t) out.push([name, t]);
                } else {
                    const s = structText(el);
                    if (s) out.push([name, s]);
                }
            }
        }

        const seen = new Set();
        let count = 0;
        for (const [k, v] of out) {
            if (count >= 300) break;
            const key = `${k}=${v}`;
            if (seen.has(key)) continue;
            seen.add(key);
            ctx.xmp[k] = v;
            row(ctx, "xmp", k, v.length > 700 ? `${v.slice(0, 700)} …` : v, "XMP");
            count++;
        }

        // gather useful facts
        for (const k of ["xmp:CreatorTool", "tiff:Software"]) if (ctx.xmp[k]) ctx.softwares.push(ctx.xmp[k]);
        const hist = ctx.xmp["xmpMM:History"];
        if (hist) {
            const agents = Array.from(hist.matchAll(/softwareAgent=([^,|]+)/g)).map(m => m[1].trim());
            agents.forEach(a => ctx.softwares.push(a));
            ctx.xmpHistoryCount = hist.split(" | ").length;
        }

        const dateKeys = [["xmp:CreateDate", "Created (XMP)"], ["xmp:ModifyDate", "Modified (XMP)"],
            ["xmp:MetadataDate", "Metadata edited (XMP)"], ["photoshop:DateCreated", "Date created (Photoshop)"]];
        for (const [k, label] of dateKeys) if (ctx.xmp[k]) addTime(ctx, label, ctx.xmp[k], "XMP");
    }

    /* ---------- IPTC ---------- */
    const IPTC_FIELDS = {
        5: "Object Name / Title", 15: "Category", 20: "Supplemental Category", 25: "Keywords", 40: "Special Instructions",
        55: "Date Created", 60: "Time Created", 80: "By-line (Author)", 85: "By-line Title", 90: "City",
        92: "Sub-location", 95: "Province / State", 100: "Country Code", 101: "Country", 105: "Headline",
        110: "Credit", 115: "Source", 116: "Copyright Notice", 120: "Caption / Description", 122: "Caption Writer"
    };

    function parseIPTC(ctx, u8) {
        const keywords = [];
        let p = 0;
        let found = 0;
        while (p + 5 < u8.length) {
            if (u8[p] !== 0x1C) { p++; continue; }
            const record = u8[p + 1];
            const dataset = u8[p + 2];
            const size = (u8[p + 3] << 8) | u8[p + 4];
            const start = p + 5;
            if (start + size > u8.length) break;

            if (record === 2) {
                const value = clean(utf8OrLatin1(u8.subarray(start, start + size)));
                if (dataset === 25) keywords.push(value);
                else if (IPTC_FIELDS[dataset] && value) {
                    row(ctx, "iptc", IPTC_FIELDS[dataset], value, `IPTC 2:${dataset}`);
                    found++;
                }
            }
            p = start + size;
        }
        if (keywords.length) {
            row(ctx, "iptc", "Keywords", keywords.join(", "), "IPTC 2:25");
            found++;
        }
        const d = ctx.sections.iptc?.find(r => r.k === "Date Created");
        if (d) addTime(ctx, "Date created (IPTC)", d.v, "IPTC");
        return found;
    }

    /* ---------- ICC profile ---------- */
    function parseICC(ctx, u8) {
        if (u8.length < 132) return;
        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        if (readAscii(u8, 36, 4) !== "acsp") return;

        const cls = readAscii(u8, 12, 4);
        const classes = { scnr: "Input (scanner/camera)", mntr: "Display (monitor)", prtr: "Output (printer)", link: "Device link", spac: "Color space conversion", abst: "Abstract", nmcl: "Named color" };
        const space = readAscii(u8, 16, 4).trim();
        const pcs = readAscii(u8, 20, 4).trim();

        let description = "";
        const tagCount = Math.min(dv.getUint32(128), 200);
        for (let i = 0; i < tagCount; i++) {
            const p = 132 + i * 12;
            if (p + 12 > u8.length) break;
            if (readAscii(u8, p, 4) !== "desc") continue;
            const off = dv.getUint32(p + 4);
            const type = readAscii(u8, off, 4);
            if (type === "desc") {
                const len = dv.getUint32(off + 8);
                description = clean(readAscii(u8, off + 12, Math.min(len, 200)));
            } else if (type === "mluc") {
                const recLen = dv.getUint32(off + 20);
                const recOff = dv.getUint32(off + 24);
                if (recLen > 0 && recLen < 400) {
                    description = clean(new TextDecoder("utf-16be").decode(u8.subarray(off + recOff, off + recOff + recLen)));
                }
            }
            break;
        }

        row(ctx, "icc", "Profile Description", description || "(not named)", "ICC");
        row(ctx, "icc", "Color Space", space, "ICC");
        row(ctx, "icc", "Connection Space", pcs, "ICC");
        row(ctx, "icc", "Profile Class", classes[cls] || cls, "ICC");
        row(ctx, "icc", "Profile Version", `${u8[8]}.${u8[9] >> 4}.${u8[9] & 15}`, "ICC");
        row(ctx, "icc", "Profile Size", fmtBytes(dv.getUint32(0)), "ICC");
        const cmm = readAscii(u8, 4, 4).replace(/\0/g, "").trim();
        if (cmm) row(ctx, "icc", "Preferred CMM", cmm, "ICC");
        const platform = readAscii(u8, 40, 4).replace(/\0/g, "").trim();
        if (platform) row(ctx, "icc", "Primary Platform", { APPL: "Apple", MSFT: "Microsoft", SGI: "Silicon Graphics", SUNW: "Sun" }[platform] || platform, "ICC");
        const maker = readAscii(u8, 48, 4).replace(/\0/g, "").trim();
        if (maker) row(ctx, "icc", "Device Manufacturer", maker, "ICC");
        const y = dv.getUint16(24), mo = dv.getUint16(26), d = dv.getUint16(28);
        if (y > 1990 && y < 2100) row(ctx, "icc", "Profile Created", `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")}`, "ICC");
    }

    /* ---------- JPEG ---------- */
    const STD_LUMA = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
        14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
        49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99];
    const ZIGZAG = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
        35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63];

    function estimateQuality(table) {
        if (table.length !== 64) return null;
        let best = { q: 0, err: Infinity };
        for (let q = 1; q <= 100; q++) {
            const scale = q < 50 ? 5000 / q : 200 - 2 * q;
            let err = 0;
            for (let k = 0; k < 64; k++) {
                const std = STD_LUMA[ZIGZAG[k]];
                const cand = Math.min(255, Math.max(1, Math.floor((std * scale + 50) / 100)));
                err += Math.abs(cand - table[k]);
            }
            if (err < best.err) best = { q, err };
        }
        return { quality: best.q, error: best.err, standard: best.err <= 64 * 0.35 };
    }

    const JPEG_SOF = {
        0xC0: "Baseline DCT", 0xC1: "Extended sequential DCT", 0xC2: "Progressive DCT", 0xC3: "Lossless",
        0xC5: "Differential sequential", 0xC6: "Differential progressive", 0xC7: "Differential lossless",
        0xC9: "Arithmetic sequential", 0xCA: "Arithmetic progressive", 0xCB: "Arithmetic lossless"
    };

    function markerName(m) {
        if (m === 0xD8) return "SOI";
        if (m === 0xD9) return "EOI";
        if (m >= 0xE0 && m <= 0xEF) return `APP${m - 0xE0}`;
        if (m === 0xFE) return "COM";
        if (m === 0xDB) return "DQT";
        if (m === 0xC4) return "DHT";
        if (m === 0xDA) return "SOS";
        if (m === 0xDD) return "DRI";
        if (JPEG_SOF[m]) return `SOF${m - 0xC0}`;
        return `0xFF${m.toString(16).toUpperCase()}`;
    }

    function parseJPEG(ctx) {
        const u8 = ctx.u8;
        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        let p = 2;
        let eoi = -1;
        let scans = 0;
        const quantTables = [];
        const iccChunks = [];
        let exifDone = false;
        let appCount = 0;
        let sofInfo = null;
        let restart = 0;

        addSegment(ctx, 0, 2, "SOI", "Start of image");

        while (p + 1 < u8.length) {
            if (u8[p] !== 0xFF) {
                const next = u8.indexOf(0xFF, p);
                if (next < 0) break;
                p = next;
                continue;
            }
            const m = u8[p + 1];
            if (m === 0xFF) { p++; continue; }
            if (m === 0x00 || (m >= 0xD0 && m <= 0xD7) || m === 0x01) { p += 2; continue; }
            if (m === 0xD9) { eoi = p; addSegment(ctx, p, 2, "EOI", "End of image"); break; }
            if (m === 0xD8) { p += 2; continue; }

            if (p + 4 > u8.length) break;
            const len = dv.getUint16(p + 2);
            const dataStart = p + 4;
            const dataEnd = p + 2 + len;
            if (len < 2 || dataEnd > u8.length) {
                ctx.truncated = true;
                addSegment(ctx, p, u8.length - p, markerName(m), "Segment runs past end of file");
                break;
            }

            let detail = "";

            if (m >= 0xE0 && m <= 0xEF) {
                appCount++;
                const id = printablePrefix(u8, dataStart, 32);
                detail = id;

                if (m === 0xE0 && startsWith(u8, dataStart, "JFIF\0")) {
                    const units = u8[dataStart + 7];
                    const xd = dv.getUint16(dataStart + 8);
                    const yd = dv.getUint16(dataStart + 10);
                    row(ctx, "image", "JFIF Version", `${u8[dataStart + 5]}.${String(u8[dataStart + 6]).padStart(2, "0")}`, "JPEG APP0");
                    row(ctx, "image", "JFIF Density", units === 1 ? `${xd} × ${yd} dpi` : units === 2 ? `${xd} × ${yd} dpcm` : `${xd}:${yd} (aspect ratio only)`, "JPEG APP0");
                    detail = "JFIF";
                } else if (m === 0xE1 && startsWith(u8, dataStart, "Exif\0\0")) {
                    detail = "EXIF";
                    if (!exifDone) {
                        exifDone = true;
                        const tiff = parseTiff(u8, dataStart + 6, dataEnd);
                        if (tiff) applyTiff(ctx, tiff, "EXIF");
                        else row(ctx, "unknown", "EXIF Block", "Present but could not be parsed (corrupt or non-standard)", "JPEG APP1");
                    }
                } else if (m === 0xE1 && startsWith(u8, dataStart, "http://ns.adobe.com/xap/1.0/\0")) {
                    detail = "XMP";
                    ctx.hasXmp = true;
                    parseXMP(ctx, utf8OrLatin1(u8.subarray(dataStart + 29, dataEnd)));
                } else if (m === 0xE1 && startsWith(u8, dataStart, "http://ns.adobe.com/xmp/extension/")) {
                    detail = "Extended XMP";
                    row(ctx, "xmp", "Extended XMP", "Additional XMP packet segments present", "JPEG APP1");
                } else if (m === 0xE2 && startsWith(u8, dataStart, "ICC_PROFILE\0")) {
                    detail = "ICC profile";
                    iccChunks.push({ seq: u8[dataStart + 12], data: u8.subarray(dataStart + 14, dataEnd) });
                } else if (m === 0xE2 && startsWith(u8, dataStart, "MPF\0")) {
                    detail = "Multi-Picture Format";
                    ctx.hasMPF = true;
                    row(ctx, "image", "Multi-Picture Format", "Present (file may contain additional embedded images)", "JPEG APP2");
                } else if (m === 0xED && startsWith(u8, dataStart, "Photoshop 3.0\0")) {
                    detail = "Photoshop resources";
                    ctx.hasPhotoshopIRB = true;
                    let q = dataStart + 14;
                    while (q + 12 < dataEnd && startsWith(u8, q, "8BIM")) {
                        const id = dv.getUint16(q + 4);
                        const nameLen = u8[q + 6];
                        let o = q + 7 + nameLen;
                        if ((nameLen + 1) % 2) o++;
                        const size = dv.getUint32(o);
                        o += 4;
                        if (o + size > dataEnd) break;
                        if (id === 0x0404) parseIPTC(ctx, u8.subarray(o, o + size));
                        q = o + size + (size % 2);
                    }
                } else if (m === 0xEE && startsWith(u8, dataStart, "Adobe")) {
                    detail = "Adobe";
                    row(ctx, "image", "Adobe Transform", { 0: "Unknown (RGB or CMYK)", 1: "YCbCr", 2: "YCCK" }[u8[dataStart + 11]] ?? String(u8[dataStart + 11]), "JPEG APP14");
                } else if (m === 0xEB && (startsWith(u8, dataStart, "JP") || readAscii(u8, dataStart, 64).includes("c2pa"))) {
                    detail = "JUMBF / C2PA";
                    ctx.c2pa = true;
                }
            } else if (m === 0xFE) {
                const comment = clean(utf8OrLatin1(u8.subarray(dataStart, dataEnd)));
                detail = comment.slice(0, 40);
                if (comment) row(ctx, "author", "JPEG Comment", comment.length > 600 ? `${comment.slice(0, 600)} …` : comment, "JPEG COM");
            } else if (m === 0xDB) {
                let q = dataStart;
                while (q < dataEnd) {
                    const pq = u8[q] >> 4;
                    const tq = u8[q] & 15;
                    q++;
                    const n = 64 * (pq ? 2 : 1);
                    if (q + n > dataEnd) break;
                    const table = [];
                    for (let i = 0; i < 64; i++) table.push(pq ? dv.getUint16(q + i * 2) : u8[q + i]);
                    quantTables.push({ id: tq, precision: pq ? 16 : 8, table });
                    q += n;
                }
                detail = `${quantTables.length} table(s)`;
            } else if (m === 0xDD) {
                restart = dv.getUint16(dataStart);
                detail = `Restart interval ${restart}`;
            } else if (JPEG_SOF[m]) {
                const precision = u8[dataStart];
                const h = dv.getUint16(dataStart + 1);
                const w = dv.getUint16(dataStart + 3);
                const comps = u8[dataStart + 5];
                const sampling = [];
                for (let i = 0; i < comps; i++) sampling.push(u8[dataStart + 7 + i * 3]);
                sofInfo = { precision, h, w, comps, sampling, type: JPEG_SOF[m], marker: m };
                ctx.dim = { w, h };
                detail = `${w} × ${h}, ${JPEG_SOF[m]}`;
            }

            addSegment(ctx, p, len + 2, markerName(m), detail);

            if (m === 0xDA) {
                scans++;
                let q = dataEnd;
                // scan entropy-coded data until the next real marker
                for (;;) {
                    q = u8.indexOf(0xFF, q);
                    if (q < 0 || q + 1 >= u8.length) { q = u8.length; break; }
                    const n = u8[q + 1];
                    if (n === 0x00 || (n >= 0xD0 && n <= 0xD7)) { q += 2; continue; }
                    if (n === 0xFF) { q++; continue; }
                    break;
                }
                p = q;
                continue;
            }

            p = dataEnd;
        }

        // Image structure
        if (sofInfo) {
            row(ctx, "image", "Dimensions", `${sofInfo.w} × ${sofInfo.h} px`, "JPEG SOF");
            row(ctx, "image", "Megapixels", mpText(sofInfo.w, sofInfo.h), "JPEG SOF");
            row(ctx, "image", "Compression", sofInfo.type + (scans > 1 && sofInfo.marker === 0xC2 ? ` (${scans} scans)` : ""), "JPEG SOF");
            row(ctx, "image", "Bit Depth", `${sofInfo.precision} bits per channel`, "JPEG SOF");
            row(ctx, "image", "Color Components", `${sofInfo.comps} (${sofInfo.comps === 1 ? "Grayscale" : sofInfo.comps === 3 ? "YCbCr / RGB" : sofInfo.comps === 4 ? "CMYK" : "Other"})`, "JPEG SOF");
            if (sofInfo.comps === 3) {
                const s = sofInfo.sampling[0];
                const hv = `${s >> 4}x${s & 15}`;
                row(ctx, "image", "Chroma Subsampling", { "1x1": "4:4:4 (none)", "2x1": "4:2:2", "2x2": "4:2:0", "1x2": "4:4:0", "4x1": "4:1:1" }[hv] || `Custom (${hv})`, "JPEG SOF");
            }
        }
        if (quantTables.length) {
            const luma = quantTables.find(t => t.id === 0 && t.precision === 8) || quantTables[0];
            const est = luma.precision === 8 ? estimateQuality(luma.table) : null;
            if (est) {
                row(ctx, "image", "Estimated JPEG Quality", est.standard ? `≈ ${est.quality} (standard IJG tables)` : `Custom quantization tables (closest standard ≈ ${est.quality})`, "JPEG DQT");
                ctx.jpegQuality = est;
            }
            row(ctx, "image", "Quantization Tables", `${quantTables.length} (${quantTables.map(t => `#${t.id}`).join(", ")})`, "JPEG DQT");
        }
        if (restart) row(ctx, "image", "Restart Interval", `${restart} MCU`, "JPEG DRI");

        if (iccChunks.length) {
            iccChunks.sort((a, b) => a.seq - b.seq);
            const total = iccChunks.reduce((n, c) => n + c.data.length, 0);
            const profile = new Uint8Array(total);
            let o = 0;
            for (const c of iccChunks) { profile.set(c.data, o); o += c.data.length; }
            parseICC(ctx, profile);
        }

        if (eoi < 0) {
            ctx.truncated = true;
            ctx.notes.push("JPEG end-of-image marker (EOI) not found");
        } else if (eoi + 2 < u8.length) {
            ctx.trailing = { offset: eoi + 2, length: u8.length - (eoi + 2) };
        }
    }

    /* ---------- PNG ---------- */
    const PNG_COLOR = { 0: "Grayscale", 2: "RGB (Truecolor)", 3: "Indexed (palette)", 4: "Grayscale + Alpha", 6: "RGBA (Truecolor + Alpha)" };

    async function parsePNG(ctx) {
        const u8 = ctx.u8;
        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        let p = 8;
        let sawIEND = false;
        const inventory = new Map();
        let idatTotal = 0, idatCount = 0, idatStart = 0;
        let listed = 0;

        const pushText = (key, value, via) => {
            ctx.textChunks.push({ key, value });
            const shown = value.length > 1500 ? `${value.slice(0, 1500)} …` : value;
            row(ctx, "text", key, shown, `PNG ${via}`);
        };

        while (p + 12 <= u8.length) {
            const len = dv.getUint32(p);
            const type = readAscii(u8, p + 4, 4);
            const dataStart = p + 8;
            const dataEnd = dataStart + len;
            if (dataEnd + 4 > u8.length) {
                ctx.truncated = true;
                ctx.notes.push(`Chunk ${type} extends past end of file`);
                break;
            }

            inventory.set(type, (inventory.get(type) || 0) + 1);

            const crcStored = dv.getUint32(dataEnd);
            if (crc32(u8, p + 4, dataEnd) !== crcStored) {
                ctx.crcErrors++;
                (ctx.badCrc ||= []).push(type);
            }

            if (type === "IDAT") {
                if (!idatCount) idatStart = p;
                idatCount++;
                idatTotal += len;
            } else {
                if (idatCount && listed < 120) {
                    addSegment(ctx, idatStart, idatTotal + idatCount * 12, "IDAT", `${idatCount} chunk(s), compressed pixel data`);
                    listed++;
                    idatCount = 0; idatTotal = 0;
                }
                if (listed < 120) { addSegment(ctx, p, len + 12, type, ""); listed++; }
            }

            switch (type) {
                case "IHDR": {
                    const w = dv.getUint32(dataStart), h = dv.getUint32(dataStart + 4);
                    ctx.dim = { w, h };
                    row(ctx, "image", "Dimensions", `${w} × ${h} px`, "PNG IHDR");
                    row(ctx, "image", "Megapixels", mpText(w, h), "PNG IHDR");
                    row(ctx, "image", "Bit Depth", `${u8[dataStart + 8]} bits per channel`, "PNG IHDR");
                    row(ctx, "image", "Color Type", PNG_COLOR[u8[dataStart + 9]] || String(u8[dataStart + 9]), "PNG IHDR");
                    row(ctx, "image", "Interlace", u8[dataStart + 12] ? "Adam7 interlaced" : "None", "PNG IHDR");
                    break;
                }
                case "pHYs": {
                    const x = dv.getUint32(dataStart), y = dv.getUint32(dataStart + 4);
                    if (u8[dataStart + 8] === 1) row(ctx, "image", "Resolution", `${trimNumber(x * 0.0254, 0)} × ${trimNumber(y * 0.0254, 0)} dpi`, "PNG pHYs");
                    else row(ctx, "image", "Pixel Aspect", `${x}:${y}`, "PNG pHYs");
                    break;
                }
                case "tIME": {
                    const stamp = `${dv.getUint16(dataStart)}-${String(u8[dataStart + 2]).padStart(2, "0")}-${String(u8[dataStart + 3]).padStart(2, "0")} ${String(u8[dataStart + 4]).padStart(2, "0")}:${String(u8[dataStart + 5]).padStart(2, "0")}:${String(u8[dataStart + 6]).padStart(2, "0")} UTC`;
                    addTime(ctx, "Last modified (PNG tIME)", stamp, "PNG tIME");
                    break;
                }
                case "gAMA": row(ctx, "image", "Gamma", trimNumber(dv.getUint32(dataStart) / 100000, 5), "PNG gAMA"); break;
                case "sRGB": row(ctx, "icc", "sRGB Rendering Intent", ["Perceptual", "Relative colorimetric", "Saturation", "Absolute colorimetric"][u8[dataStart]] ?? String(u8[dataStart]), "PNG sRGB"); break;
                case "PLTE": row(ctx, "image", "Palette Entries", String(len / 3), "PNG PLTE"); break;
                case "acTL": {
                    row(ctx, "image", "Animation", `APNG, ${dv.getUint32(dataStart)} frames, ${dv.getUint32(dataStart + 4) || "infinite"} loop(s)`, "PNG acTL");
                    break;
                }
                case "tEXt": {
                    const z = u8.indexOf(0, dataStart);
                    if (z > dataStart && z < dataEnd) {
                        pushText(clean(latin1(u8.subarray(dataStart, z))), clean(latin1(u8.subarray(z + 1, dataEnd))), "tEXt");
                    }
                    break;
                }
                case "zTXt": {
                    const z = u8.indexOf(0, dataStart);
                    if (z > dataStart && z < dataEnd) {
                        const key = clean(latin1(u8.subarray(dataStart, z)));
                        const body = await inflate(u8.subarray(z + 2, dataEnd));
                        pushText(key, body ? clean(latin1(body)) : "(compressed, could not be decompressed here)", "zTXt");
                    }
                    break;
                }
                case "iTXt": {
                    const z = u8.indexOf(0, dataStart);
                    if (z > dataStart && z + 3 < dataEnd) {
                        const key = clean(utf8OrLatin1(u8.subarray(dataStart, z)));
                        const compressed = u8[z + 1] === 1;
                        const langEnd = u8.indexOf(0, z + 3);
                        const transEnd = langEnd >= 0 ? u8.indexOf(0, langEnd + 1) : -1;
                        if (langEnd >= 0 && transEnd >= 0 && transEnd < dataEnd) {
                            let body = u8.subarray(transEnd + 1, dataEnd);
                            if (compressed) body = await inflate(body);
                            if (body) {
                                const text = utf8OrLatin1(body);
                                if (key === "XML:com.adobe.xmp") { ctx.hasXmp = true; parseXMP(ctx, text); }
                                else pushText(key, clean(text), "iTXt");
                            }
                        }
                    }
                    break;
                }
                case "eXIf": {
                    const tiff = parseTiff(u8, dataStart, dataEnd);
                    if (tiff) applyTiff(ctx, tiff, "EXIF");
                    break;
                }
                case "iCCP": {
                    const z = u8.indexOf(0, dataStart);
                    if (z > dataStart && z < dataEnd) {
                        const name = clean(latin1(u8.subarray(dataStart, z)));
                        const profile = await inflate(u8.subarray(z + 2, dataEnd), 2 * 1024 * 1024);
                        if (profile) parseICC(ctx, profile);
                        if (!ctx.sections.icc?.length) row(ctx, "icc", "Profile Name", name, "PNG iCCP");
                    }
                    break;
                }
                case "caBX": ctx.c2pa = true; break;
                default: break;
            }

            p = dataEnd + 4;
            if (type === "IEND") { sawIEND = true; break; }
        }

        if (idatCount && listed < 120) addSegment(ctx, idatStart, idatTotal + idatCount * 12, "IDAT", `${idatCount} chunk(s), compressed pixel data`);

        if (inventory.size) {
            row(ctx, "image", "Chunks Present", Array.from(inventory, ([k, v]) => (v > 1 ? `${k}×${v}` : k)).join(", "), "PNG");
        }
        if (!sawIEND) { ctx.truncated = true; ctx.notes.push("PNG IEND chunk not found"); }
        else if (p < u8.length) ctx.trailing = { offset: p, length: u8.length - p };

        // Text chunk heuristics for AI generation tools
        const hay = ctx.textChunks.map(t => `${t.key} ${t.value}`).join("\n");
        if (/stable diffusion|midjourney|dall[-· ]?e|comfyui|novelai|invokeai|firefly|negative prompt|sampler:|\bcfg scale\b/i.test(hay) ||
            ctx.textChunks.some(t => ["parameters", "prompt", "workflow", "Dream"].includes(t.key))) {
            ctx.aiHints = true;
        }
        ctx.textChunks.forEach(t => { if (/^software$/i.test(t.key)) ctx.softwares.push(t.value); });
        ctx.textChunks.forEach(t => {
            if (/^(creation time|date)$/i.test(t.key)) addTime(ctx, `${t.key} (PNG text)`, t.value, "PNG text");
        });
    }

    /* ---------- GIF ---------- */
    function parseGIF(ctx) {
        const u8 = ctx.u8;
        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        if (u8.length < 13) return;

        const w = dv.getUint16(6, true), h = dv.getUint16(8, true);
        const packed = u8[10];
        const gct = (packed & 0x80) !== 0;
        const gctSize = gct ? 2 << (packed & 7) : 0;
        ctx.dim = { w, h };

        row(ctx, "image", "GIF Version", readAscii(u8, 0, 6), "GIF header");
        row(ctx, "image", "Dimensions", `${w} × ${h} px`, "GIF screen");
        row(ctx, "image", "Megapixels", mpText(w, h), "GIF screen");
        row(ctx, "image", "Global Color Table", gct ? `${gctSize} colors` : "None", "GIF screen");
        row(ctx, "image", "Background Color Index", String(u8[11]), "GIF screen");
        addSegment(ctx, 0, 13 + gctSize * 3, "Header", "Signature, logical screen descriptor and global color table");

        let p = 13 + gctSize * 3;
        let frames = 0, delay = 0, loops = null, trailer = -1;
        const comments = [];

        const skipSub = pos => {
            while (pos < u8.length && u8[pos] !== 0) pos += u8[pos] + 1;
            return pos + 1;
        };

        while (p < u8.length) {
            const b = u8[p];
            if (b === 0x3B) { trailer = p; addSegment(ctx, p, 1, "Trailer", "End of GIF"); break; }
            if (b === 0x21) {
                const label = u8[p + 1];
                const start = p;
                if (label === 0xF9) {
                    delay += dv.getUint16(p + 4, true);
                    p = skipSub(p + 2);
                } else if (label === 0xFE) {
                    let q = p + 2;
                    let text = "";
                    while (q < u8.length && u8[q] !== 0) { text += latin1(u8.subarray(q + 1, q + 1 + u8[q])); q += u8[q] + 1; }
                    if (clean(text)) comments.push(clean(text));
                    p = q + 1;
                } else if (label === 0xFF) {
                    const id = readAscii(u8, p + 3, 11);
                    if (id.startsWith("NETSCAPE2.0") && u8[p + 14] === 3) loops = dv.getUint16(p + 16, true);
                    if (id.startsWith("XMP DataXMP")) {
                        ctx.hasXmp = true;
                        const text = latin1(u8.subarray(p + 14, Math.min(u8.length, skipSub(p + 14))));
                        parseXMP(ctx, text.replace(/\u0001[\s\S]{0,260}$/, ""));
                    }
                    p = skipSub(p + 2 + u8[p + 2] + 1);
                } else {
                    p = skipSub(p + 2);
                }
                if (ctx.structure.length < 60) addSegment(ctx, start, p - start, "Extension", `0x${label.toString(16).toUpperCase()}`);
                continue;
            }
            if (b === 0x2C) {
                frames++;
                const start = p;
                const lp = u8[p + 9];
                const lct = (lp & 0x80) ? 3 * (2 << (lp & 7)) : 0;
                p = skipSub(p + 10 + lct + 1);
                if (ctx.structure.length < 60) addSegment(ctx, start, p - start, "Image", `Frame ${frames}`);
                continue;
            }
            // unknown byte: stop parsing
            ctx.notes.push(`Unexpected GIF block 0x${b.toString(16)} at offset ${p}`);
            break;
        }

        row(ctx, "image", "Frames", String(frames), "GIF");
        if (frames > 1) {
            row(ctx, "image", "Animation", `${trimNumber(delay / 100, 2)} s total, ${loops === null ? "plays once" : loops === 0 ? "loops forever" : `${loops} loop(s)`}`, "GIF");
        }
        comments.forEach(c => row(ctx, "author", "GIF Comment", c, "GIF extension"));

        if (trailer < 0) { ctx.truncated = true; ctx.notes.push("GIF trailer (0x3B) not found"); }
        else if (trailer + 1 < u8.length) ctx.trailing = { offset: trailer + 1, length: u8.length - trailer - 1 };
    }

    /* ---------- WebP ---------- */
    function parseWebP(ctx) {
        const u8 = ctx.u8;
        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        const riffSize = dv.getUint32(4, true);
        let p = 12;
        let frames = 0;
        const chunks = [];

        addSegment(ctx, 0, 12, "RIFF", "RIFF / WEBP container header");

        while (p + 8 <= u8.length) {
            const type = readAscii(u8, p, 4);
            const size = dv.getUint32(p + 4, true);
            const ds = p + 8;
            if (ds + size > u8.length) {
                ctx.truncated = true;
                ctx.notes.push(`WebP chunk ${type} extends past end of file`);
                break;
            }
            chunks.push(type);
            if (ctx.structure.length < 80) addSegment(ctx, p, size + 8 + (size % 2), type, "");

            if (type === "VP8X") {
                const flags = u8[ds];
                const w = 1 + (u8[ds + 4] | (u8[ds + 5] << 8) | (u8[ds + 6] << 16));
                const h = 1 + (u8[ds + 7] | (u8[ds + 8] << 8) | (u8[ds + 9] << 16));
                ctx.dim = { w, h };
                row(ctx, "image", "Dimensions", `${w} × ${h} px`, "WebP VP8X");
                row(ctx, "image", "Megapixels", mpText(w, h), "WebP VP8X");
                row(ctx, "image", "Features", [flags & 0x10 ? "Alpha" : "", flags & 0x02 ? "Animation" : "", flags & 0x20 ? "ICC profile" : "", flags & 0x08 ? "EXIF" : "", flags & 0x04 ? "XMP" : ""].filter(Boolean).join(", ") || "None", "WebP VP8X");
            } else if (type === "VP8 " && !ctx.dim && size > 10) {
                ctx.dim = { w: dv.getUint16(ds + 6, true) & 0x3FFF, h: dv.getUint16(ds + 8, true) & 0x3FFF };
                row(ctx, "image", "Dimensions", `${ctx.dim.w} × ${ctx.dim.h} px`, "WebP VP8");
                row(ctx, "image", "Compression", "Lossy (VP8)", "WebP");
            } else if (type === "VP8L" && !ctx.dim && size > 5) {
                const bits = dv.getUint32(ds + 1, true);
                ctx.dim = { w: (bits & 0x3FFF) + 1, h: ((bits >> 14) & 0x3FFF) + 1 };
                row(ctx, "image", "Dimensions", `${ctx.dim.w} × ${ctx.dim.h} px`, "WebP VP8L");
                row(ctx, "image", "Compression", "Lossless (VP8L)", "WebP");
            } else if (type === "EXIF") {
                let s = ds;
                if (startsWith(u8, ds, "Exif\0\0")) s += 6;
                const tiff = parseTiff(u8, s, ds + size);
                if (tiff) applyTiff(ctx, tiff, "EXIF");
            } else if (type === "XMP ") {
                ctx.hasXmp = true;
                parseXMP(ctx, utf8OrLatin1(u8.subarray(ds, ds + size)));
            } else if (type === "ICCP") {
                parseICC(ctx, u8.subarray(ds, ds + size));
            } else if (type === "ANIM") {
                row(ctx, "image", "Animation Loops", dv.getUint16(ds + 4, true) === 0 ? "Infinite" : String(dv.getUint16(ds + 4, true)), "WebP ANIM");
            } else if (type === "ANMF") {
                frames++;
            } else if (type === "C2PA") {
                ctx.c2pa = true;
            }
            p = ds + size + (size % 2);
        }

        if (frames) row(ctx, "image", "Frames", String(frames), "WebP ANMF");
        row(ctx, "image", "RIFF Chunks", Array.from(new Set(chunks)).map(t => t.trim()).join(", "), "WebP");

        const declaredEnd = riffSize + 8;
        if (declaredEnd < u8.length) ctx.trailing = { offset: declaredEnd, length: u8.length - declaredEnd };
        else if (declaredEnd > u8.length) { ctx.truncated = true; ctx.notes.push("RIFF size is larger than the file (truncated)"); }
    }

    /* ---------- BMP ---------- */
    function parseBMP(ctx) {
        const u8 = ctx.u8;
        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        const dib = dv.getUint32(14, true);
        const declared = dv.getUint32(2, true);

        row(ctx, "image", "BMP Header Size", `${dib} bytes (${{ 12: "OS/2 core", 40: "Windows BITMAPINFOHEADER", 108: "BITMAPV4HEADER", 124: "BITMAPV5HEADER" }[dib] || "variant"})`, "BMP");
        row(ctx, "image", "Pixel Data Offset", String(dv.getUint32(10, true)), "BMP");

        if (dib >= 40) {
            const w = dv.getInt32(18, true), h = dv.getInt32(22, true);
            ctx.dim = { w, h: Math.abs(h) };
            row(ctx, "image", "Dimensions", `${w} × ${Math.abs(h)} px`, "BMP");
            row(ctx, "image", "Megapixels", mpText(w, Math.abs(h)), "BMP");
            row(ctx, "image", "Row Order", h < 0 ? "Top-down" : "Bottom-up", "BMP");
            row(ctx, "image", "Bit Depth", `${dv.getUint16(28, true)} bits per pixel`, "BMP");
            row(ctx, "image", "Compression", { 0: "None (BI_RGB)", 1: "RLE 8-bit", 2: "RLE 4-bit", 3: "Bitfields", 4: "JPEG", 5: "PNG" }[dv.getUint32(30, true)] ?? String(dv.getUint32(30, true)), "BMP");
            const xp = dv.getInt32(38, true), yp = dv.getInt32(42, true);
            if (xp > 0 && yp > 0) row(ctx, "image", "Resolution", `${trimNumber(xp * 0.0254, 0)} × ${trimNumber(yp * 0.0254, 0)} dpi`, "BMP");
            const colors = dv.getUint32(46, true);
            if (colors) row(ctx, "image", "Palette Colors", String(colors), "BMP");
        } else {
            ctx.dim = { w: dv.getUint16(18, true), h: dv.getUint16(20, true) };
            row(ctx, "image", "Dimensions", `${ctx.dim.w} × ${ctx.dim.h} px`, "BMP");
            row(ctx, "image", "Bit Depth", `${dv.getUint16(24, true)} bits per pixel`, "BMP");
        }

        row(ctx, "image", "Declared File Size", `${declared} bytes`, "BMP");
        if (declared && declared < u8.length) ctx.trailing = { offset: declared, length: u8.length - declared };
        else if (declared > u8.length) { ctx.truncated = true; ctx.notes.push("BMP header declares a larger file than present"); }
        addSegment(ctx, 0, 14 + dib, "Headers", "File header and DIB header");
    }

    /* ---------- TIFF file ---------- */
    function parseTIFFFile(ctx) {
        const tiff = parseTiff(ctx.u8, 0, ctx.u8.length);
        if (!tiff) { ctx.notes.push("TIFF structure could not be parsed"); return; }
        applyTiff(ctx, tiff, "TIFF");

        const w = tiff.ifd0.find(e => e.tag === 0x0100)?.vals[0];
        const h = tiff.ifd0.find(e => e.tag === 0x0101)?.vals[0];
        if (w && h) {
            ctx.dim = { w, h };
            row(ctx, "image", "Dimensions", `${w} × ${h} px`, "TIFF IFD0");
            row(ctx, "image", "Megapixels", mpText(w, h), "TIFF IFD0");
        }
        row(ctx, "image", "Byte Order", tiff.le ? "Little-endian (Intel)" : "Big-endian (Motorola)", "TIFF");
        if (tiff.pages > 1) row(ctx, "image", "Pages / IFDs", String(tiff.pages), "TIFF");

        // ICC profile tag
        const icc = tiff.ifd0.find(e => e.tag === 0x8773);
        if (icc && icc.vals[0] instanceof Uint8Array) parseICC(ctx, icc.vals[0]);
    }

    /* ---------- HEIC / AVIF (container info + best-effort EXIF) ---------- */
    function parseHEIF(ctx) {
        const u8 = ctx.u8;
        const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        const size = dv.getUint32(0);
        const major = readAscii(u8, 8, 4);
        const brands = [];
        for (let i = 16; i + 4 <= Math.min(size, 128); i += 4) brands.push(readAscii(u8, i, 4));

        row(ctx, "image", "Major Brand", major, "ftyp");
        if (brands.length) row(ctx, "image", "Compatible Brands", brands.join(", "), "ftyp");
        addSegment(ctx, 0, size, "ftyp", major);

        // list top-level boxes
        let p = 0;
        while (p + 8 <= u8.length && ctx.structure.length < 20) {
            let boxSize = dv.getUint32(p);
            const type = readAscii(u8, p + 4, 4);
            if (boxSize === 1 && p + 16 <= u8.length) boxSize = Number(dv.getBigUint64(p + 8));
            if (boxSize === 0) boxSize = u8.length - p;
            if (boxSize < 8) break;
            if (type !== "ftyp") addSegment(ctx, p, boxSize, type, "");
            p += boxSize;
        }

        // best-effort: largest 'ispe' property is usually the primary image
        const scanEnd = Math.min(u8.length, 4 * 1024 * 1024);
        let best = null;
        for (let i = 0; i + 20 < scanEnd; i++) {
            if (u8[i] === 0x69 && u8[i + 1] === 0x73 && u8[i + 2] === 0x70 && u8[i + 3] === 0x65) {
                const w = dv.getUint32(i + 8), h = dv.getUint32(i + 12);
                if (w > 0 && h > 0 && w < 100000 && h < 100000 && (!best || w * h > best.w * best.h)) best = { w, h };
            }
        }
        if (best) {
            ctx.dim = best;
            row(ctx, "image", "Dimensions", `${best.w} × ${best.h} px`, "HEIF ispe (best effort)");
            row(ctx, "image", "Megapixels", mpText(best.w, best.h), "HEIF ispe");
        }

        // best-effort EXIF: "Exif\0\0" + TIFF header, or 4-byte offset followed by TIFF header
        for (let i = 4; i + 12 < scanEnd; i++) {
            const isII = u8[i] === 0x49 && u8[i + 1] === 0x49 && u8[i + 2] === 0x2A && u8[i + 3] === 0;
            const isMM = u8[i] === 0x4D && u8[i + 1] === 0x4D && u8[i + 2] === 0 && u8[i + 3] === 0x2A;
            if (!(isII || isMM)) continue;
            if (u8[i - 1] === 0 && u8[i - 2] === 0 && u8[i - 3] === 0 && u8[i - 4] === 0 || startsWith(u8, i - 6, "Exif\0\0")) {
                const tiff = parseTiff(u8, i, Math.min(u8.length, i + 256 * 1024));
                if (tiff && (tiff.ifd0.length || tiff.exif.length)) {
                    applyTiff(ctx, tiff, "EXIF");
                    ctx.notes.push("EXIF located by signature scan (HEIF container)");
                    break;
                }
            }
        }

        if (readAscii(u8, 0, Math.min(u8.length, 1024 * 1024)).includes("c2pa")) ctx.c2pa = true;
    }

    /* ---------- forensic observations ---------- */
    const EDITORS = /photoshop|lightroom|gimp|snapseed|paint\.net|pixelmator|affinity|capture one|canva|picsart|facetune|photoscape|darktable|rawtherapee|luminar|photopea|fotor|vsco|polarr|adobe|corel|krita|inkscape|illustrator/i;
    const AI_TOOLS = /stable diffusion|midjourney|dall[-· ]?e|firefly|comfyui|novelai|invokeai|automatic1111|sd-webui|imagen|gemini|leonardo|ideogram|flux/i;

    function buildFlags(ctx, result) {
        const flags = [];
        const add = (level, title, text) => flags.push({ level, title, text });
        const ext = (ctx.file.name.includes(".") ? ctx.file.name.split(".").pop() : "").toLowerCase();
        const info = FORMAT_INFO[ctx.format];

        // 1. extension vs content
        if (ctx.format !== "Unknown") {
            if (ext && !info.exts.includes(ext)) {
                const looksImageExt = ["jpg", "jpeg", "png", "gif", "webp", "bmp", "tif", "tiff", "heic", "avif"].includes(ext);
                add(looksImageExt ? "alert" : "warn", "File extension does not match content",
                    `The file is named “.${ext}” but its internal signature identifies it as ${info.name}.`);
            } else if (!ext) {
                add("info", "No file extension", `The signature identifies the content as ${info.name}.`);
            }
        } else {
            add("info", "Not a recognized image format", "No image signature was found, so only generic file properties are shown.");
        }

        // 2. integrity
        if (ctx.truncated) add("alert", "File structure is incomplete", ctx.notes.filter(n => /not found|past end|larger/i.test(n)).join("; ") || "The file ends before its normal terminator, so it may be truncated or damaged.");
        if (ctx.crcErrors) add("alert", `${ctx.crcErrors} PNG chunk CRC error${ctx.crcErrors > 1 ? "s" : ""}`, `Checksum mismatch in chunk(s): ${Array.from(new Set(ctx.badCrc)).join(", ")}. This indicates corruption or modification of the chunk data.`);
        if (result.decodeFailed && ["JPEG", "PNG", "GIF", "WebP", "BMP"].includes(ctx.format)) {
            add("warn", "Browser could not decode the image", "The file has a valid signature but the browser failed to render it. It may be corrupt, truncated or use unsupported features.");
        }

        // 3. appended data
        if (ctx.trailing && ctx.trailing.length > 0) {
            const t = ctx.u8.subarray(ctx.trailing.offset, ctx.trailing.offset + Math.min(ctx.trailing.length, 64));
            let kind = "";
            let level = "warn";
            if (t[0] === 0x50 && t[1] === 0x4B) { kind = "a ZIP archive signature"; level = "alert"; }
            else if (startsWith(t, 0, "Rar!")) { kind = "a RAR archive signature"; level = "alert"; }
            else if (t[0] === 0x37 && t[1] === 0x7A && t[2] === 0xBC) { kind = "a 7-Zip archive signature"; level = "alert"; }
            else if (t[0] === 0x4D && t[1] === 0x5A) { kind = "a Windows executable signature"; level = "alert"; }
            else if (t[0] === 0x7F && t[1] === 0x45 && t[2] === 0x4C) { kind = "an ELF executable signature"; level = "alert"; }
            else if (t[0] === 0xFF && t[1] === 0xD8) kind = "another JPEG image (possibly MPF / embedded photo)";
            else if (startsWith(t, 4, "ftyp")) kind = "an embedded MP4 (e.g. a Motion Photo video)";
            else if (startsWith(t, 0, "%PDF")) { kind = "a PDF signature"; level = "alert"; }
            if (ctx.trailing.length <= 16 && !kind && Array.from(t).every(b => b === 0 || b === 0x0A || b === 0x0D || b === 0x20)) {
                add("info", "Trailing padding", `${ctx.trailing.length} padding byte(s) follow the end of the image data. This is usually harmless.`);
            } else {
                add(level, "Data appended after end of image", `${fmtBytes(ctx.trailing.length)} found after the image ends (offset ${ctx.trailing.offset})${kind ? `, beginning with ${kind}` : ""}. Appended data can be a legitimate container extension or hidden content, so it is worth extracting and examining.`);
            }
        }

        // 4. metadata presence
        if (ctx.format === "JPEG" && !ctx.hasExif) {
            add("info", "No EXIF data", "No EXIF block is present. This is common for images re-saved, screenshotted, downloaded from social media, or deliberately stripped.");
        }

        // 5. software / editing traces
        const softwares = Array.from(new Set(ctx.softwares.map(s => s.trim()).filter(Boolean)));
        const edit = softwares.filter(s => EDITORS.test(s));
        const ai = softwares.filter(s => AI_TOOLS.test(s));
        if (edit.length) add("warn", "Image-editing software recorded", `Metadata names: ${edit.slice(0, 4).join("; ")}. This shows the file passed through that software; it does not by itself prove manipulation.`);
        if (ctx.hasPhotoshopIRB && !edit.length) add("info", "Photoshop resource block present", "An Adobe Photoshop image-resource segment is embedded (written by Adobe applications such as Photoshop or Lightroom).");
        if (ctx.xmpHistoryCount) add("info", "XMP edit history present", `${ctx.xmpHistoryCount} history entr${ctx.xmpHistoryCount > 1 ? "ies" : "y"} recorded in xmpMM:History.`);
        if (ai.length || ctx.aiHints) add("warn", "AI-generation indicators", ai.length ? `Metadata names: ${ai.join("; ")}.` : "Embedded text chunks contain generation parameters typical of AI image tools (prompt, sampler, steps, etc.).");
        if (ctx.c2pa) add("info", "Content Credentials (C2PA) manifest present", "A provenance manifest is embedded. FORENSIX does not verify its signature; use a C2PA verifier to validate it.");

        // 6. timestamps
        const t = ctx.exifTimes;
        if (t) {
            if (t.original && t.modified && Math.abs(t.original.naive - t.modified.naive) > 2000) {
                add("warn", "Modified time differs from capture time", `EXIF DateTime (${t.modifiedText}) differs from DateTimeOriginal (${t.originalText}), which can indicate the file was re-saved or edited after capture.`);
            }
            if (t.original && t.digitized && Math.abs(t.original.naive - t.digitized.naive) > 2000) {
                add("info", "Original and digitized times differ", `DateTimeOriginal is ${t.originalText} while DateTimeDigitized is ${t.digitizedText} (normal for scans, unusual for direct camera captures).`);
            }
            if (t.original && t.original.ms > Date.now() + 86400000) {
                add("warn", "Capture date is in the future", `DateTimeOriginal (${t.originalText}) is later than the current date; the camera clock may have been wrong or the field was altered.`);
            }
            if (t.original && ctx.file.lastModified && ctx.file.lastModified < t.original.ms - 86400000) {
                add("warn", "File modified time precedes capture time", "The filesystem last-modified time is earlier than the EXIF capture time, which is not expected for an untouched original.");
            }
        }

        // 7. dimensions
        if (ctx.dim && ctx.exifDim && (ctx.exifDim.w !== ctx.dim.w || ctx.exifDim.h !== ctx.dim.h)) {
            add("warn", "EXIF dimensions differ from actual image", `EXIF declares ${ctx.exifDim.w} × ${ctx.exifDim.h} but the image data is ${ctx.dim.w} × ${ctx.dim.h}. The image may have been resized or cropped without updating EXIF.`);
        }
        if (ctx.dim && ctx.thumbDim && ctx.thumbDim.w && ctx.thumbDim.h) {
            const ra = Math.max(ctx.dim.w, ctx.dim.h) / Math.min(ctx.dim.w, ctx.dim.h);
            const rb = Math.max(ctx.thumbDim.w, ctx.thumbDim.h) / Math.min(ctx.thumbDim.w, ctx.thumbDim.h);
            if (Math.abs(ra - rb) / ra > 0.03) {
                add("warn", "Embedded thumbnail does not match main image", `Thumbnail proportions (${ctx.thumbDim.w}×${ctx.thumbDim.h}) differ from the main image (${ctx.dim.w}×${ctx.dim.h}), which can indicate the image was cropped after capture.`);
            }
        }

        // 8. composite / GPS
        const comp = ctx.exif?.exif.find(e => e.tag === 0xA460)?.vals[0];
        if (comp === 2 || comp === 3) add("info", "Flagged as composite image", "EXIF CompositeImage indicates the picture was combined from several exposures.");
        if (ctx.gps) {
            add(ctx.gps.valid ? "info" : "warn", ctx.gps.valid ? "GPS location embedded" : "GPS coordinates look invalid", ctx.gps.valid
                ? `The image records a position of ${ctx.gps.lat.toFixed(5)}, ${ctx.gps.lon.toFixed(5)}. Treat this as sensitive location data.`
                : "GPS tags exist but the coordinates are zero or out of range.");
        }

        return flags;
    }

    /* ---------- orchestration ---------- */
    async function analyze(file) {
        const buffer = await file.arrayBuffer();
        const u8 = new Uint8Array(buffer);
        const ctx = newContext(file, u8);
        ctx.format = sniff(u8);

        try {
            switch (ctx.format) {
                case "JPEG": parseJPEG(ctx); break;
                case "PNG": await parsePNG(ctx); break;
                case "GIF": parseGIF(ctx); break;
                case "WebP": parseWebP(ctx); break;
                case "BMP": parseBMP(ctx); break;
                case "TIFF": parseTIFFFile(ctx); break;
                case "HEIC":
                case "AVIF":
                case "ISOBMFF": parseHEIF(ctx); break;
                default: break;
            }
        } catch (error) {
            ctx.notes.push(`Parser error: ${error.message}`);
            ctx.parserError = error.message;
        }

        // filesystem time
        if (file.lastModified) {
            addTime(ctx, "File last modified (filesystem)", new Date(file.lastModified).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" }) + ` (${new Date(file.lastModified).toISOString()})`, "Browser File API");
        }

        // general file rows
        const info = FORMAT_INFO[ctx.format];
        const ext = file.name.includes(".") ? file.name.split(".").pop().toLowerCase() : "(none)";

        const entropy = shannonEntropy(u8);
        const hashes = { md5: md5(u8), sha1: null, sha256: null };
        try {
            hashes.sha1 = await subtleHash("SHA-1", buffer);
            hashes.sha256 = await subtleHash("SHA-256", buffer);
        } catch { /* hashes remain null */ }

        // browser decode + preview
        let previewUrl = null;
        let decoded = null;
        let decodeFailed = false;
        const previewable = ["JPEG", "PNG", "GIF", "WebP", "BMP", "AVIF", "HEIC", "TIFF"].includes(ctx.format);
        if (previewable && typeof Image !== "undefined") {
            previewUrl = URL.createObjectURL(new Blob([buffer], { type: info.mime }));
            decoded = await new Promise(resolve => {
                const img = new Image();
                img.onload = () => resolve({ w: img.naturalWidth, h: img.naturalHeight });
                img.onerror = () => resolve(null);
                img.src = previewUrl;
            });
            if (!decoded) decodeFailed = true;
        }

        const result = {
            file: {
                name: file.name,
                size: file.size,
                sizeText: fmtBytes(file.size),
                extension: ext,
                browserMime: file.type || "Not provided",
                lastModified: file.lastModified || null
            },
            format: ctx.format,
            formatName: info.name,
            detectedMime: info.mime,
            dim: ctx.dim,
            orientation: ctx.orientation || null,
            decoded,
            decodeFailed,
            previewUrl,
            thumbUrl: ctx.thumb ? URL.createObjectURL(new Blob([ctx.thumb], { type: "image/jpeg" })) : null,
            hashes,
            entropy,
            gps: ctx.gps,
            times: ctx.times,
            structure: ctx.structure,
            trailing: ctx.trailing,
            notes: ctx.notes,
            header: u8.slice(0, 256),
            footer: u8.length > 320 ? u8.slice(-64) : null,
            footerOffset: u8.length > 320 ? u8.length - 64 : 0
        };

        // fallback dimensions from the decoder
        if (!result.dim && decoded) result.dim = decoded;

        // key facts and sections
        const camera = [ctx.sections.device?.find(r => r.k === "Camera Make")?.v, ctx.sections.device?.find(r => r.k === "Camera Model")?.v].filter(Boolean);
        const model = camera.length === 2 && camera[1].toLowerCase().startsWith(camera[0].toLowerCase()) ? camera[1] : camera.join(" ");
        result.keyFacts = [
            ["Format", info.name],
            ["Dimensions", result.dim ? `${result.dim.w} × ${result.dim.h} px (${mpText(result.dim.w, result.dim.h)})` : "Unknown"],
            ["File size", `${fmtBytes(file.size)} (${file.size.toLocaleString()} bytes)`],
            ["Camera / device", model || "Not recorded"],
            ["Captured", ctx.exifTimes?.originalText || "Not recorded"],
            ["Software", Array.from(new Set(ctx.softwares)).slice(0, 2).join("; ") || "Not recorded"],
            ["GPS", ctx.gps ? `${ctx.gps.lat.toFixed(5)}, ${ctx.gps.lon.toFixed(5)}` : "Not recorded"]
        ];

        // file section (always present)
        const fileRows = [
            { k: "File Name", v: file.name, src: "File API" },
            { k: "Extension", v: ext, src: "File API" },
            { k: "File Size", v: `${fmtBytes(file.size)} (${file.size.toLocaleString()} bytes)`, src: "File API" },
            { k: "Browser MIME Type", v: file.type || "Not provided", src: "File API" },
            { k: "Detected Type", v: `${info.name} (${info.mime})`, src: "Signature" },
            { k: "Magic Bytes", v: hex(u8.subarray(0, 12)).replace(/(..)/g, "$1 ").trim(), src: "Offset 0", mono: true },
            { k: "Byte Entropy", v: `${entropy.toFixed(3)} bits/byte${entropy > 7.9 ? " (compressed or encrypted data)" : ""}`, src: "Calculated" }
        ];
        if (decoded) fileRows.push({ k: "Rendered Size", v: `${decoded.w} × ${decoded.h} px (as shown by browser)`, src: "Browser" });
        if (ctx.orientation && ctx.orientation > 1 && ctx.dim) {
            fileRows.push({ k: "Display Orientation", v: `EXIF orientation ${ctx.orientation}${ctx.orientation >= 5 ? " (width and height swap when displayed)" : ""}`, src: "EXIF 0x0112" });
        }
        if (ctx.trailing) fileRows.push({ k: "Appended Data", v: `${fmtBytes(ctx.trailing.length)} after offset ${ctx.trailing.offset}`, src: "Structure" });

        const sections = [{ id: "file", title: "File Properties", rows: fileRows, open: false }];
        for (const [id, title] of SECTION_ORDER) {
            if (id === "time") continue; // dates are shown together in the Timestamps Overview
            const rows = ctx.sections[id];
            if (rows && rows.length) sections.push({ id, title, rows, open: !["unknown", "xmp", "icc", "iptc"].includes(id) });
        }

        result.sections = sections;
        result.flags = buildFlags(ctx, result);
        result.exifPresent = ctx.hasExif;
        result.xmpPresent = !!ctx.hasXmp;
        return result;
    }

    /* ---------- rendering ---------- */
    function hexDump(bytes, startOffset) {
        const lines = [];
        for (let i = 0; i < bytes.length; i += 16) {
            const chunk = bytes.subarray(i, i + 16);
            const h = Array.from(chunk, b => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
            const a = Array.from(chunk, b => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
            lines.push(`${(startOffset + i).toString(16).padStart(8, "0")}  ${h}  ${a}`);
        }
        return lines.join("\n");
    }

    function sectionHTML(section) {
        const body = section.rows.map(r => `
                <tr>
                    <th scope="row">${esc(r.k)}</th>
                    <td${r.mono ? ' class="mono"' : ""}>${r.html ? r.v : esc(r.v)}</td>
                    <td class="meta-src">${esc(r.src || "")}</td>
                </tr>`).join("");

        return `
            <details class="meta-section" data-section="${esc(section.id)}"${section.open ? " open" : ""}>
                <summary><span>${esc(section.title)}</span><small>${section.rows.length} field${section.rows.length === 1 ? "" : "s"}</small></summary>
                <table class="meta-table"><tbody>${body}</tbody></table>
            </details>`;
    }

    function render(result) {
        const hashRows = [["MD5", result.hashes.md5], ["SHA-1", result.hashes.sha1], ["SHA-256", result.hashes.sha256]]
            .map(([label, value]) => `
                <tr>
                    <th scope="row">${label}</th>
                    <td class="mono">${value ? esc(value) : "Unavailable (needs a secure context such as localhost)"}</td>
                    <td class="meta-src">${value ? `<button type="button" class="meta-copy" data-copy="${esc(value)}">Copy</button>` : ""}</td>
                </tr>`).join("");

        const sections = result.sections.map(s => {
            if (s.id === "gps" && result.gps?.valid) {
                const { lat, lon } = result.gps;
                const link = `https://www.openstreetmap.org/?mlat=${lat.toFixed(6)}&mlon=${lon.toFixed(6)}#map=16/${lat.toFixed(5)}/${lon.toFixed(5)}`;
                s = {
                    ...s,
                    rows: [...s.rows, {
                        k: "Map", src: "External link", html: true,
                        v: `<a class="meta-link" href="${link}" target="_blank" rel="noopener noreferrer">Open this position in OpenStreetMap</a> <button type="button" class="meta-copy" data-copy="${lat.toFixed(6)}, ${lon.toFixed(6)}">Copy coordinates</button>`
                    }]
                };
            }
            if (s.id === "thumb" && result.thumbUrl) {
                s = { ...s, rows: [{ k: "Preview", src: "EXIF IFD1", html: true, v: `<img class="meta-thumb" src="${result.thumbUrl}" alt="Embedded EXIF thumbnail">` }, ...s.rows] };
            }
            return sectionHTML(s);
        }).join("");

        const timeline = result.times.length ? sectionHTML({
            id: "timeline", title: "Timestamps Overview", open: true,
            rows: result.times.map(t => ({ k: t.label, v: t.value, src: t.source }))
        }) : "";

        const structure = result.structure.length ? sectionHTML({
            id: "structure", title: "File Structure", open: false,
            rows: result.structure.slice(0, 150).map(s => ({
                k: s.label,
                v: `offset ${s.offset.toLocaleString()} · ${fmtBytes(s.length)}${s.detail ? ` · ${s.detail}` : ""}`,
                src: ""
            }))
        }) : "";

        const flags = result.flags.length ? result.flags.map(f => `
            <li class="meta-flag ${f.level}">
                <strong>${esc(f.title)}</strong>
                <span>${esc(f.text)}</span>
            </li>`).join("") : `<li class="meta-flag info"><strong>No observations</strong><span>Nothing unusual was detected in the structure or metadata.</span></li>`;

        const preview = result.previewUrl && !result.decodeFailed
            ? `<img src="${result.previewUrl}" alt="Preview of ${esc(result.file.name)}">`
            : `<div class="meta-nopreview">${result.decodeFailed ? "Could not be decoded" : "No preview available for this file type"}</div>`;

        const keyFacts = result.keyFacts.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("");

        const headerDump = hexDump(result.header, 0);
        const footerDump = result.footer ? hexDump(result.footer, result.footerOffset) : "";

        return `
        <div class="meta-report">
            <div class="meta-head">
                <div class="meta-preview">${preview}</div>
                <div class="meta-facts">
                    <h3 class="result-heading">${esc(result.file.name)}</h3>
                    <dl class="meta-keyfacts">${keyFacts}</dl>
                </div>
            </div>

            <div class="meta-block">
                <h4 class="meta-title">Forensic Observations</h4>
                <ul class="meta-flags">${flags}</ul>
                <p class="meta-hint">Observations point to things worth checking. They are not proof of tampering on their own.</p>
            </div>

            <div class="meta-block">
                <h4 class="meta-title">Hashes</h4>
                <table class="meta-table"><tbody>${hashRows}</tbody></table>
            </div>

            <div class="meta-toolbar">
                <input type="search" class="meta-filter" placeholder="Filter fields (e.g. date, gps, software)" aria-label="Filter metadata fields">
                <div class="meta-actions">
                    <button type="button" class="secondary-btn" data-act="expand">Expand all</button>
                    <button type="button" class="secondary-btn" data-act="collapse">Collapse all</button>
                    <button type="button" class="secondary-btn" data-act="copy">Copy report</button>
                    <button type="button" class="primary-btn" data-act="json">Export JSON</button>
                </div>
            </div>

            <div class="meta-sections">
                ${sections}
                ${timeline}
                ${structure}
                <details class="meta-section" data-section="hex">
                    <summary><span>Raw Bytes</span><small>first 256${result.footer ? " + last 64" : ""} bytes</small></summary>
                    <pre class="meta-hex">${esc(headerDump)}${footerDump ? `\n   …\n${esc(footerDump)}` : ""}</pre>
                </details>
            </div>
            <p class="meta-empty" hidden>No fields match this filter.</p>

            <div class="result-message warning">
                Metadata can be edited or removed by anyone. Missing fields do not prove an image is unaltered, and present fields do not prove it is genuine. Hash the original evidence file before working with copies.
            </div>
        </div>`;
    }

    function toPlainText(result) {
        const out = [];
        out.push(`FORENSIX METADATA REPORT`, `File: ${result.file.name}`, `Size: ${result.file.size} bytes`, `Type: ${result.formatName}`);
        out.push(`MD5: ${result.hashes.md5}`, `SHA-1: ${result.hashes.sha1 || "n/a"}`, `SHA-256: ${result.hashes.sha256 || "n/a"}`, "");
        if (result.flags.length) {
            out.push("OBSERVATIONS");
            result.flags.forEach(f => out.push(`- [${f.level.toUpperCase()}] ${f.title}: ${f.text}`));
            out.push("");
        }
        result.sections.forEach(s => {
            out.push(s.title.toUpperCase());
            s.rows.forEach(r => out.push(`  ${r.k}: ${r.html ? "" : r.v}`));
            out.push("");
        });
        if (result.times.length) {
            out.push("TIMESTAMPS");
            result.times.forEach(t => out.push(`  ${t.label}: ${t.value} [${t.source}]`));
        }
        return out.join("\n");
    }

    function toJSON(result) {
        const sections = {};
        result.sections.forEach(s => {
            sections[s.id] = s.rows.filter(r => !r.html).map(r => ({ field: r.k, value: r.v, source: r.src }));
        });
        return {
            generatedBy: "FORENSIX Metadata Viewer",
            generatedAt: new Date().toISOString(),
            file: result.file,
            format: result.formatName,
            dimensions: result.dim,
            hashes: result.hashes,
            byteEntropy: Number(result.entropy.toFixed(4)),
            gps: result.gps ? { latitude: result.gps.lat, longitude: result.gps.lon, altitudeMeters: result.gps.alt } : null,
            observations: result.flags,
            timestamps: result.times.map(({ label, value, source }) => ({ label, value, source })),
            sections,
            structure: result.structure
        };
    }

    let activeUrls = [];

    function bind(container, result, hooks = {}) {
        // free previous object URLs
        activeUrls.forEach(u => URL.revokeObjectURL(u));
        activeUrls = [result.previewUrl, result.thumbUrl].filter(Boolean);

        const filter = container.querySelector(".meta-filter");
        const empty = container.querySelector(".meta-empty");
        const details = () => Array.from(container.querySelectorAll(".meta-sections details"));

        container.querySelector('[data-act="expand"]')?.addEventListener("click", () => details().forEach(d => { d.open = true; }));
        container.querySelector('[data-act="collapse"]')?.addEventListener("click", () => details().forEach(d => { d.open = false; }));

        container.querySelector('[data-act="copy"]')?.addEventListener("click", () => hooks.copy?.(toPlainText(result)));

        container.querySelector('[data-act="json"]')?.addEventListener("click", () => {
            const blob = new Blob([JSON.stringify(toJSON(result), null, 2)], { type: "application/json" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `${result.file.name.replace(/\.[^.]+$/, "")}.metadata.json`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        });

        container.querySelector(".meta-report")?.addEventListener("click", event => {
            const btn = event.target.closest?.("[data-copy]");
            if (btn) hooks.copy?.(btn.getAttribute("data-copy"));
        });

        const sectionState = new Map();

        filter?.addEventListener("input", () => {
            const q = filter.value.trim().toLowerCase();
            let visible = 0;

            details().forEach(d => {
                if (!sectionState.has(d)) sectionState.set(d, d.open);
                const rows = Array.from(d.querySelectorAll("tbody tr"));
                let match = 0;
                rows.forEach(r => {
                    const show = !q || r.textContent.toLowerCase().includes(q);
                    r.hidden = !show;
                    if (show) match++;
                });
                d.hidden = q && match === 0;
                if (q) d.open = match > 0;
                else d.open = sectionState.get(d);
                visible += match;
            });

            if (!q) sectionState.clear();
            if (empty) empty.hidden = !q || visible > 0;
        });
    }

    const api = { analyze, render, bind, toJSON, toPlainText, _internal: { md5, parseTiff, sniff, estimateQuality } };

    root.ForensixMeta = api;
    if (typeof module !== "undefined" && module.exports) module.exports = api;

})(typeof window !== "undefined" ? window : globalThis);
