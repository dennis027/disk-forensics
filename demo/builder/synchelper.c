/*
 * DFIR-2026-001 — SYNTHETIC DEMO BINARY. INERT.
 *
 * This program performs no file, network, registry or process activity. It exists
 * only so the platform's *static* analysis (PE parsing, strings, IOC extraction,
 * entropy, YARA) has realistic-looking input in the training case. Every domain is
 * under the reserved .example TLD and every IP is in TEST-NET-3 (203.0.113.0/24),
 * so nothing here can resolve or route. The platform never executes evidence.
 */
#include <windows.h>

/* Strings a static analyst would notice. Referenced via a volatile pointer so the
 * compiler keeps them, but never used for anything. */
static const char *const indicators[] = {
    "DFIR-2026-001 SYNTHETIC DEMO BINARY - performs no action",
    "https://upload.files-share.example/api/v2/chunk",
    "203.0.113.77:8443",
    "Content-Disposition: form-data; name=\"chunk\"",
    "SyncHelper/1.4 (compatible)",
    "%APPDATA%\\SyncHelper\\config.ini",
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "schtasks /create /tn SyncHelperUpdate /sc onlogon",
    "*.docx;*.xlsx;*.pdf;*.zip",
    "E:\\",
    0
};

/* Opaque, high-entropy blob in its own section (looks like packed/encrypted data
 * to an entropy check). Filled with deterministic pseudo-random bytes at build time. */
__attribute__((section(".sdata1"), used))
static const unsigned char blob[16384] = {
#include "blob.inc"
};

int WINAPI WinMain(HINSTANCE h, HINSTANCE p, LPSTR cmd, int show) {
    volatile const void *keep = indicators;
    volatile const void *keep2 = blob;
    (void)keep; (void)keep2; (void)h; (void)p; (void)cmd; (void)show;
    return 0;
}
