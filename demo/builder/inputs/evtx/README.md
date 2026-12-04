# Optional: Windows Event Logs for the demo image

Put `.evtx` files here **before** running `make demo-build`. They are copied into
`C:\Windows\System32\winevt\Logs\` on the synthetic laptop image and are then parsed
by the platform like any other evidence.

The builder does not generate EVTX itself and does not invent event records. If
this folder is empty, the demo image has no event logs, and the platform reports
that the logs are absent. It does not fill the gap with made-up events.

To fit the scenario (all times UTC, March 2026; see `demo/scenario.json`), useful
events include:

| Log | Event ID | What / when |
|-----|----------|-------------|
| Security | 4624 / 4634 | Interactive logon/logoff of `HD\jmorrow` on 9, 10 and 11 March, about 08:00–18:30 |
| Security | 4688 | Process creation for `...\Downloads\sync_helper.exe` (10 Mar 14:22) and `...\AppData\Roaming\SyncHelper\synchelper.exe` |
| Security | 4698 | Scheduled task `\SyncHelperUpdate` created (10 Mar 14:27) |
| System | 7045 | (optional) service install, if you want a persistence false-positive to triage |
| Microsoft-Windows-Kernel-PnP/Configuration | 400 / 410 | USB `SanDisk Cruzer Blade`, serial `4C530001230417115234`, about 11 Mar 17:45 |
| Microsoft-Windows-Partition/Diagnostic | 1006 | The same device; includes the volume serial |
| Security | 1102 | (optional) audit log cleared, 11 Mar 18:15 |

Whatever you supply is labelled synthetic along with the rest of the image. Its
contents are not part of the ground-truth manifest, so tests do not assert on them.
