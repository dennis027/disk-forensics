# Demo walkthrough: DFIR-2026-001 (synthetic)

> Everything in this case is fictional and synthetic. That includes Halvorsen
> Dynamics, Jordan Morrow, workstation HD-WS-0142, the SanDisk stick (serial
> 4C530001230417115234) and every web address (all `.example`). The executable is an
> inert program that does nothing (`demo/builder/synchelper.c`).

## Load it

```bash
make up && make demo
```

`load_demo` registers two E01 files through the normal pipeline: ingest, hash
verification, full analysis. Nothing is pre-loaded into the database.

* `demo/evidence/DFIR-2026-001-E001.E01`: the workstation (GPT, one NTFS volume).
* `demo/evidence/DFIR-2026-001-E002.E01`: the USB stick (MBR, FAT32, label TRANSFER).

`demo/scenario.json` holds the **ground truth** the builder planted. The test
`test_demo_case_rediscovers_ground_truth` checks that the platform's analysis finds
it: the USB serial and removal time, LNK targets on E:, the Run key, the download,
the timestomped executable, the recovered deleted file, carved files at exact
offsets, and identical files on both images.

## What an examiner should find

The tour walks these steps. Each item comes from the platform's own analysis.

1. **Integrity.** Both items are `VERIFIED`. The media SHA-256 matches the hash
   embedded in the E01 and the declared hash, and the pre- and post-analysis hashes
   match too.
2. **Volumes.** NTFS volume `OS` with serial `4A5B-6C7D`. FAT32 volume `TRANSFER`
   with serial `5E1A-2B3C`.
3. **USB history** (Artifacts → USB device / USB volume / mounted device).
   * USBSTOR shows a SanDisk Cruzer Blade, serial `4C530001230417115234`, first
     installed 2026-03-11 17:45:12 UTC, last removed 18:05:30 UTC.
   * EMDMgmt shows label TRANSFER, serial `5E1A-2B3C`.
   * MountedDevices shows `E:`.
4. **Correlation.**
   * The LNK files `E:\Aurora` and `E:\Aurora\Customer_List_Q1.xlsx` carry the
     removable volume serial `5E1A-2B3C`, which matches the FAT32 volume of evidence E002.
   * At least four files have the same SHA-256 on both images.
5. **Download and execution.**
   * Chrome history shows searches ("free large file transfer no account", …), a
     visit to `files-share.example` and a download of `sync_helper.exe`.
   * The same bytes appear again as
     `AppData\Roaming\SyncHelper\synchelper.exe`. That copy is hidden, sits
     under an HKCU Run key and a hidden scheduled task `\SyncHelperUpdate`, and has
     prefetch showing 4 runs. Its `$SI` creation time (2021-06-14) is earlier than
     its `$FN` creation time (2026-03-10), which suggests timestomping.
   * The downloaded copy has a `Zone.Identifier` ADS with `ZoneId=3`.
6. **Clean-up.**
   * `aurora_backup.zip` is in the Recycle Bin (`$I`/`$R`, deleted 18:08).
   * `todo_friday.txt` was permanently deleted and can be recovered from MFT
     metadata.
   * On the stick, a deleted copy of the zip can be recovered from FAT.
   * The last browser visit is `chrome://settings/clearBrowserData`.
7. **Carving.**
   * A PDF ("pricing draft") and a JPEG sit in unallocated NTFS clusters.
   * A PNG sits at the end of the FAT volume.
   * Each is reported at an exact offset with validation `VALID`.
8. **Timeline.** FAT times on the stick are local time. The case timezone
   (Europe/Oslo, UTC+1) converts them, and the event caveats say so.

## What it does *not* prove

The evidence shows that files were copied to the stick and that a tool with upload
indicators was installed and set to persist. It does not show that data left the
company network. There are no proxy or firewall logs, and the tool is inert.
Findings should keep these apart: observed facts (the artifacts), automated
detections (scores, correlations) and the examiner's interpretation.
