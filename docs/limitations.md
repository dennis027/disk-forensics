# Limitations

These limitations are stated plainly here, in the UI and in every report.

| Area | Limitation |
|---|---|
| Image formats | **AFF4 is refused** at ingest with an explanation (ADR 0002). VMDK, VHD(X) and DMG are not supported; convert them to RAW or E01 first. |
| File systems | **APFS** is detected but reported as *partial*: TSK's APFS support is incomplete and encrypted APFS is not supported. ReFS, Btrfs and XFS are not supported, and their volumes show as unsupported. |
| Deleted files, ext4 | When the kernel deletes a file it zeroes the extent tree, so names and inodes are recovered but content usually is not. These are shown as *metadata only*. Carving can still find the content in unallocated space. (The test fixtures are made with `debugfs`, which does not clear extents. The engine does not rely on that.) |
| Deleted files, FAT | FAT keeps no cluster chain for deleted files, so recovery assumes the clusters were contiguous. It is graded *partially overwritten* when any needed cluster has been reallocated. |
| Carving | Supported types: JPEG, PNG, GIF, PDF, ZIP/OOXML and SQLite. Fragmented files are not reassembled, and fragmented carves come out as `PARTIAL`. There are no EVTX chunk or MFT record carvers yet. |
| Registry | Transaction logs (`.LOG1`, `.LOG2`) are not replayed, so a dirty hive may lack recent writes. ShimCache, AmCache and BAM are not parsed yet. |
| EVTX | Parsed with python-evtx, which is pure Python and slow on very large logs. A cap of 2 million records per file applies and is reported. Only the event IDs in the significance table become timeline events; every log is still counted. |
| Browsers | Chromium (Chrome and Edge) and Firefox history and downloads. Cookies, cache and session restore are not parsed. |
| Email | EML and mbox metadata only. There is no PST/OST. |
| Suspicious files | Static analysis only. The score is a heuristic and its weights are documented in code. Authenticode is detected as present or absent but **not validated**. |
| Search | Raw-image search only. There is no full-text index of extracted text, and OpenSearch is not wired in. Matches are capped at 5,000 hits per search. |
| Acquisition | The platform imports images. It does not image live devices; use a hardware write-blocker with a dedicated tool. |
| Scale | Built for single-lab use. Very large images (more than 1 TB) work but analysis is single-pass and can take hours. Stages can be re-run on their own. |
| Demo | The demo image has **no event logs** unless you supply real-format `.evtx` files to the builder. The builder never fabricates them. |
