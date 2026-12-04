# ADR 0005: In-house structure-aware carver instead of PhotoRec

**Status:** accepted

PhotoRec recovers more file types. In batch mode, though, it does not reliably
report the source offset of each carved file, and its output is a directory of
files we would have to map back to the image. Every recovered item here must carry
an exact image offset, a validation result and a confidence level, because reports
cite them. The carver walks file structure rather than just matching
header/footer pairs:

* JPEG markers and entropy-coded data;
* PNG chunks with CRCs;
* the GIF block chain;
* PDF `%%EOF` with `startxref`;
* ZIP end-of-central-directory;
* SQLite page size × page count.

Results are then validated with PIL, zipfile or pypdf. The tests assert exact
offsets and hashes of planted files, and that a truncated file comes out as
`PARTIAL`. PhotoRec integration remains an optional extension.
