# ADR 0003: Spec-following writers for synthetic Windows artifacts

**Status:** accepted

The demo and the tests need authentic-format Windows artifacts, generated on Linux
and reproducibly. The plan first considered `hivex` for registry hives. Instead,
`dfengine.synthetic` contains small writers that follow the public format
specifications:

* registry `regf` (base block, hbins, nk/vk/lh/sk cells);
* MS-SHLLINK (LNK);
* Prefetch v30 with real MS-XCA LZXPRESS-Huffman (MAM) compression;
* Recycle Bin `$I` v2;
* Task Scheduler XML;
* Chromium `History` (real schema).

Each writer is tested by reading its output with an **independent** parser:

* hives with `regipy`, not our own code;
* MAM with `dissect.util`'s decompressor;
* LNK and the rest with our parsers, cross-checked against the specification's
  field offsets.

The file systems around them are real. NTFS comes from `mkntfs` and `ntfs-3g` under
`libfaketime`, FAT from `mkfs.fat` and `mtools`, ext4 from `mke2fs -d`, and the
partition table from `sfdisk`. Images are packaged with `ewfacquire`.

The writers produce only what the scenario needs. They are not general-purpose
tools, and they are labelled synthetic.
