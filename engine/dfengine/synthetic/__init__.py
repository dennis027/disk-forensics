"""Writers for synthetic Windows artifacts in their real on-disk formats.

Used ONLY to build the clearly labelled synthetic demo evidence and the test
fixtures. They follow the public format specifications ([MS-SHLLINK],
[MS-XCA], the regf format documentation by J. Metz, etc.), so the parsers
are exercised against structurally authentic data. Nothing here is used when
analysing real evidence.

Kept free of third-party imports so the image-builder container can use it.
"""
