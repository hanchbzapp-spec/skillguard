# Building, and checking what you downloaded

A security tool you cannot verify is just one more binary asking for trust.
So the release zip is built to be **reproducible**: the same inputs always
produce the same bytes, and therefore the same SHA-256.

## Check the file you have

Windows:

    certutil -hashfile SkillGuard-Portable-1.3.0.zip SHA256

macOS / Linux:

    shasum -a 256 SkillGuard-Portable-1.3.0.zip

Compare it with the value published on the release page. If it differs,
the file is not the one that was published. Do not run it.

## Build it yourself

    python tools/build.py --runtime <path to the python folder>

It prints two hashes: one for the runtime tree, one for the finished zip.
Both must match the release page.

The script fixes everything that normally makes a zip differ run to run:
entry order, timestamps, permissions, compression level. `__pycache__`
and `.pyc` never enter the archive.

## The runtime — read this part

The zip carries a CPython **3.12.8** runtime for Windows, about 47 MB.
It is **not** in this repository, and this is the weak point of the chain.

It is not the official embeddable package from python.org: that one has no
tkinter, which this program needs for its tray and dialogs. What ships here
was assembled from a standard CPython Windows install, trimmed to what the
program uses, and it carries tcl/tk for that reason.

So it cannot be matched byte for byte against anything published upstream.
What can be checked today is that the copy you have is the copy that was
released:

    runtime sha256  87beb6071d6f407140b4cc625a45993e10f17e2e601be0fd3cccf81ad84a3ff3

No `sitecustomize.py`, `usercustomize.py` or `.pth` file is present in it,
which is where a tampered runtime would usually hide.

**Known gap, stated plainly:** until the runtime is rebuilt from official
artifacts that each have a published hash, "reproducible" here means the
*assembly* is reproducible, not the whole chain. That work is open.

## This release

    package sha256  9430d01c515b2fdbafbe53aba16c86fc79b83b57b48573fbe855da8d7e25b066
