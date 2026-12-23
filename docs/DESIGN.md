# Design

```
file, folder or registry name
        |
     scan.py            picks the lens
        |
     unpack.py          tar, zip, gzip, xz, lzma, bzip2, cpio     in memory, one shared budget
     squashfs.py        the file system of most routers
        |
   +----+--------------------+
lenses/package.py      lenses/firmware.py
   |                         |
code/py.py  code/js.py    parts.py  crypt.py
code/rules.py code/shell.py  (shell.py is shared)
   +----+--------------------+
        |
     model.Report       findings, facts, gaps
        |
     report/            page, terminal, JSON        words.py holds every sentence in both languages
```

## Package lens

1. Work out what runs without being asked: install scripts, `binding.gyp`, `setup.py`, build steps, `.pth` files. Follow their imports to other files.
2. Decide the language of a file by how it is started, then by its ending, then by its first line.
3. Parse the code into calls and texts. Undo simple encodings (base64, hex, character codes, joined pieces), and keep the decoded text to show it.
4. Every value carries tags: came from a private file, the whole environment, the network, a decoder. Tags follow assignments, helper functions and callbacks.
5. `rules.py` judges the calls. A finding has a rule, a level, a place, the line itself and when it runs.

Levels: **stop** is something that harms you if it runs, **look** is your call, **note** is good to know.

## Firmware lens

1. Search the whole image for known pieces, unpack them, and unpack what is inside those.
2. Read the resulting files: accounts, keys, start-up scripts, settings, version texts in programs. `sections.py` reads settings that belong together, such as one firewall rule or one JSON object.
3. Long stretches of noise are reported as "maybe encrypted". An image we cannot open is never shown as fine without saying so.

## Adding a lens

Write `lenses/yours.py` that fills a `Report`, add its sentences to `words.py`, and choose it in `scan.py`.
