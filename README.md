# PROBE

**P**ackage, **RO**uter and **B**inary **E**xaminer. Look inside a package before you install it, or inside a router's firmware before you trust it.

PROBE opens the file, reads it without running it, and tells you in plain English or Arabic what could harm you, where it is, and what to do.

![A PROBE report for an invented npm package](docs/media/report-package.jpg)

## Why

Installing a package can run its code on your computer before you have used a single line of it. Router and camera firmware is worse: most people never see what is inside.

## Use it

You need Python 3.11 or newer.

```
git clone https://github.com/IDXTRI/probe
cd probe
pip install -e .
probe npm chalk
probe pypi requests
probe file router-firmware.bin --format html --out report.html --open
```

| Option | What it does |
|---|---|
| `--lang ar` | Report in Arabic. The HTML page always holds both languages. |
| `--format html` | One page that works offline. `json` also works. |
| `--fail-on look` | Be stricter in scripts. |

`npm` and `pypi` fetch the archive straight from the registry. They never call npm or pip, because those can run the package's own scripts.

Two example reports are in [docs/examples](docs/examples). Download them and open them in a browser.

## What it looks for

**In npm and Python packages:** install scripts, private files or environment variables that travel into a network call, code that is hidden, downloaded or kept in a data file, start-up entries, reverse shells, clipboard watching, forms that are copied to a fixed address, invisible characters.

The same line weighs more in an install script than in a function you must call yourself. The report says when each thing runs.

**In router and camera firmware:** default or empty passwords, open command windows, private keys, web pages that run a visitor's commands, unsafe updates, old programs with known holes.

## How good is it

A separate AI agent wrote the test samples without seeing the detector. They are harmless imitations. The first column is the only blind score, and the second is after I fixed what it showed.

| | First try, blind | After fixing |
|---|---|---|
| Packages with a planted problem | 22 of 40 found | 36 of 40 found |
| Planted firmware problems | 21 of 31 found | 30 of 31 found |
| Harmless packages that look alarming | 1 of 25 flagged | 0 of 25 flagged |
| Clean firmware images | 1 of 3 flagged | 1 of 3 flagged |

**The first column is the better guess for tricks PROBE has never seen.** The second is high because I saw the answers.

False alarms on well-known real packages, where a "stop" is always wrong:

| List | Packages | Wrongly told to stop | Asked to look |
|---|---|---|---|
| Never seen, first version | 100 | 6 | 6 |
| Same list after fixing | 100 | 0 | 6 |
| Second list, never seen, after the first round of fixes | 79 | 1 (prisma, fixed since) | 3 |
| Third list, never seen, after the second round | 80 | 1 (pdm, fixed since) | 5 |

A second set of 20 unseen harmless packages and 2 clean images gave no false alarm. There is no second blind set with planted problems: the agent writing it was stopped by a safety filter.

**One real router image:** OpenWrt 25.12.7 for the TP-Link Archer C7 v5. PROBE opened its kernel and its file system (1,083 files) in about 2 seconds. On the first try 25 of its 26 findings were wrong, mostly code and sentences read as passwords. After fixing that, one finding is left and it is true: `root` has no password until the owner sets one. It also names the versions of Linux, BusyBox, Dropbear, dnsmasq and U-Boot tools inside.

**Hiding places:** I put the same theft in 31 places, such as an install script without a file ending, a `tests` folder that the package loads, or a text file that is run as code. At first PROBE missed 13 completely and rated 9 too low. Now it says stop for 30. The last one is a damaged file that Python refuses to run, and PROBE reports it as unreadable.

**Broken files:** about 80,000 randomly damaged packages and images, no crash and no hang.

Run them yourself with `python scripts/score.py` and `python scripts/normal.py last -v` (it downloads the packages first). How the scores were kept honest is in [docs/DECISIONS.md](docs/DECISIONS.md).

## Limits

- **"Nothing found" does not mean there is nothing.** Someone who tests against PROBE can get past it.
- It still misses code that damages files on a certain date, a tool that sends its own logins to a second address, a text helper that quietly looks for crypto wallet addresses, and unsafe loading of a model file.
- Compiled programs are listed but not analysed.
- The firmware part was tested on small images made for this project and on one real OpenWrt image, which I also used for fixing. Expect wrong findings on other makers' files. Whatever cannot be opened is listed in the report.
- Very large packages reach a work limit. Code that runs by itself is read first, and the report lists what was not followed.
- It works next to your antivirus and does not replace it.

For professional work, look at [GuardDog](https://github.com/DataDog/guarddog), [Socket](https://socket.dev) and [EMBA](https://github.com/e-m-b-a/emba).

## بالعربية

تفتح أداة PROBE حزمة npm أو بايثون قبل أن تثبّتها، أو ملف نظام الراوتر أو الكاميرا، وتقرأ ما بداخله دون تشغيله. ثم تخبرك بلغة واضحة بما قد يضرك، وأين هو، وماذا تفعل. لا يُرفع أي ملف إلى الإنترنت. وإذا لم تجد الأداة شيئًا فهذا لا يعني أن الملف سليم.

![تقرير لراوتر من اختراعنا](docs/media/report-router-ar.jpg)

## Licence

MIT, Hassan ([@IDXTRI](https://github.com/IDXTRI)). Fonts and data sources are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
