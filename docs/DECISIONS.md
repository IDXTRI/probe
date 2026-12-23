# Decisions

## What already exists (checked 2026-12-22)

| Tool | What it is good at | What PROBE does differently |
|---|---|---|
| [Socket](https://docs.socket.dev/docs/supply-chain-risk) | Checks every new version on several registries, warns about install scripts, network use and scrambled code | Works offline on a file you already have, needs no account, and says in plain words what to do |
| [GuardDog](https://github.com/DataDog/guarddog) | Many source and metadata rules for npm, PyPI, Go, Ruby and more. On Windows its README supports Docker only | Plain Python on Windows. Follows a value from the private file to the network call, and says *when* the code runs |
| [VirusTotal](https://docs.virustotal.com/docs/how-it-works) | Asks about 70 antivirus engines | Nothing is uploaded. VirusTotal's terms say samples are shared with its partners |
| [binwalk](https://github.com/ReFirmLabs/binwalk) | Recognises and extracts far more formats | PROBE reads fewer formats but explains what the files mean for the owner |
| [EMBA](https://github.com/e-m-b-a/emba/wiki/Installation) | The serious choice for professionals, with emulation and a parts list. Its wiki recommends a Kali virtual machine with 16 GB of memory and 30 to 100 GB of disk | A small first look that runs on a normal PC in seconds |

If you do this for a living, use those. PROBE is for the person about to press Enter.

## Choices

- **Read, never run.** Running files in an isolated machine is a later version.
- **Unpack in memory only.** Nothing is written, so no file name can land outside a folder. It also has limits on total size, one file, number of files and depth.
- **Never the word "safe".** The best result is "Nothing found", and a test checks that the word does not creep in.
- **"When does it run" decides the level.** The same line is worse in an install script than in a function you must call yourself.
- **Follow values, not words.** Using the network is normal. A private file that travels into a network call is not.
- **Archives come straight from the registry.** `pip download` and `npm install` can run the package's own scripts. The checksum is verified, and only the two registries can be contacted.
- **For PyPI, look at the wheel and the source archive.** They can differ and pip may use either.
- **`.pth` files are treated as programs.** Python runs their `import` lines at every start. [MITRE lists this as T1546.018](https://attack.mitre.org/techniques/T1546/018). The lines setuptools itself writes are recognised by their exact text.
- **tree-sitter for JavaScript.** Python can parse Python, but guessing at JavaScript with patterns gives too many false alarms. These are the only two dependencies.
- **The password check is not a cracker.** It tries about 50 factory defaults, the ones an attacker tries first, and skips entries that would take long.
- **A password setting is a name and a value and nothing else on the line.** Before the real image, sentences and program code were read as passwords. In program code the value must also be in quotes.
- **Versions stored apart.** The real Dropbear and dnsmasq keep their version on its own, away from the program name. My invented samples did not show that, so old versions would have been missed.
- **Known holes: a short hand-checked list** with ranges from the [NVD](https://nvd.nist.gov). A version number cannot show whether the maker fixed it quietly, and the report says so.
- **A name close to a famous one is only a note,** unless the package also runs code during installation.
- **A work limit per package,** counted in pieces of code and not in seconds, so the result is the same on every computer. Code that runs by itself is read first, so filling a package with junk does not hide an install script.
- **How a file is started decides what it is.** `node readme.txt` runs a text file as code, so the ending proves nothing. PROBE follows install commands, `npm run` chains, `cd`, entry points, workers and packages carried inside, and reads whatever they start.
- **Waiting for a date** is reported only in code that runs by itself. Measuring time or printing the year is ordinary.
- **A whole login file is not one login.** A tool that sends one token to its own service is ordinary. Sending the whole file is worth a look.
- **Formats that carry code are a note.** Calls like `pickle.load` are in 58 of 196 well-known Python packages, and a warning people learn to ignore is worse than none. It becomes "look" when the content comes straight from the internet.
- **Settings are read in groups.** `auth=none` says nothing alone. In a section that listens on every address, it means anyone can come in.
- **Reading is bounded.** A made-up line of 2,000 brackets once took 55 ms, enough to stall PROBE with a small file. Hostile lines are now part of the tests.
- **The name** stands for Package, ROuter and Binary Examiner.
- **Warm light page by default,** with a dark switch. The page may not load or send anything (a strict content policy), because it shows text from hostile files.
- **Samples are inert.** Ours and the blind ones stop at their first line and point to `.invalid` addresses. They are kept as text inside Python files, so nobody can install one by accident.

## How the blind score was kept honest

1. The detector was committed (`e01c6ec`).
2. A separate AI agent wrote `tests/blind_samples.py`. It was told not to look at the detector.
3. A linter printed about five fragments of that file on my screen before scoring. So the blind score is taken from the commit in step 1, which is older than that.
4. Everything fixed afterwards is reported as a second number, which is no longer blind.
5. After fixing, the detector was committed again (`ff17109`). Then a new list of 79 well-known packages, 20 new harmless samples and 2 new clean images were scored once.
6. Later the firmware part met its first real image, OpenWrt 25.12.7 for the Archer C7 v5 (checksum verified, not included here). The first result was 1 right finding out of 26. The rules were then fixed on that same image, so its clean result now is not a blind score.
7. A second round of work followed: hiding places, damaged files, the prisma alarm. The detector was committed again (`f97b536`) and another new list of 80 well-known packages was scored once: 1 wrong stop (pdm). Only that alarm was fixed afterwards, by looking at whether Python would really run a start-up file from where it lies.

8. Third round (2026-12-23): four rules for the samples still missed, committed as `043b4e0`. After that commit, 12 new devices (`tests/blind_samples_3.py`, 8 with weak settings and 4 clean) were scored once. They were written by a separate agent that was told not to open this project. The script counted 21 of 32. One of those was a finding about another line in the same file, so the README says 20. The devices were then used for fixing, and each of the 32 was compared with its finding by hand.
9. After the same commit, a fourth list of 80 well-known packages was scored once: 1 wrong stop (kivy) and 5 to look at. Nothing was adjusted on it. Rerunning the older lists showed one new false alarm (bower: a zero in front of hours below 10), and that was fixed.

A second set of planted problems was planned too. The agent writing it was stopped by a safety filter, and nobody tried to get around that. So there is no blind number for how well the fixed version finds new tricks in packages.

The one remaining alarm on a clean image is a private key in the firmware, marked by the sample's author as harmless. PROBE still reports it, because a key inside a firmware file is the same in every device.

Limits of this: the agent and the detector's author are both AI models and may think of the same tricks. Real attackers test against scanners. The numbers are a comparison point, not a promise.
