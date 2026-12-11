# comp-solves

A personal collection of competitive-programming solutions, puzzle scripts, and CTF writeups.

Everything here is standalone: there is no build system or package manifest. Each folder contains its own source, input files, and (where applicable) problem statement.

## Contents

| Path | Description | Language |
| --- | --- | --- |
| `advent-of-code-2026/` | Advent of Code 2026 solutions for days 1–3 | Python 3 |
| `codequest/` | CodeQuest practice problems | Java |
| `ctf-writeups/` | Writeups and exploit scripts from picoCTF 2026 and UMDCTF 2026 | Python, Markdown/text |
| `main.java` | Scratch/template Java solution | Java |

### Advent of Code 2026

| Day | Files | Notes |
| --- | --- | --- |
| 1 | `day-1/puzzle1.py`, `input-1.txt` | Prints the answers for both parts. |
| 2 | `day-2/puzzle2.py`, `puzzle2-part2.py`, `input-2.txt`, `test.txt` | Part 1 and a part 2 variant; `test.txt` is a small sample input. |
| 3 | `day-3/puzzle3.py`, `input-3.txt`, `test.txt` | Work in progress — currently just grid-loading/helper scaffolding. |

Each script reads its input from a hard-coded relative path, so run it from the day's directory.

### CodeQuest

| Problem | Folder | Summary |
| --- | --- | --- |
| Anagram Checker | `codequest/anagram-checker/` | Reads pairs separated by `|` and reports whether they are anagrams. |
| Animal Farm | `codequest/animal-farm/` | Counts total animal legs (turkeys = 2, goats/horses = 4). |
| Are You a Spy? | `codequest/are-you-a-spy/` | Compares two messages and prints the matching secret-contact verdict. |

Each folder includes its PDF statement and a `test.in.txt` sample input. The compiled `main.class` files are checked in as well.

### CTF writeups

| Event / Category | Folder | Contents |
| --- | --- | --- |
| picoCTF 2026 — crypto | `ctf-writeups/picoCTF-2026/Secure Dot Product/` | `solve.py` (length-extension + linear-algebra attack) and `writeup.docx`. |
| UMDCTF 2026 — misc/networking | `ctf-writeups/UMDCTF-2026/misc/insider-info/` | Challenge DNS server, exploit script, and a full text writeup. |
| UMDCTF 2026 — OSINT | `ctf-writeups/UMDCTF-2026/OSINT/` | Road-camera geolocation challenges (`road-1`, `road-3`) with a writeup for `road-3`. |

The writeups and scripts contain full solutions and flags. Consider that a spoiler warning.

## Running the code

### Python (Advent of Code)

```bash
cd advent-of-code-2026/day-1
python3 puzzle1.py
```

Repeat for `day-2` / `day-3`. Day 3 additionally uses `test.txt` while it is being developed.

### Java (CodeQuest)

The class is named `main`, so compile and run it from inside the problem folder:

```bash
cd codequest/animal-farm
javac main.java
java main < test.in.txt
```

The same works for `anagram-checker` and `are-you-a-spy`.

### CTF scripts

The CTF scripts target remote challenge servers and are not runnable as-is without dependencies and a live instance.

```bash
# Secure Dot Product
pip install pwntools hashpumpy pycryptodome
# also needs a C/C++ toolchain + OpenSSL headers for hashpumpy

# insider-info
pip install dnslib
```

Update the `HOST` / `PORT` constants at the top of each script to point at your own instance before running.

## Notes

- Paths in the scripts are relative, not configurable via command-line arguments.
- Inputs are committed alongside the solutions so past runs are reproducible.
- `main.java` in the repo root is an empty scanner template, not a finished solution.
