# Java archives and class files

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe shows for a JAR, WAR or EAR archive or a single `.class` file, and how it rates what the code does. It reads every class: the methods it calls, its strings, and the strings it builds or decodes from Base64.

- **A rating** is the lowest the verdict can be once the thing is found. A YARA rule, a decoded layer or a file inside can raise it further.
- What every file gets (the verdict, files inside files, deobfuscation, YARA rules, damaged files) is on [Cross-cutting](cross-cutting-analysis.md).

## What you see

- **📄 MANIFEST.MF** and **⚠️ Security Findings** at the top.
- Tabs for **☕ Classes**, **📦 Dependencies**, **🔤 Strings** and **🗂 Resources**.
- A single class file shows **📋 Class Information** in place of the manifest.
- The web addresses and public IP addresses in the code, as indicators.

## What is rated

Loupe rates what malware needs and ordinary software does not have in one place:

| What the code does | Rated |
|---|---|
| Wires a socket to a program it runs (a reverse or bind shell) | `critical` with a shell named, `high` for an outbound connection without one |
| Runs a command that downloads and runs code | `critical` |
| Downloads a file and runs or opens it, or downloads code and loads it | `high` |
| Loads classes from a remote URL, or from bytes it decrypts or decodes | `high` |
| Gives a script engine code that runs programs, or code it downloads | `high` |
| Runs shellcode through native calls | `high` |
| Takes named commands from a server and runs programs or captures the screen (a remote-access trojan) | `high` |
| Runs programs after decoding its strings from ciphertext | `high` |
| Runs a system tool that attackers abuse (a LOLBin), sets up persistence, or runs or connects to a cryptocurrency miner | `high` |
| Reads credential stores (browser, Discord, wallet, Minecraft session) and can send them out | `high` |
| Captures the screen, keys, camera or microphone and sends it out | `high` |
| Encrypts files while walking folders, and carries a ransom note or a locked-file extension such as `.locked` | `critical` with a note, `high` with the extension only |
| Carries a JNDI injection string (Log4Shell) | `critical` if it also sends requests, `high` if not |
| Serves JNDI exploits, builds a deserialization gadget chain, or loads an agent into another JVM | `high` |
| Is obfuscated: names Java source cannot have, an obfuscator's marker, encrypted strings | `high` if it also runs programs, connects out or loads code, else `medium` |

## How a rating is adjusted

- **A checked download is rated lower.** `medium` if the code checks a digest or signature of what it fetched, or fetches from a package repository. Listed if both.
- **Split over classes.** A construct counts when its pieces are in one class and its nested classes, or in classes that call each other.
- **One level lower when split.** That holds for downloads, class loading and capture, unless the code names an executable's URL, a public address, or builds a URL piece by piece.

## What is listed, not rated

Process execution, sockets, reflection, native libraries, ciphers, script engines and deserialization are what every large library uses. On their own they are listed under **Uses**.

## How the archive is read

- **As the JVM reads it.** Entries flagged encrypted but stored in the clear, and classes stored under a folder name, are read and reported as obfuscation.
- **No manifest needed.** A ZIP of class files is a Java archive.
- **Files inside.** Native libraries, scripts and nested JARs are [analysed on their own](cross-cutting-analysis.md#files-inside-files), by their bytes.

## What YARA scans

The `Java_*` rules see one class at a time, so a rule matches only when its pieces are in one class.

## Limits

- Reading is [limited](../security/program-reader-limits.md), and the classes a launcher starts are read first.
- Classes not read make the archive **Analysis incomplete** at `medium`, not clean.
