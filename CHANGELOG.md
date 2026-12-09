# Changelog

All notable changes to LastLogon are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [3.1.0] - 2026-12-09

This release makes LastLogon stricter about what it connects to and about what it reports as proven. A short name is no longer left to Windows to resolve with LLMNR or NetBIOS, which anyone on the network can answer, and an IP address is no longer accepted. **Forensic case** and `LastLogon.Cli` no longer report a case as clean when part of it could not be read or was not acquired, and they read damaged or hostile evidence with more care. The published executable is built without the `evtx` library from this release on, so it does not read binary `.evtx` files itself (the README says how to convert them); the records of such files did not reach the timeline in 3.0.0 either. This is a minor version and not a patch because `LastLogon.Cli` has two new exit codes, 3 and 4, and because an IP address, or a short name that cannot be completed with a DNS domain, is refused where 3.0.0 connected to it.

### Security

- **Forensic case** and `LastLogon.Cli acquire` connect to a computer the way every other lookup does. The name has to be a host name, a short name is completed with the DNS domain, and the bundle records the path that was read, which names the computer the way it was connected to. They used to connect to the name as it was typed, so a short name was resolved by Windows with LLMNR or NetBIOS, which anyone on the network can answer, and the credentials of the operator went to whoever answered. A test now fails when code outside `ComputerTarget` builds the path of a computer or connects to it. `LastLogon.Cli` checks the names it is given.
- A short name that cannot be completed with a DNS domain is refused in every lookup (profile scan, event log, port check, Open folder). It used to be connected to as it was. The connection test no longer tries the short name unless Short name is selected, and the line under the names says when no domain was found.
- An IP address is not accepted as a computer name, and neither is a name under `ipv6-literal.net`, which Windows turns into the IPv6 address it spells without asking DNS. A connection to an address cannot use Kerberos, so it would send the credentials as an NTLM exchange to whatever answers there.
- **Load from AD…** leaves out names with a dot, which a computer in AD does not have, and says how many it left out. A computer object named like a host somewhere else would otherwise have been connected to.
- The DNS domain of the computer comes from the domain it is joined to and from its own DNS suffix, as intended. The lookup of the suffix failed every time, so the `USERDNSDOMAIN` variable of the user, or the domain that DHCP hands out, was used instead. Both can be set by someone else, and neither is used any more.
- The self-contained build no longer packs the native WPF libraries into the executable. They were extracted to a folder under `%TEMP%` at every start, and the program runs with the administrator token, so any program of the user could have a library of its own loaded with administrator rights. The five libraries are now next to `LastLogon.exe`: keep the folder where only administrators can write.
- The two optional packages (`evtx` and `Registry`) are pinned to the exact version, and their hashes are recorded in `packages.ez.lock.json`. `NuGet.config` restores from nuget.org only, and every package has to come from the source that is mapped to it.
- A binary `.evtx` file is held against itself when the project is built with `-p:UseEzEvtx=true`. The library that reads the records left out, without a word, a log that was cut short, a chunk that was wiped, a record that was changed and a header whose checksum was changed: a copy of a log that was cut by 3 MB read as a smaller log with no problem, and the case looked complete. The checksum of the header, the checksums of every chunk, the records of every chunk (walked one by one) and the number of records that the library read against the number that the chunks hold are now checked, and a problem is an integrity finding. This was tried on real logs: it found nothing in clean exports and in a live log that was still being written, and found the damage in copies from a volume shadow that Windows itself calls corrupt (in one of them the library had left out 107 records), in logs that were cut or wiped, and in a log that the library read twice.
- A character that shows as nothing and that no script needs (zero width space, word joiner, soft hyphen, the Hangul fillers, a byte order mark inside text, a blank braille pattern, the combining grapheme joiner, the Unicode tag characters that carry text nobody sees) is shown as a replacement character, like the control characters, so that an account with one of them in its name cannot pass for the account without it. The joiners that Persian and emoji need, the variation selectors, the direction marks and the tags that end a flag emoji are kept.
- The names in `manifest.json` (case, host, paths, `acquiredBy`, and what was not acquired) and the names of the folders and files of a folder case are made printable when they are read, because they are shown as the host of an event and in the text of a finding, and a bundle can come from anybody. A path that this changes names a file that is not there, which is a finding, and never opens a different file. An empty entry in the lists of a manifest is a malformed manifest with an error that says so, and not a crash.
- The manifest records what was asked for and could not be acquired (a locked log, an offline computer, a refused name), in a new list `notAcquired`. A bundle that is analyzed again, by `analyze`, by `verify` or by Open in the window, says so, where before the gap was known only to whoever ran the acquisition, and a bundle without its Security log read as complete and verified. `verify` exits with 4 for such a bundle. A manifest from 3.0.0 has no list and says nothing either way.
- The README says that `evtx` depends on ServiceStack.Text, which is published under ServiceStack's own terms (limited, non-transferable and revocable, so not a free software licence), that every build with `-p:UseEzEvtx=true` contains it, and that it cannot be left out because no record of a binary `.evtx` file is read without it. **The published executables are built without `-p:UseEzEvtx=true` from this release on** (`Registry` stays); the 3.0.0 executables contain ServiceStack.Text. The README says how to read a bundle's binary `.evtx` files with such an executable: verify the bundle, then convert each file to XML with `Get-WinEvent`, which keeps every character, and not with `wevtutil`, which writes the text in a code page and loses characters. The message for a binary log that a build cannot read, and the one for an XML export that is not valid in its encoding, now say so.
- The README also says how to turn off the multicast name resolution (LLMNR, NetBIOS, mDNS) that can answer a name which DNS does not know, and which names are looked up that way: a single label, and one name in front of `.local`.

### Fixed

- **Binary `.evtx` files read by the optional `evtx` backend never reached the timeline.** The XML that the library renders has no namespace on the Event element, and the normalizer rejected every record ("Event XML is missing &lt;System&gt;"): none of the 76,000 records of real logs that were tried was read. The library also writes the time without a zone and escapes every text twice, so a command line with `&amp;` in it read as `&amp;amp;`. These three are repaired, and the result was compared with the XML that Windows renders for the same records: the fields that the timeline uses are the same. What the library does to a value with line breaks (a comma and a space in place of each), to a list, to hexadecimal numbers, to times and to GUIDs cannot be repaired, and is described in the README. A test ties the repair to the version of the package that it was written for.
- **Forensic case** no longer reports a case as clean when it could not be read or was not complete. A binary `.evtx` in a build without the parser, an empty artifact, a Security or System log without events, a damaged XML file, an artifact that makes the reader fail and a host that could not be acquired (offline, access denied, a log in use) are now integrity findings, and one hostile artifact no longer ends the analysis of the others. The banner is green only for a bundle with a `manifest.json` that lists artifacts and that was read completely, and a folder without `manifest.json` says "INTEGRITY UNKNOWN". The parse warnings are in the tooltip of the banner and in the status line.
- A control character in an event, for example in the name of a failed logon, made the reader of an XML export give up on every event after it. Control characters, characters that reorder or split text and unpaired surrogates are shown as visible characters instead (the escape character as U+241B) wherever they come from: written out in the XML or as a character reference. The events after them are read.
- The encoding of an XML export is found from its byte order mark or its declaration, and Windows code pages such as `windows-1252` are available. A byte order mark decides, whatever the declaration says (a file with the mark of UTF-8 and the declaration `windows-1252` used to have its bytes replaced without a word). A byte that is not valid in that encoding (in UTF-8, in `us-ascii`, in `shift_jis` and in the other single-byte and multi-byte encodings) is an integrity finding, and the rest of the export is not read. Such a byte used to be replaced by `?`, by a replacement character or by a character of the encoding, which silently changed the name of an account. An export that names an encoding that this program does not know is read as UTF-8 and reported, and so is an export in which no element was found, which is what a declaration of another encoding than the bytes are in turns it into. In UTF-16 a surrogate on its own is still shown as a replacement character, and the export is read on.
- An event with the time `0001-01-01` made the check for a clock that was set back fail with an exception, which ended the whole analysis.
- `LastLogon.Cli` prints every line with such characters replaced, because it prints what the evidence says and a terminal carries out control characters: the escape character could erase the line that says the integrity is not OK.
- `LastLogon.Cli analyze` and `correlate` print the integrity banner and the problems that came up while reading. `verify`, `analyze` and `correlate` exit with 3 when a finding is critical, and `verify`, `analyze`, `correlate` and `acquire` exit with 4 when nothing is critical but nothing proves the case either (no `manifest.json`, a manifest without artifacts, a log that could not be read, a host that was not acquired). `acquire` has `--short-names`, for a computer that has no DNS domain to complete a short name with.

## [3.0.0] - 2026-12-04

This is a new major version because LastLogon is now published for 64-bit x64 Windows only: there are no x86 or ARM64 builds any more. It also adds a fourth lookup, **Forensic case (DFIR)**, and a command-line tool for the same work.

### Added

- **Forensic case (DFIR)** lookup. **Acquire from computers…** copies the Security, System, User Profile Service and Remote Desktop event logs of each computer, read-only over its `C$` share, into an evidence folder, records the SHA-256 hash of each file in `manifest.json`, and analyses them. **Open bundle / folder…** analyses an evidence folder made earlier, or a folder of `.evtx`, `.xml` or `.reg` files.
- The analysis rebuilds sessions (account, source address, whether it was Remote Desktop, start, end and why it ended) and lists integrity findings: a cleared Security or System log, gaps in the event record numbers, long silent stretches, a clock that went back, and an evidence file that is missing or whose hash no longer matches. A banner above the tables shows how serious the findings are. **Export** writes `timeline.csv`, `timeline.jsonl`, `integrity.json` and `sessions.json` to a folder.
- `LastLogon.Cli`, a command-line tool with `acquire`, `verify`, `analyze` and `correlate`. `correlate` lists which computers an account or a source address reached, in order, and groups bursts of failed logons.
- Binary `.evtx` files and registry hives are read with Eric Zimmerman's `evtx` and `Registry` libraries (MIT). They are included when the project is built with `-p:UseEzEvtx=true -p:UseEzRegistry=true`, as the published executables are. Without them, only event XML and `.reg` exports can be analysed.
- `scripts/domain-probe.ps1`, a read-only PowerShell probe that checks on a few real computers what the tool can reach with and without elevation, and can save anonymised snapshots.

### Changed

- Each computer is first checked with a connection to port 445 (profiles) or 135 (event logs) that gives up after 1.5 seconds. A computer that is off or behind a firewall is reported as Offline at once instead of holding a scan slot for 20 to 45 seconds.
- The window opens without waiting for the domain name to be looked up. A lookup that fails, for example before the VPN is connected, is tried again later instead of being kept for the session.
- In By computer, the access lists of the profile folders and the login records are read at the same time, and each event log is read over one connection instead of several.
- When a list of computers is scanned, a computer that denies access is no longer tried under both of its names (the "Tried:" detail). That check now runs only when one computer is scanned, so it cannot slow down a long list.
- **Load from AD…** leaves out disabled computer accounts. An OU typed without its `DC=` part is completed with the domain's, and an OU name that contains `;` or `+` is refused.
- Computer names may contain underscores. `localhost` is used as it is instead of being completed with the domain name.
- Logon history opens with the last three days as its range, unless you have changed the range.
- In Logon history, the **Local** and **Domain** filters leave out computer accounts (names ending in `$`). **Local** now finds local accounts on a computer entered by its full name or with a name longer than 15 characters. Lock, unlock and logoff events (4800, 4801, 4647), which carry no logon type, count as Interactive.
- Dates and day counts in the tables and the CSV export look the same whatever the language settings of Windows, and Days ago is never negative.
- The window has a fixed smallest height again (560, or the height of the screen if that is less) instead of one that follows its content.
- An event whose ID or a numeric field cannot be read is reported with the name and value of that field.

### Removed

- The x86 and ARM64 builds and their publish profiles.
- The MSIX packaging files (`Package.appxmanifest` and its logos) and the MSIX tooling in the project, which were not used, and the unused `MainWindow.xaml` and `LookupWindow.xaml`.
- `docs/publishing.md`. The README lists the two publish commands.
- The NuGet lock files.

## [2.0.0] - 2026-11-16

This is a new major version because the tables of By computer and By user have different columns: **Last profile activity** is now **Last logout**, the Source column is gone, and Last login and Logged in now are new. The CSV export keeps its seven columns in their old order and adds five after them.

### Added

- **Last login**, **Logged in now** and **Last logout** columns in By computer and By user. They come from the login and logout records in each computer's System and User Profile Service event logs, which Windows writes without an audit policy. A user who is logged in shows for how long, is listed first, and is never marked stale.
- A user with no login record shows "Before <date>", the date the computer's logs begin, instead of an old time from the profile file.
- The CSV export and Copy have `LastLogin`, `LoggedInNow`, `LoggedInSince`, `LastLogout` and `RecordsBegin` columns after the old ones. `Source` can now be `LoginRecords`.
- The status line says how many users are logged in now.

### Changed

- **Last profile activity** is now **Last logout**. For a user who is logged in it used to show the logout before the current session, which looked like their last activity.
- A row that rests on the time of the profile file, because the login records could not be used, says **Approximate** and gives the reason.
- By computer and By user need the *Remote Event Log Management* firewall rules on the target computers to show login times. Without them the lookups work as before and say why.
- To tell who is logged in, the tool briefly opens each profile's `NTUSER.DAT` for reading and reads the access list of each profile folder. It still changes nothing, and it does not open the file of a user whose records say they logged out.
- The table has no Source column; the Details column says what a row rests on. The window opens wider.

## [1.1.0] - 2026-11-13

### Fixed

- The label of the **Scan** button nearly vanished while the pointer was over it or it was pressed (white on pale blue, 1.3:1). The button now shades the system highlight colour, so the text stays readable in every state.
- **Logon history** was cut off at the default window size: the selected event and the state of each computer were pushed below the bottom of the window. The window can no longer be made smaller than its content needs, and both panes show their rows at the default size.
- By user at the smallest window size left room for about one row. Every lookup now keeps at least five rows visible.
- A missing or invalid computer name, a missing username and a bad time range are shown beside their field, in Logon history as well, and the cursor moves there. The message no longer repeats in the status line, no longer stays behind after the input is fixed, and nothing on the window moves when it appears.
- The "stale after" box could show a number that the table was not using. It accepts digits only, marks a value it cannot use, and puts the number in use back when it loses focus.
- Text was cut off with no way to read it. The last column of each table now takes the width that is left, long messages wrap in the two panes of Logon history, and the full message of a selected profile row is shown under the table. Logon history fits its eight columns without scrolling sideways.
- A computer or user name too long for its column was cut off with nothing to show it. It now ends in an ellipsis, and a tooltip shows the whole name. A long tooltip wraps instead of running off the screen.
- Rows of one lookup no longer appear under another. By computer and By user keep their own rows and their own status line.
- The progress bar pushed the "Stale after" box aside when a scan started. It now sits beside the status line, which says how far the scan has got.

### Changed

- **LastLogon now needs the .NET 10 Desktop Runtime**, where it needed .NET 8 before. A computer that has only the .NET 8 runtime can no longer start it, so install .NET 10 there first. The self-contained build needs no runtime. Microsoft ended support for .NET 8 on 10 November 2026. Building from source needs the .NET 10 SDK.
- **Scan** and **Cancel** moved to the top right, beside the choice of lookup, so that they stay in the same place in every lookup. Esc cancels a running scan.
- The cursor starts in the first input. In the Tab order the inputs come first and the dropdown that sets how a computer is addressed comes after them. The Active Directory dialog opens with its first field ready.
- The table says "NTUSER.DAT", "OK", "Access denied" and "No profile" instead of the names of internal values. A row whose time came only from the folder says "Approximate" instead of "OK".
- A stale row is also marked "Yes" in its own **Stale** column, so it does not depend on seeing a colour. In a High Contrast theme the notes, errors, borders, buttons and table highlights use the system colours.
- Counts read "1 computer" and "2 computers" instead of "computer(s)", and the status line of a running scan reads "Scanning… 3 of 12 computers". The status line is no longer small grey text.
- Failure messages in Logon history say what is missing: the permission to read the Security log, or the *Remote Event Log Management* firewall rules.
- A computer name that is not valid is named in the message.
- Dropdowns match the text boxes beside them: white, the same border colours and the same height. The dropdown that sets how a computer is addressed no longer sits against the edge of the computer box. It moved to the line under the box that says which account the scan runs as, with an "Address as" caption.
- The window opens taller.
- Buttons, text boxes, dropdowns, tables and groups share one flat look. Every control is 28 units high, every button is the same width, and they all use one outline colour. The grey gradient buttons, the black grid lines of Logon history and the stock blue rows are gone. A row under the pointer or selected is light blue in both tables, and grey while the table does not have the keyboard.
- Column headings start where the text of their column starts instead of being centred over it, and the numbers (Days ago, Event ID) are right-aligned. The sort arrow is a small grey triangle after the heading.
- Spacing follows a 4-unit grid, with the same margin on every side of the window. The window title is always "LastLogon" instead of changing with the lookup. The choices of lookup say "computer" instead of "PC" and keep their explanation in grey. "Stale after (days)" reads "Mark stale after (days)".
- Before a scan, the empty table says what it will hold for the lookup you are in, and so do the two panes under the events of Logon history.
- **Import .txt…** is now **Load from file…** and **From AD…** is **Load from AD…**. Both are in Logon history as well as By user. They replace the list in the box, and Ctrl+Z in the box brings the old list back. A file with no names, or an empty answer from the directory, leaves the list alone. A name that cannot be used is shown beside the box as soon as the list is loaded, and the status line says how many computers came in and from where. A directory search can be cancelled from any lookup.
- The Active Directory dialog has the same look and **Load** as its main button. It checks the form of the OU name before it closes, so a mistake is shown beside the box instead of in the status line of the window behind it.

### Added

- Click a column heading of the profile table to sort it.
- Ctrl+C in the profile table, a right-click menu (copy rows, copy the computer name, open the profile folder) and a double-click that opens the profile folder.
- Copy and Export CSV say what they did and follow the sort order of the table. They are off when there is nothing to copy.
- A note under the inputs of By computer and By user that says what "last profile activity" is.
- A hint under the computer box that says what to type while the box is empty.
- An icon for the program, in the title bars, the taskbar and the file.

## [1.0.1] - 2026-11-13

### Removed

- The **Test connection** button and its status line. The connection check still runs automatically when an access-denied row needs to show which address each name resolves to.

### Added

- `LICENSE`: GNU General Public License version 3 or later. The 1.0.0 download did not include it.
- `README.md`, with a sample screenshot, the lookup modes, requirements, download and build instructions.

## [1.0.0] - 2026-11-12

First release.

### Added

- **By computer**: every user profile on a PC with its last profile activity, newest first.
- **By user**: the PCs from a list that have a profile for one user. Every computer checked gets a row, and the status line gives the totals.
- **Logon history**: logon, logoff, lock, unlock, failed-logon and special-logon events from the remote Security log, with account and logon-type filters, event details and CSV export.
- Access-denied rows show the address each computer name resolves to, so a refused account can be told apart from a name that reaches a different computer.
- Copy, CSV export and Open folder for profile rows, and stale-profile highlighting.
- An AD-based computer list and import from a text file.

### Fixed

- Pressing Enter during a running scan no longer starts a second scan, and Cancel reaches the scan that is running.
- One unreadable profile folder no longer hides the other profiles on the same computer.
