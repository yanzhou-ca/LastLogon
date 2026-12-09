# LastLogon

A Windows tool for support staff. It answers three questions about remote computers:

- **Who used this computer, and when?**
- **Which computers did this user use?**
- **Who is logged in right now, and since when?**

![By user mode, with made-up data](docs/images/sample-by-user.png)

The screenshot uses made-up computer names, a made-up domain and a made-up user.

## Lookup modes

- **By computer:** every user profile on a computer, with the user's last login, whether the user is logged in now and since when, and the last logout. Users who are logged in come first, then the newest.
- **By user:** the computers from a list that have a profile for one user, with the same facts for each. Every computer checked gets a row: a profile found, no profile, or the reason it could not be checked. The status line gives the totals and how many computers the user is logged in on, for example `Done. 6 computers checked: 3 with a profile, 1 without, 2 could not be checked. Logged in now on 1 computer.`
- **Logon history:** logon, logoff, lock, unlock, failed-logon and special-logon events from the remote Security log. You can filter by account and logon type, select an event to see all its fields, and export to CSV.

Access-denied rows also show the address each computer name resolves to. That separates a refused account from a name that reaches a different computer.

In **By user** and **Logon history** you type or paste the computer names, or fill the box with **Load from file…** (a text or CSV file) or **Load from AD…** (a name prefix and an optional OU). Loading replaces what is in the box, and Ctrl+Z in the box brings it back.

Working with the results:

- Select a row to read its full message under the table. Rows that are long are cut off in the table itself, and a tooltip shows the whole of a long computer or user name.
- Click a column heading to sort, and click it again to reverse the order.
- Double-click a profile row, or right-click it, to open the profile folder or copy the computer name.
- **Copy** and Ctrl+C copy the selected rows, or every row when none is selected. **Export CSV** writes every row. Both follow the order the table is sorted in.
- Esc cancels a scan that is running.

## Read the results with care

- **Last login** and **Logged in now** come from the login and logout records in each computer's System and User Profile Service event logs. Windows writes them without an audit policy, and keeps them only as far back as the logs go: `Before 2026-05-12` means no login since the logs begin on that date, and `Yes, over 185 days` means a user who has been logged in since before they begin. Whether a user is logged in is settled by whether Windows holds the profile open. A service or scheduled task that runs as a user holds the profile open too, so a service account can show as logged in.
- A row marked **Approximate** rests on the time of the profile file (`NTUSER.DAT`, which Windows writes at logoff) because the login records could not be used. Its Details say why: the logs could not be read, hold no login or logout record at all, or could not be matched to the profile folder. For someone who is still logged on, that time is the previous logoff, not the current time.
- **A missing record is not proof** that a user never used a computer. Profiles get cleaned up, folders can carry a domain suffix, and event logs are overwritten.

## Requirements

- Windows 10 or 11, 64-bit.
- The **.NET 10 Desktop Runtime** for the framework-dependent download (~0.4 MB). Microsoft supports .NET 10 until 14 November 2028. The self-contained `standalone-win-x64` build (~60 MB) bundles the runtime. It is `LastLogon.exe` and five native WPF libraries that have to stay next to it.
- Run the tool as an administrator. The account you use needs administrator rights on each target computer.
- For the login times in **By computer** and **By user**, the target computers need the *Remote Event Log Management* firewall rules enabled. No audit policy is needed. Without the rules both lookups still work and show what they showed before, with the rows marked Approximate and the reason in Details.
- For **Logon history**, the same firewall rules, and logon auditing turned on.

## Download

Get the latest build from the [Releases](https://github.com/yanzhou-ca/LastLogon/releases) page. Check the file against the SHA-256 value published with the release.

The executable is not code-signed, so Windows SmartScreen may warn the first time you start it.

## Build and publish

You need the .NET 10 SDK on Windows (x64).

```powershell
dotnet build LastLogon.slnx -c Release
dotnet test LastLogon.Tests/LastLogon.Tests.csproj

# Framework-dependent single file (~0.4 MB) -> publish\win-x64\LastLogon.exe
dotnet publish LastLogon.csproj -c Release -p:Platform=x64 -r win-x64

# Self-contained (~60 MB, no runtime needed) -> publish\win-x64-standalone\ (LastLogon.exe and five native WPF libraries)
dotnet publish LastLogon.csproj -c Release -p:PublishProfile=standalone-win-x64

# Generate SHA-256 hash for GitHub Release notes
Get-FileHash publish\win-x64\LastLogon.exe -Algorithm SHA256
```

Add `-p:UseEzEvtx=true` and `-p:UseEzRegistry=true` to a build or publish command to include Eric Zimmerman's `evtx` (it reads binary `.evtx` files) and `Registry` (it reads registry hives) libraries. **Forensic case** needs them to read those files. Without them it reads only event XML and `.reg` exports, and its integrity banner says that a log could not be read. The published executables are built with `-p:UseEzRegistry=true` and without `-p:UseEzEvtx=true`, for the reason in the next paragraph. The versions of the two packages and their hashes are recorded in `packages.ez.lock.json`; add `-p:RestoreLockedMode=true` to make a restore fail when a package is not the one that was recorded. Packages come from nuget.org only (`NuGet.config`).

**Licence of `evtx`.** `evtx` is MIT, but it depends on `ServiceStack.Text`, which is published under [ServiceStack's own terms](https://servicestack.net/terms): a limited, non-transferable licence that ServiceStack can revoke, which is not a free software licence and cannot be combined with GPL code that you pass on. The default build does not contain it, and neither do the published executables, which are built without `-p:UseEzEvtx=true`. A build from source with the flag does. It cannot be left out of such a build: without it no record of a binary `.evtx` file can be read. Read those terms before you share a binary that you built with the flag. (The 3.0.0 executables were built with the flag and contain it.)

**Binary `.evtx` files and the published executables.** They can `acquire` a bundle and `verify` its hashes, but they cannot read the binary `.evtx` files in it, and the integrity banner says so. (`acquire` therefore exits with 4 even when everything was acquired: the bundle is complete, and `verify` says so with 0.) To analyse the logs, run `LastLogon.Cli verify` on the bundle first, then convert each file to XML in PowerShell, keeping the file name and giving it `.xml` in place of `.evtx` (the name tells which log it is), and analyse a folder that holds the XML files of one computer, with one folder for each computer (the name of the folder is the name of the computer):

```powershell
& { '<Events>'; Get-WinEvent -Path .\Security.evtx -Oldest -ErrorAction Stop | ForEach-Object { $_.ToXml() }; '</Events>' } | Out-File -Encoding utf8 Security.xml
```

This keeps every character and takes about 16 seconds for 20,000 events. `-ErrorAction Stop` makes a record that cannot be read end the export, so that the file has no closing tag and the reader says so; without it `Get-WinEvent` writes the error to the error stream and goes on, and the record is missing from the file without a word. Do not use `wevtutil qe ... /f:xml >` instead: it writes the text in the code page of the console, with no declaration to say so, and loses the characters that the code page does not have, and the reader stops at the first byte that is not valid UTF-8. A folder of XML files has no `manifest.json`, so its integrity banner says that nothing proves it unchanged; the hashes of the bundle that you verified are that proof. To read binary files directly, build from source with the flag.

**What the optional `evtx` library does to a record.** The XML that it renders is not the XML that Windows renders. The project repairs the three differences that stopped records from being read or changed their text (the Event element has no namespace, the time has no zone, and every text is escaped twice), and checked the result against the XML that Windows renders for the same records, on about 76,000 records of real Security, System, Application, PowerShell and Windows Update logs. The fields that the timeline uses were the same. What cannot be repaired stays as the library leaves it: a line break in a value is written as a comma and a space (so a script block or a list of privileges is not exact), a value that is a list is joined with commas, hexadecimal numbers have upper-case digits, and times and GUIDs have another form. Read the XML that Windows renders, with the command above, when the exact text of a value with line breaks matters.

## Project layout

- `LastLogon.Core/`: scanning, port pre-checks, event-log reading and filtering logic, with no user interface.
- `ScanWindow.xaml` and `ScanWindow.xaml.cs`: the WPF window (`AdDialog.xaml` for Active Directory search, `Styles.xaml` for shared styling).
- `LastLogon.Tests/`: unit tests.
- `scripts/domain-probe.ps1`: read-only domain verification probe and anonymized snapshot collector.

## Behaviour and limits

- The tool only reads. It changes nothing on the computers it checks. To see whether a user is logged in it briefly opens that profile's `NTUSER.DAT` for reading and closes it again, and it reads the access list of each profile folder to match the login records to the folder. It does not do the first for a user whose records say they logged out.
- The login records of a computer are read under a time limit of their own (10 seconds), and at most 20,000 records are read from each log.
- It uses the Windows identity you run it under. It stores no credentials.
- It connects to the computers you name with that identity, and a connection that falls back to NTLM hands the credentials to whatever answers. So it accepts host names only. An IP address is refused, and so is a name under `ipv6-literal.net`. A short name is completed with the DNS domain of your computer, and refused when that domain is not known; **Short name** (`--short-names` in `LastLogon.Cli acquire`) uses the name as it is, and Windows then resolves it in a way that anyone on the network can answer. **Load from AD…** leaves out names with a dot. A full name is used as you typed it, so enter only names that you trust.
- Windows looks up a name that DNS does not know with LLMNR and NetBIOS when it has a single label, and with multicast DNS when it is one name in front of `.local`, such as `printer.local`; a name like `ws01.corp.local` is not looked up that way. Anyone on the network can answer those. LastLogon completes short names to stay clear of the first two, and a name that you type in full is used as you typed it, so a `host.local` can be answered by multicast DNS. On the computer that runs LastLogon, turn these protocols off: the policy **Turn off multicast name resolution** (DNS Client), NetBIOS over TCP/IP in the adapter settings, and multicast DNS (set `EnableMDNS` to 0 under `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`, or block inbound UDP 5353 in the firewall).
- Run it from a folder that only administrators can write to, for example under `%ProgramFiles%`. It runs with the full administrator token, so a library or program that a standard user can put next to it would run with administrator rights.
- **Forensic case** reports integrity as OK only for a bundle with a `manifest.json` that lists artifacts, whose artifacts match their hashes and were all read, and whose hosts were all acquired. A log that could not be read, an empty Security or System log, a host that was not acquired and a folder without `manifest.json` are not reported as clean. The manifest records what was asked for and could not be acquired (a locked log, an offline computer), so `analyze`, `verify` and the window say so whenever the bundle is read again, and not only on the day it was made; a bundle from 3.0.0 has no such list and says nothing either way. In a build with `-p:UseEzEvtx=true`, a binary `.evtx` file is also held against itself, because the library that reads the records leaves out without a word what it cannot read: the checksum of its header, the checksums of each chunk, the records of each chunk walked one by one, and the number of records that the library read against the number that the chunks hold. This found nothing in clean logs and in a live log that was still being written, and found the damage in copies from a volume shadow that Windows calls corrupt, in a log that was cut or wiped, and in records that the library had left out. A file that was rewritten with every number put right cannot be found this way; the gaps in the record identifiers can show it. `LastLogon.Cli` exits with 3 when `verify`, `analyze` or `correlate` finds a critical problem, such as a cleared log, and with 4 when nothing is critical but nothing proves the case either, such as a log that was not acquired.
- The text of the evidence is chosen by whoever produced it, so it is shown, and never carried out. Control characters, characters that reorder text and characters that show as nothing (a zero width space, a soft hyphen, a Hangul filler, a blank braille pattern, the Unicode tag characters that carry text nobody sees) are shown as a replacement character, which keeps one name from passing for another. The joiners that Persian and emoji need, the variation selectors, the direction marks and the tags that end a flag emoji are kept. This holds for the events, for the names in `manifest.json` and for the names of the folders of a case. The bundle itself keeps the artifacts exactly as they were read.
- Each computer gets a time limit, and a scan returns at most 50,000 events per computer. A partial result is marked as such.

## Status

Copyright (C) 2026 Yan.

LastLogon is free software, licensed under the [GNU General Public License, version 3 or later](LICENSE). You may use, study, change and share it under those terms. The program comes with no warranty.
