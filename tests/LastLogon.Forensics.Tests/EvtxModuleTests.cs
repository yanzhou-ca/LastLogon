using System.Text;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Evtx;

namespace LastLogon.Forensics.Tests;

internal static class EvtxModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Evtx: normalizes Security 4624, 4648, and 1102 accurately", () =>
        {
            const string xml = """
                <Events>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Security-Auditing" />
                      <EventID>4624</EventID>
                      <EventRecordID>101</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:00:00.0000000Z" />
                      <Channel>Security</Channel>
                    </System>
                    <EventData>
                      <Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data>
                      <Data Name="TargetUserName">jdoe</Data>
                      <Data Name="TargetDomainName">CORP</Data>
                      <Data Name="TargetLogonId">0x99a1</Data>
                      <Data Name="LogonType">10</Data>
                      <Data Name="IpAddress">10.1.2.3</Data>
                    </EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Security-Auditing" />
                      <EventID>4648</EventID>
                      <EventRecordID>102</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:05:00.0000000Z" />
                      <Channel>Security</Channel>
                    </System>
                    <EventData>
                      <Data Name="SubjectUserName">jdoe</Data>
                      <Data Name="TargetUserName">admin2</Data>
                      <Data Name="TargetServerName">DC-01.corp.local</Data>
                    </EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Eventlog" />
                      <EventID>1102</EventID>
                      <EventRecordID>103</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:10:00.0000000Z" />
                      <Channel>Security</Channel>
                    </System>
                    <UserData>
                      <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
                        <SubjectUserSid>S-1-5-21-1-2-3-500</SubjectUserSid>
                        <SubjectUserName>Administrator</SubjectUserName>
                        <SubjectDomainName">CORP</SubjectDomainName>
                      </LogFileCleared>
                    </UserData>
                  </Event>
                </Events>
                """;
            // Fix typo in XML test literal above cleanly
            var cleanXml = xml.Replace("<SubjectDomainName\">", "<SubjectDomainName>");
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(cleanXml));
            var reader = new XmlEvtxRecordReader();
            var entries = reader.ReadEvents(ms, "PC-01", "Security", "sha-1")
                .Select(ForensicEventNormalizer.Normalize)
                .ToList();

            TestAssert.Equal(3, entries.Count);
            TestAssert.Equal(ForensicEventCategory.LogonSuccess, entries[0].Category);
            TestAssert.Equal("10.1.2.3", entries[0].SourceIp);
            TestAssert.Equal(10, entries[0].LogonType);
            TestAssert.Equal(ForensicEventCategory.ExplicitCredentials, entries[1].Category);
            TestAssert.Equal("DC-01.corp.local", entries[1].TargetServerName);
            TestAssert.Equal(ForensicEventCategory.LogCleared, entries[2].Category);
            TestAssert.Equal("Administrator", entries[2].AccountName);
        });

        runner.Test("Evtx: a control character in one event does not hide the events after it", () =>
        {
            // The name of a failed logon is typed by whoever tries, and Windows writes it into the event as it is.
            // XML 1.0 does not allow the escape character, written out or as a character reference.
            var xml = $"""
                <Events>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <EventID>4624</EventID><EventRecordID>1</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>Security</Channel>
                    </System>
                    <EventData><Data Name="TargetUserName">alice</Data></EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <EventID>4625</EventID><EventRecordID>2</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:01:00Z" /><Channel>Security</Channel>
                    </System>
                    <EventData><Data Name="TargetUserName">intr{'\u001b'}uder</Data></EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <EventID>4625</EventID><EventRecordID>3</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:02:00Z" /><Channel>Security</Channel>
                    </System>
                    <EventData><Data Name="TargetUserName">intr&#x1B;uder2</Data></EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <EventID>4624</EventID><EventRecordID>4</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:03:00Z" /><Channel>Security</Channel>
                    </System>
                    <EventData><Data Name="TargetUserName">bob</Data></EventData>
                  </Event>
                </Events>
                """;

            var warnings = new List<string>();
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            var entries = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-CC", "Security", "sha-cc", warnings.Add)
                .Select(raw => ForensicEventNormalizer.TryNormalize(raw, warnings.Add))
                .ToList();

            TestAssert.Equal(4, entries.Count(entry => entry is not null));
            TestAssert.Equal(0, warnings.Count);
            // The character stays in the record where it can be seen, as its control picture: when it was written
            // out and when it was a character reference, which the XML parser turns into the character itself.
            TestAssert.Equal("intr\u241buder", entries[1]!.RawFields["TargetUserName"]);
            TestAssert.Equal("intr\u241buder2", entries[2]!.RawFields["TargetUserName"]);
        });

        // XML lets a character reference name a surrogate on its own, which no text can hold. The writer that
        // serializes the event refuses it, and one such event must not end the analysis of the case.
        runner.Test("Evtx: an event with an unpaired surrogate in a character reference is skipped and the others are kept", () =>
        {
            const string head = "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>4624</EventID><EventRecordID>";
            var xml = "<Events>"
                + head + "1</EventRecordID><TimeCreated SystemTime=\"2026-11-15T08:00:00Z\" /><Channel>Security</Channel></System><EventData><Data Name=\"TargetUserName\">alice</Data></EventData></Event>"
                + head + "2</EventRecordID><TimeCreated SystemTime=\"2026-11-15T08:01:00Z\" /><Channel>Security</Channel></System><EventData><Data Name=\"TargetUserName\">a&#xD800;b</Data></EventData></Event>"
                + head + "3</EventRecordID><TimeCreated SystemTime=\"2026-11-15T08:02:00Z\" /><Channel>Security</Channel></System><EventData><Data Name=\"TargetUserName\">bob</Data></EventData></Event>"
                + "</Events>";

            var warnings = new List<string>();
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            var entries = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-SG", "Security", "sha-sg", warnings.Add)
                .Select(raw => ForensicEventNormalizer.TryNormalize(raw, warnings.Add))
                .Where(entry => entry is not null)
                .ToList();

            TestAssert.Equal(2, entries.Count);
            TestAssert.Equal("bob", entries[1]!.RawFields["TargetUserName"]);
            TestAssert.Equal(1, warnings.Count);
        });

        runner.Test("SafeText: shows what must not reach a parser, a terminal or a report", () =>
        {
            // The escape character starts a terminal command, U+009B does the same on a terminal that reads
            // eight-bit controls, and U+202E turns the text after it around.
            TestAssert.Equal(
                "a\u241b[31mb\uFFFDc\u2421d\uFFFDe",
                SafeText.Printable("a\u001b[31mb\u009bc\u007fd\u202ee", keepLineBreaks: false));

            // A line break is part of a value in the evidence, and forges a line where a line is printed.
            TestAssert.Equal("x\ny\tz", SafeText.Printable("x\ny\tz", keepLineBreaks: true));
            TestAssert.Equal("x\u240ay\u2409z", SafeText.Printable("x\ny\tz", keepLineBreaks: false));

            // A pair of surrogates is one character; a surrogate on its own is not text.
            TestAssert.Equal("a\U0001F600b", SafeText.Printable("a\U0001F600b", keepLineBreaks: false));
            TestAssert.Equal("a\uFFFDb\uFFFDc", SafeText.Printable("a\uD800b\uDC00c", keepLineBreaks: false));
        });

        // Two names that look the same are two accounts. A character that shows as nothing, and that no script needs,
        // lets a name pass for another one, so it is shown. The joiners and marks that scripts and emoji do need stay.
        runner.Test("SafeText: shows a character that has no shape, so that a name which holds one cannot pass for the plain name", () =>
        {
            TestAssert.Equal("jd\uFFFDoe", SafeText.Printable("jd\u200Boe", keepLineBreaks: false)); // zero width space
            TestAssert.Equal("a\uFFFDb", SafeText.Printable("a\u2060b", keepLineBreaks: false));     // word joiner
            TestAssert.Equal("x\uFFFDy", SafeText.Printable("x\u00ADy", keepLineBreaks: false));     // soft hyphen
            TestAssert.Equal("\uFFFD", SafeText.Printable("\u3164", keepLineBreaks: false));         // Hangul filler, a blank name
            TestAssert.Equal("n\uFFFDm", SafeText.Printable("n\uFEFFm", keepLineBreaks: false));     // a byte order mark inside a name
        });

        runner.Test("SafeText: keeps the joiners and marks that scripts and emoji need", () =>
        {
            const string persian = "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645";    // uses a zero width non-joiner
            const string emoji = "\U0001F469\u200D\U0001F4BB";                            // a zero width joiner between two emoji
            const string rightToLeft = "abc\u200Fdef\u200E";                              // direction marks

            TestAssert.Equal(persian, SafeText.Printable(persian, keepLineBreaks: false));
            TestAssert.Equal(emoji, SafeText.Printable(emoji, keepLineBreaks: false));
            TestAssert.Equal(rightToLeft, SafeText.Printable(rightToLeft, keepLineBreaks: false));
        });

        runner.Test("Evtx: a name with a character that has no shape is shown with a replacement in the timeline", () =>
        {
            var raw = new RawEventXml("PC-ZW", "Security", EventXml(1, "jd&#x200B;oe"), null);

            var entry = ForensicEventNormalizer.Normalize(raw);

            TestAssert.Equal("jd\uFFFDoe", entry.RawFields["TargetUserName"]);
        });

        // The text of the export is read through a decoder of its own, so the encodings that Windows tools write
        // have to be read as they were.
        runner.Test("Evtx: reads an export that is written in UTF-16 with a byte order mark", () =>
        {
            const string xml = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>4624</EventID><EventRecordID>1</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>Security</Channel>
                  </System>
                  <EventData><Data Name="TargetUserName">zoë</Data></EventData>
                </Event>
                """;
            var bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(xml)).ToArray();

            using var ms = new MemoryStream(bytes);
            var entry = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-U16", "Security", "sha-u16")
                .Select(ForensicEventNormalizer.Normalize)
                .Single();

            TestAssert.Equal("zoë", entry.RawFields["TargetUserName"]);
        });

        // In UTF-16 a surrogate on its own is text that the log really holds, and a name that a stranger typed can
        // hold one. It is shown as a replacement character, as everywhere else, and it does not end the export.
        // The library that reads binary .evtx files skips what it cannot read without a word: a log that was cut
        // short, a chunk that was wiped and a header that was changed all read as a smaller log with no problem, and
        // the case then looks complete. So the file is held against its own header.
        runner.Test("Evtx file checks: a file that matches its header has no problem", () =>
        {
            using var file = EvtxFile(chunks: 3);

            TestAssert.Equal(0, EvtxFileChecks.Problems(file, storedChecksum: 7, calculatedChecksum: 7, chunkCount: 3).Count);
        });

        runner.Test("Evtx file checks: a file that is longer than its header counts is not a problem", () =>
        {
            // A log file keeps room for chunks that it does not use yet.
            using var file = EvtxFile(chunks: 3);

            TestAssert.Equal(0, EvtxFileChecks.Problems(file, storedChecksum: 7, calculatedChecksum: 7, chunkCount: 2).Count);
        });

        runner.Test("Evtx file checks: a header whose checksum is not the one that it gives is reported", () =>
        {
            using var file = EvtxFile(chunks: 3);

            var problems = EvtxFileChecks.Problems(file, storedChecksum: 0x1234ABCD, calculatedChecksum: 0x0000FEED, chunkCount: 3);

            TestAssert.Equal(1, problems.Count);
            TestAssert.True(problems[0].Contains("checksum") && problems[0].Contains("1234ABCD") && problems[0].Contains("0000FEED"), problems[0]);
        });

        runner.Test("Evtx file checks: a chunk that was wiped is reported with its number", () =>
        {
            using var file = EvtxFile(chunks: 3, wiped: 1);

            var problems = EvtxFileChecks.Problems(file, storedChecksum: 7, calculatedChecksum: 7, chunkCount: 3);

            TestAssert.Equal(1, problems.Count);
            TestAssert.True(problems[0].Contains("1 of the 3 chunks") && problems[0].Contains("chunk 1"), problems[0]);
        });

        runner.Test("Evtx file checks: a file that was cut short is reported with the first chunk that is gone", () =>
        {
            using var file = EvtxFile(chunks: 3);

            var problems = EvtxFileChecks.Problems(file, storedChecksum: 7, calculatedChecksum: 7, chunkCount: 5);

            TestAssert.Equal(1, problems.Count);
            TestAssert.True(problems[0].Contains("2 of the 5 chunks") && problems[0].Contains("chunk 3"), problems[0]);
        });

        runner.Test("Evtx file checks: the file is read from where it was and left where it was", () =>
        {
            using var file = EvtxFile(chunks: 3);
            file.Position = 123;

            EvtxFileChecks.Problems(file, storedChecksum: 7, calculatedChecksum: 7, chunkCount: 3);

            TestAssert.Equal(123L, file.Position);
        });

        runner.Test("Evtx file checks: records that the library could not parse are reported, lowest number first", () =>
        {
            var skipped = new Dictionary<long, string> { [7] = "bad template", [3] = "bad name" };

            var report = EvtxFileChecks.SkippedRecords(skipped);

            TestAssert.True(report is not null && report.Contains("2 record(s)") && report.Contains("record 3") && report.Contains("bad name"), report ?? "null");
            TestAssert.True(EvtxFileChecks.SkippedRecords(new Dictionary<long, string>()) is null, "no record was skipped");
        });

        runner.Test("Evtx: a surrogate on its own in a UTF-16 export is shown and the export is read on", () =>
        {
            var parts = (EventXml(1, "a|b") + EventXml(2, "bob")).Split('|');
            var bytes = Encoding.Unicode.GetPreamble()
                .Concat(Encoding.Unicode.GetBytes(parts[0]))
                .Concat(new byte[] { 0x00, 0xD8 }) // U+D800, a high surrogate with no low surrogate after it
                .Concat(Encoding.Unicode.GetBytes(parts[1]))
                .ToArray();

            using var ms = new MemoryStream(bytes);
            var warnings = new List<string>();
            var names = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-SURR", "Security", "sha-surr", warnings.Add)
                .Select(ForensicEventNormalizer.Normalize)
                .Select(entry => entry.RawFields["TargetUserName"])
                .ToList();

            TestAssert.Equal(2, names.Count);
            TestAssert.Equal("a\uFFFDb", names[0]);
            TestAssert.Equal("bob", names[1]);
            TestAssert.Equal(0, warnings.Count);
        });

        runner.Test("Evtx: reads an export in the encoding that its declaration names, without a byte order mark", () =>
        {
            const string body = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>4624</EventID><EventRecordID>1</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>Security</Channel>
                  </System>
                  <EventData><Data Name="TargetUserName">zoë</Data></EventData>
                </Event>
                """;

            // UTF-16 without a mark is told by its declaration, and so is a single-byte encoding: read as UTF-8
            // the second one turns the ë of a name into the replacement character, with no warning.
            var utf16 = Encoding.Unicode.GetBytes("<?xml version=\"1.0\" encoding=\"utf-16\"?>" + body);
            var latin1 = Encoding.Latin1.GetBytes("<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>" + body);

            foreach (var bytes in new[] { utf16, latin1 })
            {
                using var ms = new MemoryStream(bytes);
                var entry = new XmlEvtxRecordReader()
                    .ReadEvents(ms, "PC-ENC", "Security", "sha-enc")
                    .Select(ForensicEventNormalizer.Normalize)
                    .Single();

                TestAssert.Equal("zoë", entry.RawFields["TargetUserName"]);
            }
        });

        // The Windows code pages are not part of .NET until a program asks for them, and an export that names one
        // would otherwise be read as UTF-8.
        runner.Test("Evtx: reads an export that names a Windows code page", () =>
        {
            const string body = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>4624</EventID><EventRecordID>1</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>Security</Channel>
                  </System>
                  <EventData><Data Name="TargetUserName">zoë</Data></EventData>
                </Event>
                """;

            // The characters from U+00A0 up are the same in windows-1252 and in ISO-8859-1.
            var bytes = Encoding.Latin1.GetBytes("<?xml version=\"1.0\" encoding=\"windows-1252\"?>" + body);

            using var ms = new MemoryStream(bytes);
            var warnings = new List<string>();
            var entry = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-1252", "Security", "sha-1252", warnings.Add)
                .Select(ForensicEventNormalizer.Normalize)
                .Single();

            TestAssert.Equal("zoë", entry.RawFields["TargetUserName"]);
            TestAssert.Equal(0, warnings.Count);
        });

        // Bytes that are not valid in the encoding of an export are not text. An encoding replaces them by default,
        // with "?" or with a character that is not in the evidence, and then the ë of a name is changed without a
        // word. They are reported instead, and the rest of the export is not read.
        runner.Test("Evtx: text that is not valid in the encoding of an export is reported and never replaced", () =>
        {
            const string body = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>4624</EventID><EventRecordID>1</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>Security</Channel>
                  </System>
                  <EventData><Data Name="TargetUserName">zoë</Data></EventData>
                </Event>
                """;

            // The byte of ë (0xEB) is not valid in UTF-8 and in US-ASCII, and is followed by a byte that cannot
            // complete it in Shift JIS.
            var declarations = new[]
            {
                string.Empty,
                "<?xml version=\"1.0\" encoding=\"us-ascii\"?>",
                "<?xml version=\"1.0\" encoding=\"shift_jis\"?>"
            };

            foreach (var declaration in declarations)
            {
                using var ms = new MemoryStream(Encoding.Latin1.GetBytes(declaration + body));
                var warnings = new List<string>();

                var events = new XmlEvtxRecordReader()
                    .ReadEvents(ms, "PC-BAD", "Security", "sha-bad", warnings.Add)
                    .ToList();

                TestAssert.Equal(0, events.Count);
                TestAssert.Equal(1, warnings.Count);
                TestAssert.True(warnings[0].Contains("not valid in its encoding"), declaration + ": " + warnings[0]);
            }
        });

        runner.Test("Evtx: an export that starts with a byte that is not text is reported and not thrown", () =>
        {
            // 0xEB is not valid in UTF-8 and is the first byte of the document, so it is met before the first node.
            var bytes = new byte[] { 0xEB }.Concat(Encoding.ASCII.GetBytes("<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"/>")).ToArray();

            using var ms = new MemoryStream(bytes);
            var warnings = new List<string>();

            var events = new XmlEvtxRecordReader().ReadEvents(ms, "PC-START", "Security", "sha-start", warnings.Add).ToList();

            TestAssert.Equal(0, events.Count);
            TestAssert.True(warnings.Any(w => w.Contains("not valid in its encoding")), string.Join(" | ", warnings));
        });

        // The text is decoded as the XML reader asks for it, so a byte that is not text can be met between two
        // events or in the middle of one. The events that were read before it are kept.
        runner.Test("Evtx: a byte that is not text late in an export keeps the events before it and is reported", () =>
        {
            var text = string.Concat(Enumerable.Range(1, 300).Select(id => EventXml(id, "user" + id))) + EventXml(301, "zoë");

            using var ms = new MemoryStream(Encoding.Latin1.GetBytes(text));
            var warnings = new List<string>();

            var recordIds = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-LATE", "Security", "sha-late", warnings.Add)
                .Select(ForensicEventNormalizer.Normalize)
                .Select(entry => entry.EventRecordId)
                .ToList();

            TestAssert.True(recordIds.Count > 250, "events before the byte were lost: " + recordIds.Count);
            TestAssert.True(!recordIds.Contains(301), "the event with the byte was read");
            TestAssert.Equal(1, warnings.Count);
            TestAssert.True(warnings[0].Contains("not valid in its encoding"), warnings[0]);
        });

        runner.Test("Evtx: a byte that is not text in the middle of an event is reported and not thrown", () =>
        {
            // The event is longer than what the XML reader decodes at a time, so the byte is met while the event is read.
            var text = EventXml(1, new string('a', 20000) + "ë");

            using var ms = new MemoryStream(Encoding.Latin1.GetBytes(text));
            var warnings = new List<string>();

            var events = new XmlEvtxRecordReader().ReadEvents(ms, "PC-MID", "Security", "sha-mid", warnings.Add).ToList();

            TestAssert.Equal(0, events.Count);
            TestAssert.Equal(1, warnings.Count);
            TestAssert.True(warnings[0].Contains("not valid in its encoding"), warnings[0]);
        });

        runner.Test("Evtx: a byte that is not text between the events is reported and not thrown", () =>
        {
            // A note that is longer than what the XML reader decodes at a time, between the events of the export.
            var text = "<Events>" + EventXml(1, "jdoe") + "<Note>" + new string('a', 20000) + "ë</Note>" + EventXml(2, "bob") + "</Events>";

            using var ms = new MemoryStream(Encoding.Latin1.GetBytes(text));
            var warnings = new List<string>();

            var recordIds = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-BETWEEN", "Security", "sha-between", warnings.Add)
                .Select(ForensicEventNormalizer.Normalize)
                .Select(entry => entry.EventRecordId)
                .ToList();

            TestAssert.True(!recordIds.Contains(2), "the event after the byte was read");
            TestAssert.Equal(1, warnings.Count);
            TestAssert.True(warnings[0].Contains("not valid in its encoding"), warnings[0]);
        });

        // Most people who run the published executables have no reader for binary .evtx files, so the message that they
        // get has to say how to read the file anyway, and in a way that keeps every character: wevtutil writes the
        // text in a code page and loses what the code page does not have.
        runner.Test("Evtx: a binary log that this build cannot read says how to convert it without losing characters", () =>
        {
            var message = AutoDetectEvtxRecordReader.NoBinaryBackendMessage("PC-01", "Security", 4096);

            TestAssert.True(message.Contains("PC-01/Security") && message.Contains("4096 bytes"), message);
            TestAssert.True(message.Contains("Get-WinEvent") && message.Contains("Out-File -Encoding utf8"), message);
            TestAssert.True(message.Contains("-p:UseEzEvtx=true"), message);
        });

        runner.Test("Evtx: an export that is in a code page says how to export it again", () =>
        {
            // A file that wevtutil wrote through > is in the code page of the console, with no declaration to say so.
            using var ms = new MemoryStream(Encoding.Latin1.GetBytes(EventXml(1, "zoë")));
            var warnings = new List<string>();

            new XmlEvtxRecordReader().ReadEvents(ms, "PC-CP", "Security", "sha-cp", warnings.Add).ToList();

            TestAssert.True(warnings.Any(w => w.Contains("Get-WinEvent") && w.Contains("Out-File -Encoding utf8")), string.Join(" | ", warnings));
        });

        runner.Test("Evtx: an export that names an encoding that is not known is read as UTF-8 and reported", () =>
        {
            const string body = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>4624</EventID><EventRecordID>1</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>Security</Channel>
                  </System>
                  <EventData><Data Name="TargetUserName">jdoe</Data></EventData>
                </Event>
                """;

            using var ms = new MemoryStream(Encoding.ASCII.GetBytes("<?xml version=\"1.0\" encoding=\"no-such-encoding\"?>" + body));
            var warnings = new List<string>();

            var entries = new XmlEvtxRecordReader()
                .ReadEvents(ms, "PC-UNK", "Security", "sha-unk", warnings.Add)
                .Select(ForensicEventNormalizer.Normalize)
                .ToList();

            TestAssert.Equal(1, entries.Count);
            TestAssert.Equal("jdoe", entries[0].RawFields["TargetUserName"]);
            TestAssert.Equal(1, warnings.Count);
        });

        runner.Test("Evtx: an empty artifact is reported instead of read as a log without events", () =>
        {
            var warnings = new List<string>();
            using var empty = new MemoryStream();

            var events = new AutoDetectEvtxRecordReader()
                .ReadEvents(empty, "PC-0", "Security", "sha-0", warnings.Add)
                .ToList();

            TestAssert.Equal(0, events.Count);
            TestAssert.Equal(1, warnings.Count);
            TestAssert.True(warnings[0].Contains("Empty artifact"), warnings[0]);
        });

        runner.Test("Evtx: classifies RDP 1149 strictly as RdpNetworkArrival and LSM 21 as RdpSessionLogon", () =>
        {
            const string rcm1149 = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>1149</EventID>
                    <EventRecordID>50</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T09:00:00Z" />
                    <Channel>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</Channel>
                  </System>
                  <UserData>
                    <EventXML xmlns="Event_NS">
                      <Param1>jdoe</Param1>
                      <Param2>CORP</Param2>
                      <Param3>10.9.9.9</Param3>
                    </EventXML>
                  </UserData>
                </Event>
                """;
            const string lsm21 = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>21</EventID>
                    <EventRecordID>70</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T09:00:05Z" />
                    <Channel>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</Channel>
                  </System>
                  <UserData>
                    <EventXML xmlns="Event_NS">
                      <User>CORP\jdoe</User>
                      <SessionID>4</SessionID>
                      <Address>10.9.9.9</Address>
                    </EventXML>
                  </UserData>
                </Event>
                """;

            var e1149 = ForensicEventNormalizer.Normalize(new RawEventXml("PC-02", "RCM", rcm1149, null));
            TestAssert.Equal(ForensicEventCategory.RdpNetworkArrival, e1149.Category);
            TestAssert.Equal("10.9.9.9", e1149.SourceIp);

            var e21 = ForensicEventNormalizer.Normalize(new RawEventXml("PC-02", "LSM", lsm21, null));
            TestAssert.Equal(ForensicEventCategory.RdpSessionLogon, e21.Category);
            TestAssert.Equal("jdoe", e21.AccountName);
            TestAssert.Equal("CORP", e21.AccountDomain);
            TestAssert.Equal("4", e21.SessionId);
        });
    }

    // A file with the layout of a binary .evtx: a header of 4096 bytes and chunks of 65536 bytes that start with their signature.
    private static MemoryStream EvtxFile(int chunks, params int[] wiped)
    {
        var bytes = new byte[4096 + chunks * 65536];
        for (var chunk = 0; chunk < chunks; chunk++)
        {
            if (wiped.Contains(chunk)) continue;
            Encoding.ASCII.GetBytes("ElfChnk").CopyTo(bytes, 4096 + chunk * 65536);
        }

        return new MemoryStream(bytes);
    }

    private static string EventXml(int recordId, string userName) =>
        "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>"
        + $"<EventID>4624</EventID><EventRecordID>{recordId}</EventRecordID>"
        + "<TimeCreated SystemTime=\"2026-11-15T08:00:00Z\" /><Channel>Security</Channel></System>"
        + $"<EventData><Data Name=\"TargetUserName\">{userName}</Data></EventData></Event>";
}
