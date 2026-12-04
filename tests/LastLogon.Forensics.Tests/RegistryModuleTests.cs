using System.Text;
using LastLogon.Forensics.Registry;

namespace LastLogon.Forensics.Tests;

internal static class RegistryModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Registry: decodes split High/Low FILETIME accurately", () =>
        {
            var expected = new DateTimeOffset(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);
            var ft = expected.ToFileTime();
            var high = (uint)(ft >> 32);
            var low = (uint)(ft & 0xFFFFFFFF);

            var decoded = ProfileListDecoder.DecodeSplitFileTime(high, low);
            TestAssert.Equal(expected, decoded);
            TestAssert.True(ProfileListDecoder.DecodeSplitFileTime(0, 0) is null, "Zero FILETIME should return null");
        });

        runner.Test("Registry: parses exported .reg ProfileList with load/unload timestamps", () =>
        {
            var load = new DateTimeOffset(2026, 11, 10, 8, 0, 0, TimeSpan.Zero).ToFileTime();
            var unload = new DateTimeOffset(2026, 11, 10, 17, 30, 0, TimeSpan.Zero).ToFileTime();

            var regText = $"""
                Windows Registry Editor Version 5.00

                [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001]
                "ProfileImagePath"="C:\\Users\\jdoe"
                "LocalProfileLoadTimeHigh"=dword:{(uint)(load >> 32):x8}
                "LocalProfileLoadTimeLow"=dword:{(uint)(load & 0xFFFFFFFF):x8}
                "LocalProfileUnloadTimeHigh"=dword:{(uint)(unload >> 32):x8}
                "LocalProfileUnloadTimeLow"=dword:{(uint)(unload & 0xFFFFFFFF):x8}
                """;

            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(regText));
            var reader = new OfflineProfileListReader();
            var records = reader.ReadProfileList(ms, "PC-REG");

            TestAssert.Equal(1, records.Count);
            TestAssert.Equal("S-1-5-21-1-2-3-1001", records[0].Sid);
            TestAssert.Equal(@"C:\Users\jdoe", records[0].ProfileImagePath);
            TestAssert.Equal(new DateTimeOffset(2026, 11, 10, 8, 0, 0, TimeSpan.Zero), records[0].LoadTimeUtc);
            TestAssert.Equal(new DateTimeOffset(2026, 11, 10, 17, 30, 0, TimeSpan.Zero), records[0].UnloadTimeUtc);
        });

        runner.Test("Registry: detects binary REGF signature and warns instead of failing on a hive it cannot read", () =>
        {
            var fakeRegf = "regf\0\0\0\0"u8.ToArray();
            TestAssert.True(ProfileListDecoder.HasRegfSignature(fakeRegf), "Must detect regf signature");

            var warnings = new List<string>();
            using var ms = new MemoryStream(fakeRegf);
            var records = new OfflineProfileListReader().ReadProfileList(ms, "PC-BIN", warnings.Add);

            TestAssert.Equal(0, records.Count);
            // Without the Registry library the warning names the build switch; with it, this truncated hive cannot be parsed.
            TestAssert.True(
                warnings.Count == 1 && (warnings[0].Contains("UseEzRegistry=true") || warnings[0].Contains("could not be parsed")),
                "Must warn once, naming UseEzRegistry=true or saying the hive could not be parsed");
        });
    }
}
