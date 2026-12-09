using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Evtx;

/// <summary>
/// The XML that the evtx library (EricZimmerman/evtx 1.5.2) renders for a record is not the XML that Windows renders
/// for the same record. The Event element has no namespace, so the normalizer found no &lt;System&gt; in any record of a
/// binary log. The time is written as <c>2018-07-28 07:24:49.9258091</c>, with a space and no zone. And every text is
/// escaped twice, so that a command line with <c>&amp;</c> in it reads as <c>&amp;amp;</c>. This repairs the three, and is
/// applied to the output of the library and to nothing else: applied to XML that Windows wrote it would change a text
/// that holds an entity.
/// <para>
/// What it cannot repair is lost in the library: a line break in a value is written as a comma and a space, a value
/// that is a list is joined with commas, hexadecimal numbers have upper-case digits, and times and GUIDs are written
/// in another form. The fields of an event that the timeline uses are not affected by those, which was checked against
/// the XML of Windows on about 76,000 records of real logs (Security, System, Application, PowerShell, Windows Update).
/// </para>
/// <para>
/// It is written for evtx 1.5.2, and a test fails when the pin of the package moves: the XML of a newer version has to be
/// compared with the XML of Windows (<c>EventLogReader</c> on the same file) before this is applied to it.
/// </para>
/// </summary>
public static class EvtxLibraryXml
{
    private static readonly XNamespace EventNamespace = "http://schemas.microsoft.com/win/2004/08/events/event";

    // The five entities that XML predefines, and nothing else: a text is made by escaping twice, so it is made
    // right by unescaping once, and in one pass, so that &amp;lt; becomes &lt; and not <.
    private static readonly Regex Entity = new("&(lt|gt|amp|quot|apos);", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly string[] LibraryTimeFormats = { "yyyy-MM-dd HH:mm:ss.fffffff", "yyyy-MM-dd HH:mm:ss" };

    /// <summary>The XML of a record of the library, as Windows would have rendered it. Throws when it is not XML.</summary>
    public static string ToEventXml(string libraryXml)
    {
        ArgumentNullException.ThrowIfNull(libraryXml);

        // The text of an event is chosen by whoever produced it, and the library writes it as it is, so it is made
        // printable before it is parsed, as the normalizer does.
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, CheckCharacters = false };
        XDocument doc;
        using (var text = new StringReader(SafeText.Printable(libraryXml, keepLineBreaks: true)))
        using (var xml = XmlReader.Create(text, settings))
        {
            doc = XDocument.Load(xml);
        }

        var root = doc.Root ?? throw new FormatException("Event XML has no root element.");

        foreach (var element in root.DescendantsAndSelf().ToList())
        {
            if (element.Name.Namespace == XNamespace.None)
                element.Name = EventNamespace + element.Name.LocalName;

            foreach (var attribute in element.Attributes().Where(attribute => !attribute.IsNamespaceDeclaration))
                attribute.Value = Unescape(attribute.Value);
        }

        foreach (var text in root.DescendantNodes().OfType<XText>().ToList())
            text.Value = Unescape(text.Value);

        var created = root.Element(EventNamespace + "System")?.Element(EventNamespace + "TimeCreated")?.Attribute("SystemTime");
        if (created is not null
            && DateTime.TryParseExact(
                created.Value,
                LibraryTimeFormats,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var utc))
        {
            created.Value = utc.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        }

        return root.ToString(SaveOptions.DisableFormatting);
    }

    private static string Unescape(string text) =>
        text.Contains('&')
            ? Entity.Replace(text, match => match.Groups[1].Value switch
            {
                "lt" => "<",
                "gt" => ">",
                "amp" => "&",
                "quot" => "\"",
                _ => "'",
            })
            : text;
}
