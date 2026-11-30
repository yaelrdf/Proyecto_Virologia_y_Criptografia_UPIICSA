using System.Globalization;
using CentroCiber.Crypto.Protocol;

namespace CentroCiber.Packaging;

/// <summary>Nomenclatura de los zips (§9.2). Es informativa: el receptor valida contra el manifiesto.</summary>
public static class PackageNaming
{
    public static string FileName(Manifest m)
    {
        if (!Identifiers.TryParseTimestamp(m.TimestampUtc, out var ts))
        {
            throw new ArgumentException("timestampUtc inválido.", nameof(m));
        }

        var stamp = ts.UtcDateTime.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture);

        // ADR 0018: paquetes de modos relajados pueden traer el hash vacío o códigos con otros caracteres.
        var hash = new string([.. (m.EncryptedSha256 ?? string.Empty).Where(char.IsAsciiHexDigit)]);
        var sha8 = (hash.Length >= 8 ? hash[..8] : hash.PadRight(8, '0')).ToUpperInvariant();
        var code = new string([.. (m.AlgorithmCode ?? string.Empty).Where(char.IsAsciiLetterOrDigit)]);
        var baseName = $"{Safe(m.SourceNode)}_{(code.Length == 0 ? "DESCONOCIDO" : code)}_{stamp}_{sha8}{ProtocolConstants.ZipExtension}";
        return m.PacketType == ProtocolConstants.PacketTypeResult ? ProtocolConstants.ResultFilePrefix + baseName : baseName;
    }

    private static string Safe(string? nodeId) => Identifiers.IsNodeId(nodeId) ? nodeId! : "EQ00";
}
