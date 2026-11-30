namespace CentroCiber.Crypto.Protocol;

/// <summary>Codificación hexadecimal según el estándar (§3).</summary>
public static class Hex
{
    /// <summary>Hex minúsculas (hash de contenido, digestHex, macHex).</summary>
    public static string Lower(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(data);

    /// <summary>Hex MAYÚSCULAS (huellas de certificado, SHA8 del nombre de zip).</summary>
    public static string Upper(ReadOnlySpan<byte> data) => Convert.ToHexString(data);

    public static bool TryDecode(string? value, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(value) || value.Length % 2 != 0)
        {
            return false;
        }

        try
        {
            bytes = Convert.FromHexString(value);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>
    /// Huella en el formato del estándar (64 hex MAYÚSCULAS): quita <c>:</c>, guiones y espacios y pasa a
    /// mayúsculas. Si el resultado no es una huella válida se devuelve tal cual (ADR 0018).
    /// </summary>
    public static string NormalizeThumbprint(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var cleaned = new string([.. value.Where(c => c is not (':' or '-' or ' '))]).ToUpperInvariant();
        return Identifiers.IsThumbprint(cleaned) ? cleaned : value;
    }

    /// <summary>
    /// Decodifica un digest de 32 bytes escrito en hex (mayúsculas o minúsculas, con o sin <c>:</c>) o en Base64.
    /// Solo para modos relajados (ADR 0018); el estándar pide hex minúsculas.
    /// </summary>
    public static bool TryDecodeDigest(string? value, out byte[] digest)
    {
        digest = [];
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var cleaned = new string([.. value.Trim().Where(c => c is not (':' or ' '))]);
        if (cleaned.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            cleaned = cleaned["sha256:".Length..];
        }

        if (cleaned.Length == 64 && TryDecode(cleaned, out digest))
        {
            return true;
        }

        try
        {
            digest = Convert.FromBase64String(cleaned);
            return digest.Length == 32;
        }
        catch (FormatException)
        {
            digest = [];
            return false;
        }
    }
}
