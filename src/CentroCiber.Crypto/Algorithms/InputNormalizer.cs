using CentroCiber.Crypto.Protocol;

namespace CentroCiber.Crypto.Algorithms;

/// <summary>
/// ADR 0018: en modos relajados, normaliza opciones, secretos y parámetros públicos que otros equipos
/// escriben distinto (mayúsculas, alias, <c>sha256</c> por <c>SHA-256</c>, digest en Base64…). Los nombres
/// desconocidos se descartan con advertencia en lugar de <c>E-PARAMS</c>. En Estricto no cambia nada.
/// </summary>
public static class InputNormalizer
{
    public enum Kind
    {
        Options,
        Secrets,
        PublicParameters,
    }

    private static readonly Dictionary<string, string> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["hashAlgorithm"] = HashShaAlgorithm.OptionHashAlgorithm,
        ["hash"] = HashShaAlgorithm.OptionHashAlgorithm,
        ["hashAlg"] = HashShaAlgorithm.OptionHashAlgorithm,
        ["algorithm"] = "*variant",
        ["variant"] = "*variant",
        ["variante"] = "*variant",
        ["macAlgorithm"] = HmacSha256Algorithm.OptionMacAlgorithm,
        ["mac"] = "*macOrHex",
        ["macHex"] = HmacSha256Algorithm.ParamMacHex,
        ["hmac"] = HmacSha256Algorithm.ParamMacHex,
        ["hmacHex"] = HmacSha256Algorithm.ParamMacHex,
        ["digestHex"] = HashShaAlgorithm.ParamDigestHex,
        ["digest"] = HashShaAlgorithm.ParamDigestHex,
        ["hashHex"] = HashShaAlgorithm.ParamDigestHex,
        ["key"] = HmacSha256Algorithm.SecretKey,
        ["secret"] = HmacSha256Algorithm.SecretKey,
        ["secretKey"] = HmacSha256Algorithm.SecretKey,
        ["hmacKey"] = HmacSha256Algorithm.SecretKey,
        ["clave"] = HmacSha256Algorithm.SecretKey,
        ["password"] = HmacSha256Algorithm.SecretKey,
    };

    private static string[] Allowed(string code, Kind kind) => (code, kind) switch
    {
        (AlgorithmCatalog.HashSha, Kind.Options) => [HashShaAlgorithm.OptionHashAlgorithm],
        (AlgorithmCatalog.HashSha, Kind.PublicParameters) => [HashShaAlgorithm.OptionHashAlgorithm, HashShaAlgorithm.ParamDigestHex],
        (AlgorithmCatalog.HmacSha256, Kind.Options) => [HmacSha256Algorithm.OptionMacAlgorithm],
        (AlgorithmCatalog.HmacSha256, Kind.Secrets) => [HmacSha256Algorithm.SecretKey],
        (AlgorithmCatalog.HmacSha256, Kind.PublicParameters) => [HmacSha256Algorithm.OptionMacAlgorithm, HmacSha256Algorithm.ParamMacHex],
        _ => [],
    };

    public static IReadOnlyDictionary<string, string> Normalize(string algorithmCode, IReadOnlyDictionary<string, string>? values, Kind kind,
        SecurityMode mode, ICollection<string>? warnings)
    {
        values ??= new Dictionary<string, string>();
        if (!mode.IsRelaxed() || (algorithmCode != AlgorithmCatalog.HashSha && algorithmCode != AlgorithmCatalog.HmacSha256))
        {
            return values;
        }

        var allowed = Allowed(algorithmCode, kind);
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (rawName, rawValue) in values)
        {
            var name = Canonical(algorithmCode, kind, rawName);
            if (name is null || !allowed.Contains(name, StringComparer.Ordinal))
            {
                // Los nombres de secretos no se registran con su valor; solo el nombre.
                warnings?.Add($"Se ignoró el parámetro no reconocido '{rawName}' ({KindName(kind)}).");
                continue;
            }

            if (name != rawName)
            {
                warnings?.Add($"El parámetro '{rawName}' se interpretó como '{name}'.");
            }

            var value = rawValue ?? string.Empty;
            result[name] = name switch
            {
                HashShaAlgorithm.OptionHashAlgorithm => HashVariant(value, warnings),
                HmacSha256Algorithm.OptionMacAlgorithm => MacVariant(value, warnings),
                HashShaAlgorithm.ParamDigestHex or HmacSha256Algorithm.ParamMacHex => DigestHex(value, warnings),
                _ => value,
            };
        }

        return result;
    }

    private static string? Canonical(string code, Kind kind, string name)
    {
        if (!Aliases.TryGetValue(name.Trim(), out var canonical))
        {
            return null;
        }

        return canonical switch
        {
            "*variant" => code == AlgorithmCatalog.HashSha ? HashShaAlgorithm.OptionHashAlgorithm : HmacSha256Algorithm.OptionMacAlgorithm,
            "*macOrHex" => kind == Kind.PublicParameters ? HmacSha256Algorithm.ParamMacHex : HmacSha256Algorithm.OptionMacAlgorithm,
            _ => canonical,
        };
    }

    private static string KindName(Kind kind) => kind switch
    {
        Kind.Secrets => "secretos",
        Kind.PublicParameters => "parámetros públicos",
        _ => "opciones",
    };

    private static string Compact(string value) =>
        new string([.. value.Where(c => c is not ('-' or '_' or ' '))]).ToUpperInvariant();

    private static string HashVariant(string value, ICollection<string>? warnings)
    {
        var normalized = Compact(value) switch
        {
            "SHA256" or "SHA2256" or "SHA2" => HashShaAlgorithm.Sha256,
            "SHA512" or "SHA2512" => HashShaAlgorithm.Sha512,
            "" => HashShaAlgorithm.Sha256,
            _ => value,
        };
        if (normalized != value)
        {
            warnings?.Add($"hashAlgorithm '{value}' se interpretó como {normalized}.");
        }

        return normalized;
    }

    private static string MacVariant(string value, ICollection<string>? warnings)
    {
        var normalized = Compact(value) switch
        {
            "HMACSHA256" or "SHA256" or "HS256" or "" => HmacSha256Algorithm.HmacSha256,
            _ => value,
        };
        if (normalized != value)
        {
            warnings?.Add($"macAlgorithm '{value}' se interpretó como {normalized}.");
        }

        return normalized;
    }

    private static string DigestHex(string value, ICollection<string>? warnings)
    {
        var trimmed = new string([.. value.Trim().Where(c => c is not (':' or ' '))]);
        if (Hex.TryDecode(trimmed, out var bytes))
        {
            var lower = Hex.Lower(bytes);
            if (lower != value)
            {
                warnings?.Add("El digest venía en otro formato hex; se normalizó a minúsculas.");
            }

            return lower;
        }

        try
        {
            var fromBase64 = Convert.FromBase64String(trimmed);
            warnings?.Add("El digest venía en Base64; se convirtió a hex.");
            return Hex.Lower(fromBase64);
        }
        catch (FormatException)
        {
            return value;
        }
    }
}
