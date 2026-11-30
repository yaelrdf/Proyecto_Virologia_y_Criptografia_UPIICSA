using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CentroCiber.Crypto.Protocol;

namespace CentroCiber.Crypto.Identity;

/// <summary>Huella y validación de certificados de otros nodos (§7, §13.1 #10–#11).</summary>
public static class CertificateTools
{
    private const string PemBegin = "-----BEGIN CERTIFICATE-----";

    /// <summary>SHA-256 del DER en hex MAYÚSCULAS sin separadores.</summary>
    public static string Thumbprint(X509Certificate2 certificate) => Hex.Upper(SHA256.HashData(certificate.RawData));

    public static string CommonName(X509Certificate2 certificate) =>
        certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);

    /// <summary>
    /// Carga un PEM con exactamente un certificado X.509 RSA-2048, vigente y con CN = <paramref name="expectedNodeId"/>.
    /// Lanza <see cref="ProtocolException"/> con <c>E-CERT</c> si algo no se cumple.
    /// </summary>
    public static X509Certificate2 LoadAndValidate(string? pem, string expectedNodeId, DateTimeOffset now)
    {
        X509Certificate2 cert;
        try
        {
            if (string.IsNullOrWhiteSpace(pem))
            {
                throw new ProtocolException(ErrorCodes.Cert, "El certificado está vacío.");
            }

            if (CountOccurrences(pem, PemBegin) != 1)
            {
                throw new ProtocolException(ErrorCodes.Cert, "certificado.pem debe contener exactamente un certificado.");
            }

            cert = X509Certificate2.CreateFromPem(pem);
        }
        catch (CryptographicException ex)
        {
            throw new ProtocolException(ErrorCodes.Cert, "certificado.pem no es un certificado X.509 válido.", ex);
        }

        try
        {
            using var rsa = cert.GetRSAPublicKey();
            if (rsa is null || rsa.KeySize != ProtocolConstants.IdentityKeySizeBits)
            {
                throw new ProtocolException(ErrorCodes.Cert, "El certificado debe tener una llave RSA-2048.");
            }

            var cn = CommonName(cert);
            if (!string.Equals(cn, expectedNodeId, StringComparison.Ordinal))
            {
                throw new ProtocolException(ErrorCodes.Cert, $"El CN del certificado ({cn}) no coincide con {expectedNodeId}.");
            }

            var utc = now.UtcDateTime;
            if (utc < cert.NotBefore.ToUniversalTime() || utc > cert.NotAfter.ToUniversalTime())
            {
                throw new ProtocolException(ErrorCodes.Cert, "El certificado no está vigente.");
            }

            return cert;
        }
        catch
        {
            cert.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Carga según <paramref name="mode"/> (ADR 0018). En Estricto es <see cref="LoadAndValidate"/>. En los modos
    /// relajados: PEM vacío → nulo ("sin certificado"); varios certificados → el primero; DER en Base64 sin
    /// encabezados; y CN distinto, llave RSA distinta de 2048 bits o fuera de vigencia → advertencias. Un texto
    /// que no es certificado sigue siendo <c>E-CERT</c> en Tolerante; en Demostración, advertencia y nulo.
    /// </summary>
    public static X509Certificate2? Load(string? pem, string? expectedNodeId, DateTimeOffset now, SecurityMode mode, ICollection<string> warnings)
    {
        if (!mode.IsRelaxed())
        {
            return LoadAndValidate(pem, expectedNodeId ?? string.Empty, now);
        }

        if (string.IsNullOrWhiteSpace(pem))
        {
            warnings.Add("Sin certificado: no se puede verificar quién lo envió.");
            return null;
        }

        X509Certificate2 cert;
        try
        {
            cert = Parse(pem);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            if (mode.IsDemo())
            {
                warnings.Add("El certificado no se pudo leer: " + ex.Message);
                return null;
            }

            throw new ProtocolException(ErrorCodes.Cert, "El certificado no es un X.509 válido.", ex);
        }

        using (var rsa = cert.GetRSAPublicKey())
        {
            if (rsa is null)
            {
                cert.Dispose();
                if (mode.IsDemo())
                {
                    warnings.Add("El certificado no tiene llave RSA: no se puede verificar la firma.");
                    return null;
                }

                throw new ProtocolException(ErrorCodes.Cert, "El certificado debe tener una llave RSA.");
            }

            if (rsa.KeySize != ProtocolConstants.IdentityKeySizeBits)
            {
                warnings.Add($"La llave del certificado es RSA-{rsa.KeySize} (el estándar pide RSA-2048).");
            }
        }

        var cn = CommonName(cert);
        if (!string.IsNullOrEmpty(expectedNodeId) && !string.Equals(cn, expectedNodeId, StringComparison.OrdinalIgnoreCase))
        {
            warnings.Add($"El CN del certificado ({cn}) no coincide con {expectedNodeId}.");
        }

        var utc = now.UtcDateTime;
        if (utc < cert.NotBefore.ToUniversalTime() || utc > cert.NotAfter.ToUniversalTime())
        {
            warnings.Add("El certificado no está vigente.");
        }

        return cert;
    }

    /// <summary>Primer certificado de un PEM, o DER en Base64 sin encabezados.</summary>
    private static X509Certificate2 Parse(string text)
    {
        var start = text.IndexOf(PemBegin, StringComparison.Ordinal);
        if (start >= 0)
        {
            const string end = "-----END CERTIFICATE-----";
            var stop = text.IndexOf(end, start, StringComparison.Ordinal);
            if (stop < 0)
            {
                throw new FormatException("PEM sin cierre.");
            }

            return X509Certificate2.CreateFromPem(text.AsSpan(start, stop + end.Length - start));
        }

        var der = Convert.FromBase64String(new string([.. text.Where(c => !char.IsWhiteSpace(c))]));
        return X509CertificateLoader.LoadCertificate(der);
    }

    private static int CountOccurrences(string text, string token)
    {
        var count = 0;
        var index = 0;
        while ((index = text.IndexOf(token, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += token.Length;
        }

        return count;
    }
}
