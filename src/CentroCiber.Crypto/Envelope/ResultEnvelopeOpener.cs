using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CentroCiber.Crypto.Identity;
using CentroCiber.Crypto.Protocol;

namespace CentroCiber.Crypto.Envelope;

/// <summary>
/// Apertura tolerante de resultados de otros nodos (ADR 0017). Sigue §8.3 y además acepta tres variantes
/// observadas en la red, sin debilitar la criptografía (AES-256-GCM y RSA-OAEP-SHA256 se siguen exigiendo):
/// <list type="number">
/// <item>el sobre <c>CC-ENV-1</c> completo, con <c>ciphertextBase64</c>, dentro de <c>resultado.enc</c> (EQ01);</item>
/// <item>la etiqueta GCM pegada al final del texto cifrado cuando no viene <c>tagBase64</c>;</item>
/// <item>AAD distinto del <c>packetId</c> del resultado: se prueban, en orden, los candidatos que da el llamador.</item>
/// </list>
/// </summary>
public static class ResultEnvelopeOpener
{
    /// <summary>¿<paramref name="data"/> es un JSON con un sobre completo (llave envuelta y texto cifrado)?</summary>
    public static bool TryParseEnvelopeInData(byte[] data, out EnvelopeFields fields)
    {
        fields = default;
        if (data.Length < 2 || data[0] != (byte)'{')
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(data);
            var f = EnvelopeFields.From(doc.RootElement);
            if (f.WrappedKeyBase64 is null || f.CiphertextBase64 is null)
            {
                return false;
            }

            fields = f;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Abre el resultado: primero el sobre dentro de <paramref name="resultData"/> (si lo hay); si no, el
    /// <paramref name="manifestEnvelope"/> con <paramref name="resultData"/> como texto cifrado.
    /// </summary>
    public static byte[] Open(CcEnvelope? manifestEnvelope, byte[] resultData, NodeIdentity identity, IEnumerable<string?> aadCandidates) =>
        Open(manifestEnvelope, resultData, identity, aadCandidates, SecurityMode.Strict, null);

    /// <summary>
    /// Como <see cref="Open(CcEnvelope?, byte[], NodeIdentity, IEnumerable{string?})"/>, con las variantes que permite
    /// <paramref name="mode"/> (ADR 0018). En <see cref="SecurityMode.Demo"/>, si no hay ningún sobre, el contenido se
    /// devuelve tal cual (resultado en claro) y se agrega una advertencia.
    /// </summary>
    public static byte[] Open(CcEnvelope? manifestEnvelope, byte[] resultData, NodeIdentity identity, IEnumerable<string?> aadCandidates,
        SecurityMode mode, ICollection<string>? warnings)
    {
        EnvelopeFields fields;
        byte[] ciphertext;
        if (TryParseEnvelopeInData(resultData, out var inData))
        {
            fields = inData;
            ciphertext = Decode(inData.CiphertextBase64!);
        }
        else if (manifestEnvelope is not null)
        {
            fields = EnvelopeFields.From(manifestEnvelope);
            ciphertext = resultData;
        }
        else if (mode.IsDemo())
        {
            warnings?.Add("El resultado venía sin cifrar (sin sobre CC-ENV-1).");
            return [.. resultData];
        }
        else
        {
            throw new ProtocolException(ErrorCodes.Manifest, "El resultado no trae resultEnvelope ni un sobre CC-ENV-1 en resultado.enc.");
        }

        return OpenFields(fields, ciphertext, identity, aadCandidates, mode, warnings);
    }

    /// <summary>
    /// Abre un sobre a partir de sus campos. En modo estricto exige §8.3 (salvo la etiqueta pegada y los AAD
    /// candidatos de ADR 0017). En modos relajados acepta además campos de destinatario vacíos, AAD vacío,
    /// RSA-OAEP-SHA1 y claves AES de 16/24 bytes; en Demostración también PKCS#1 v1.5.
    /// </summary>
    public static byte[] OpenFields(EnvelopeFields fields, byte[] ciphertext, NodeIdentity identity, IEnumerable<string?> aadCandidates,
        SecurityMode mode, ICollection<string>? warnings)
    {
        if (fields.Envelope is { Length: > 0 } name && !name.Equals(ProtocolConstants.EnvelopeName, StringComparison.OrdinalIgnoreCase))
        {
            if (!mode.IsRelaxed())
            {
                throw new ProtocolException(ErrorCodes.EnvDecrypt, $"Tipo de sobre no soportado: {name}.");
            }

            warnings?.Add($"Tipo de sobre no estándar: {name}.");
        }

        var thumbMismatch = fields.RecipientThumbprint is { Length: > 0 } thumb
            && !Hex.NormalizeThumbprint(thumb).Equals(identity.Thumbprint, StringComparison.Ordinal);
        var nodeMismatch = fields.RecipientNode is { Length: > 0 } rnode && !rnode.Equals(identity.NodeId, StringComparison.OrdinalIgnoreCase);
        if (thumbMismatch || nodeMismatch)
        {
            if (!mode.IsRelaxed())
            {
                throw new ProtocolException(ErrorCodes.EnvRecipient, "El sobre no está dirigido a este nodo.");
            }

            warnings?.Add("El destinatario declarado en el sobre no coincide con este nodo; se intentó abrir de todos modos.");
        }

        var nonce = Decode(fields.NonceBase64 is { Length: > 0 } n ? n : throw new ProtocolException(ErrorCodes.EnvDecrypt, "El sobre no trae nonceBase64."));
        byte[] tag;
        if (fields.TagBase64 is { Length: > 0 } tagText)
        {
            tag = Decode(tagText);
        }
        else
        {
            if (ciphertext.Length < ProtocolConstants.EnvelopeTagBytes)
            {
                throw new ProtocolException(ErrorCodes.EnvDecrypt, "Texto cifrado demasiado corto.");
            }

            // Etiqueta pegada al final (como lo hacen Java, Python y WebCrypto).
            tag = ciphertext[^ProtocolConstants.EnvelopeTagBytes..];
            ciphertext = ciphertext[..^ProtocolConstants.EnvelopeTagBytes];
        }

        if (nonce.Length != ProtocolConstants.EnvelopeNonceBytes || tag.Length != ProtocolConstants.EnvelopeTagBytes)
        {
            throw new ProtocolException(ErrorCodes.EnvDecrypt, "Nonce o etiqueta con longitud inválida.");
        }

        var wrapped = Decode(fields.WrappedKeyBase64 is { Length: > 0 } w ? w : throw new ProtocolException(ErrorCodes.EnvDecrypt, "El sobre no trae wrappedKeyBase64."));
        byte[]? cek = null;
        try
        {
            cek = UnwrapKey(identity, wrapped, mode, warnings);
            var validLength = cek.Length == ProtocolConstants.EnvelopeKeyBytes || (mode.IsRelaxed() && cek.Length is 16 or 24);
            if (!validLength)
            {
                throw new ProtocolException(ErrorCodes.EnvDecrypt, "La clave del sobre no mide 32 bytes.");
            }

            if (cek.Length != ProtocolConstants.EnvelopeKeyBytes)
            {
                warnings?.Add($"El sobre usa AES-{cek.Length * 8}-GCM en lugar de AES-256-GCM.");
            }

            var candidates = aadCandidates.Where(a => !string.IsNullOrEmpty(a)).Select(a => a!).Distinct(StringComparer.Ordinal).ToList();
            if (mode.IsRelaxed())
            {
                candidates.Add(string.Empty);
            }

            using var aes = new AesGcm(cek, ProtocolConstants.EnvelopeTagBytes);
            var plaintext = new byte[ciphertext.Length];
            foreach (var aad in candidates)
            {
                try
                {
                    aes.Decrypt(nonce, ciphertext, tag, plaintext, aad.Length == 0 ? null : Encoding.UTF8.GetBytes(aad));
                    if (aad.Length == 0)
                    {
                        warnings?.Add("El sobre se abrió sin AAD (el estándar pide el requestId o packetId).");
                    }

                    return plaintext;
                }
                catch (AuthenticationTagMismatchException)
                {
                    // Probar el siguiente AAD candidato.
                }
            }

            throw new ProtocolException(ErrorCodes.EnvDecrypt, "El sobre no se pudo abrir con ningún AAD esperado (packetId del resultado, requestId o packetId de origen).");
        }
        catch (CryptographicException ex)
        {
            throw new ProtocolException(ErrorCodes.EnvDecrypt, "El sobre no se pudo abrir.", ex);
        }
        finally
        {
            if (cek is not null)
            {
                CryptographicOperations.ZeroMemory(cek);
            }
        }
    }

    /// <summary>RSA-OAEP-SHA256; en modos relajados también OAEP-SHA1 y, en Demostración, PKCS#1 v1.5.</summary>
    private static byte[] UnwrapKey(NodeIdentity identity, byte[] wrapped, SecurityMode mode, ICollection<string>? warnings)
    {
        try
        {
            return identity.PrivateKey.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
        }
        catch (CryptographicException) when (mode.IsRelaxed())
        {
            // Probar los rellenos alternos.
        }

        try
        {
            var cek = identity.PrivateKey.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA1);
            warnings?.Add("La clave del sobre venía con RSA-OAEP-SHA1 (el estándar pide OAEP-SHA256).");
            return cek;
        }
        catch (CryptographicException) when (mode.IsDemo())
        {
            var cek = identity.PrivateKey.Decrypt(wrapped, RSAEncryptionPadding.Pkcs1);
            warnings?.Add("La clave del sobre venía con RSA PKCS#1 v1.5 (inseguro; el estándar pide OAEP-SHA256).");
            return cek;
        }
    }

    private static byte[] Decode(string base64)
    {
        if (string.IsNullOrEmpty(base64))
        {
            throw new ProtocolException(ErrorCodes.EnvDecrypt, "El sobre tiene un campo Base64 vacío.");
        }

        try
        {
            return Convert.FromBase64String(base64);
        }
        catch (FormatException ex)
        {
            throw new ProtocolException(ErrorCodes.EnvDecrypt, "El sobre tiene Base64 inválido.", ex);
        }
    }
}

/// <summary>Campos de un sobre <c>CC-ENV-1</c> con nombres del estándar; cualquiera puede faltar.</summary>
public readonly record struct EnvelopeFields(
    string? Envelope,
    string? RecipientNode,
    string? RecipientThumbprint,
    string? WrappedKeyBase64,
    string? NonceBase64,
    string? TagBase64,
    string? CiphertextBase64)
{
    public static EnvelopeFields From(CcEnvelope e) =>
        new(e.Envelope, e.RecipientNode, e.RecipientThumbprintSha256, e.WrappedKeyBase64, e.NonceBase64,
            string.IsNullOrEmpty(e.TagBase64) ? null : e.TagBase64, e.CiphertextBase64);

    /// <summary>Lee los campos sin distinguir mayúsculas en los nombres (variantes de otros equipos).</summary>
    public static EnvelopeFields FromLoose(JsonElement root)
    {
        string? S(string name)
        {
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            foreach (var p in root.EnumerateObject())
            {
                if (p.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.String)
                {
                    return p.Value.GetString();
                }
            }

            return null;
        }

        return new(S("envelope"), S("recipientNode"), S("recipientThumbprintSha256"), S("wrappedKeyBase64") ?? S("wrappedKey") ?? S("encryptedKey"),
            S("nonceBase64") ?? S("nonce") ?? S("iv"), S("tagBase64") ?? S("tag"), S("ciphertextBase64") ?? S("ciphertext"));
    }

    public static EnvelopeFields From(JsonElement root)
    {
        string? S(string name) => root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;

        return new(S("envelope"), S("recipientNode"), S("recipientThumbprintSha256"), S("wrappedKeyBase64"), S("nonceBase64"), S("tagBase64"), S("ciphertextBase64"));
    }
}
