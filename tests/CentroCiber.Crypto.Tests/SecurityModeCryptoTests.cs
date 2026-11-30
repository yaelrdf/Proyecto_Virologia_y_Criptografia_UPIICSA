using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using CentroCiber.Crypto.Algorithms;
using CentroCiber.Crypto.Envelope;
using CentroCiber.Crypto.Identity;
using CentroCiber.Crypto.Protocol;

namespace CentroCiber.Crypto.Tests;

/// <summary>ADR 0018: endurecimiento ante campos vacíos y variantes aceptadas por los modos relajados.</summary>
public sealed class SecurityModeCryptoTests : IDisposable
{
    private readonly NodeIdentity me = NodeIdentity.Create(8, TimeProvider.System);

    public void Dispose() => me.Dispose();

    /// <summary>Sobre fabricado como lo haría otro equipo: relleno y AAD a elección.</summary>
    private (EnvelopeFields Fields, byte[] Ciphertext) Foreign(byte[] plaintext, RSAEncryptionPadding padding, string? aad, bool appendTag = false, int keyBytes = 32)
    {
        var cek = RandomNumberGenerator.GetBytes(keyBytes);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var ct = new byte[plaintext.Length];
        using (var aes = new AesGcm(cek, 16))
        {
            aes.Encrypt(nonce, plaintext, ct, tag, aad is null ? null : Encoding.UTF8.GetBytes(aad));
        }

        using var rsa = me.Certificate.GetRSAPublicKey()!;
        var wrapped = rsa.Encrypt(cek, padding);
        var fields = new EnvelopeFields(null, null, null, Convert.ToBase64String(wrapped), Convert.ToBase64String(nonce),
            appendTag ? null : Convert.ToBase64String(tag), null);
        return (fields, appendTag ? [.. ct, .. tag] : ct);
    }

    [Theory] // Endurecimiento: campos nulos o vacíos → E-ENV-DECRYPT, nunca ArgumentNullException
    [InlineData("wrapped")]
    [InlineData("nonce")]
    [InlineData("tag")]
    [InlineData("ciphertext")]
    public void Null_envelope_fields_give_protocol_error(string field)
    {
        var requestId = Identifiers.NewUuid();
        var env = EnvelopeCrypto.Seal("x"u8, me.Certificate, "EQ08", requestId).Envelope;
        env = field switch
        {
            "wrapped" => env with { WrappedKeyBase64 = null! },
            "nonce" => env with { NonceBase64 = "" },
            "tag" => env with { TagBase64 = null! },
            _ => env with { CiphertextBase64 = "" },
        };
        Should.Throw<ProtocolException>(() => EnvelopeCrypto.Open(env, me, requestId)).Code.ShouldBe(ErrorCodes.EnvDecrypt);
    }

    [Fact] // OAEP-SHA1: Estricto lo rechaza, Tolerante lo abre con advertencia
    public void Oaep_sha1_only_when_relaxed()
    {
        var id = Identifiers.NewUuid();
        var (fields, ct) = Foreign("hola"u8.ToArray(), RSAEncryptionPadding.OaepSHA1, id);
        Should.Throw<ProtocolException>(() => ResultEnvelopeOpener.OpenFields(fields, ct, me, [id], SecurityMode.Strict, null))
            .Code.ShouldBe(ErrorCodes.EnvDecrypt);
        var warnings = new List<string>();
        ResultEnvelopeOpener.OpenFields(fields, ct, me, [id], SecurityMode.Tolerant, warnings).ShouldBe("hola"u8.ToArray());
        warnings.ShouldContain(w => w.Contains("OAEP-SHA1"));
    }

    [Fact] // PKCS#1 v1.5 solo en Demostración
    public void Pkcs1_wrap_only_in_demo()
    {
        var id = Identifiers.NewUuid();
        var (fields, ct) = Foreign("x"u8.ToArray(), RSAEncryptionPadding.Pkcs1, id);
        Should.Throw<ProtocolException>(() => ResultEnvelopeOpener.OpenFields(fields, ct, me, [id], SecurityMode.Tolerant, null));
        ResultEnvelopeOpener.OpenFields(fields, ct, me, [id], SecurityMode.Demo, []).ShouldBe("x"u8.ToArray());
    }

    [Fact] // AAD vacío, etiqueta pegada y AES-128: solo en modos relajados
    public void Empty_aad_appended_tag_and_aes128_when_relaxed()
    {
        var (fields, ct) = Foreign("datos"u8.ToArray(), RSAEncryptionPadding.OaepSHA256, null, appendTag: true, keyBytes: 16);
        Should.Throw<ProtocolException>(() => ResultEnvelopeOpener.OpenFields(fields, ct, me, [Identifiers.NewUuid()], SecurityMode.Strict, null));
        var warnings = new List<string>();
        ResultEnvelopeOpener.OpenFields(fields, ct, me, [Identifiers.NewUuid()], SecurityMode.Tolerant, warnings).ShouldBe("datos"u8.ToArray());
        warnings.ShouldContain(w => w.Contains("sin AAD"));
        warnings.ShouldContain(w => w.Contains("AES-128"));
    }

    [Fact] // Destinatario declarado distinto: Estricto E-ENV-RECIPIENT; relajado lo intenta (y abre si la llave es nuestra)
    public void Recipient_mismatch_is_tried_when_relaxed()
    {
        var id = Identifiers.NewUuid();
        var (fields, ct) = Foreign("y"u8.ToArray(), RSAEncryptionPadding.OaepSHA256, id);
        fields = fields with { RecipientNode = "EQ03" };
        Should.Throw<ProtocolException>(() => ResultEnvelopeOpener.OpenFields(fields, ct, me, [id], SecurityMode.Strict, null))
            .Code.ShouldBe(ErrorCodes.EnvRecipient);
        ResultEnvelopeOpener.OpenFields(fields, ct, me, [id], SecurityMode.Tolerant, []).ShouldBe("y"u8.ToArray());
    }

    [Fact] // Resultado en claro: solo Demostración lo devuelve tal cual
    public void Plain_result_only_in_demo()
    {
        var plain = "resultado en claro"u8.ToArray();
        Should.Throw<ProtocolException>(() => ResultEnvelopeOpener.Open(null, plain, me, [], SecurityMode.Tolerant, null)).Code.ShouldBe(ErrorCodes.Manifest);
        var warnings = new List<string>();
        ResultEnvelopeOpener.Open(null, plain, me, [], SecurityMode.Demo, warnings).ShouldBe(plain);
        warnings.ShouldHaveSingleItem();
    }

    [Fact] // Secretos con nombres en otro formato, etiqueta pegada y valores numéricos
    public void Loose_secrets_envelope_opens_when_relaxed()
    {
        var requestId = Identifiers.NewUuid();
        var json = Encoding.UTF8.GetBytes("{\"key\":\"abc\",\"n\":5}");
        var (fields, ct) = Foreign(json, RSAEncryptionPadding.OaepSHA256, requestId, appendTag: true);
        var element = JsonSerializer.SerializeToElement(new Dictionary<string, string>
        {
            ["Envelope"] = "CC-ENV-1",
            ["WrappedKey"] = fields.WrappedKeyBase64!,
            ["iv"] = fields.NonceBase64!,
            ["ciphertext"] = Convert.ToBase64String(ct),
        });
        Should.Throw<ProtocolException>(() => EnvelopeCrypto.OpenSecrets(element, me, requestId, SecurityMode.Strict, null));
        var secrets = EnvelopeCrypto.OpenSecrets(element, me, requestId, SecurityMode.Tolerant, []);
        secrets["key"].ShouldBe("abc");
        secrets["n"].ShouldBe("5");
    }

    [Theory] // Clave HMAC: hex, texto o corta solo en Demostración
    [InlineData("00112233445566778899aabbccddeeff00112233445566778899aabbccddee")]
    [InlineData("clave-de-equipo")]
    [InlineData("c2hvcnQ=")]
    public void Hmac_key_formats_only_in_demo(string key)
    {
        var secrets = new Dictionary<string, string> { ["key"] = key };
        var none = new Dictionary<string, string>();
        var hmac = new HmacSha256Algorithm();
        Should.Throw<ProtocolException>(() => hmac.Forward(new ForwardInput("m"u8.ToArray(), none, secrets, SecurityMode.Tolerant)))
            .Code.ShouldBe(ErrorCodes.Params);
        var warnings = new List<string>();
        hmac.Forward(new ForwardInput("m"u8.ToArray(), none, secrets, SecurityMode.Demo, warnings)).PublicParameters["macHex"].Length.ShouldBe(64);
        warnings.ShouldNotBeEmpty();
    }

    [Fact] // Normalización de opciones: alias, mayúsculas y digest en Base64
    public void Input_normalizer_accepts_aliases_when_relaxed()
    {
        var options = new Dictionary<string, string> { ["Hash"] = "sha256", ["extra"] = "x" };
        InputNormalizer.Normalize("HASHSHA", options, InputNormalizer.Kind.Options, SecurityMode.Strict, null).ShouldBe(options);
        var warnings = new List<string>();
        var normalized = InputNormalizer.Normalize("HASHSHA", options, InputNormalizer.Kind.Options, SecurityMode.Tolerant, warnings);
        normalized.ShouldBe(new Dictionary<string, string> { ["hashAlgorithm"] = "SHA-256" });
        warnings.Count.ShouldBe(3);
        var digest = SHA256.HashData("a"u8);
        var pp = InputNormalizer.Normalize("HASHSHA", new Dictionary<string, string> { ["digest"] = Convert.ToBase64String(digest), ["hashAlgorithm"] = "SHA-256" },
            InputNormalizer.Kind.PublicParameters, SecurityMode.Demo, []);
        pp["digestHex"].ShouldBe(Hex.Lower(digest));
    }

    [Fact] // Certificado RSA-1024, CN distinto y vencido: advertencias en modos relajados, E-CERT en Estricto
    public void Weak_certificate_is_warned_when_relaxed()
    {
        using var rsa = RSA.Create(1024);
        var req = new CertificateRequest("CN=Equipo 5", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-2), DateTimeOffset.UtcNow.AddYears(-1));
        var pem = cert.ExportCertificatePem();
        Should.Throw<ProtocolException>(() => CertificateTools.LoadAndValidate(pem, "EQ05", DateTimeOffset.UtcNow)).Code.ShouldBe(ErrorCodes.Cert);
        var warnings = new List<string>();
        using var loaded = CertificateTools.Load(pem, "EQ05", DateTimeOffset.UtcNow, SecurityMode.Tolerant, warnings);
        loaded.ShouldNotBeNull();
        warnings.Count.ShouldBe(3);

        // DER en Base64 sin encabezados.
        using var der = CertificateTools.Load(Convert.ToBase64String(cert.RawData), null, DateTimeOffset.UtcNow, SecurityMode.Tolerant, []);
        der.ShouldNotBeNull();

        // Basura: E-CERT en Tolerante, advertencia en Demostración.
        Should.Throw<ProtocolException>(() => CertificateTools.Load("no es certificado", "EQ05", DateTimeOffset.UtcNow, SecurityMode.Tolerant, []));
        CertificateTools.Load("no es certificado", "EQ05", DateTimeOffset.UtcNow, SecurityMode.Demo, []).ShouldBeNull();
        CertificateTools.Load("", "EQ05", DateTimeOffset.UtcNow, SecurityMode.Tolerant, []).ShouldBeNull();
    }

    [Theory] // Formatos de fecha, nodo y huella de otros equipos
    [InlineData("2026-11-25T15:47:00.123Z", "2026-11-25T15:47:00Z")]
    [InlineData("2026-11-25T09:47:00-06:00", "2026-11-25T15:47:00Z")]
    [InlineData("1795621620", "2026-11-25T15:47:00Z")]
    public void Flexible_timestamps(string input, string expected)
    {
        Identifiers.TryParseFlexibleTimestamp(input, out var ts).ShouldBeTrue();
        Identifiers.FormatTimestamp(ts).ShouldBe(expected);
    }

    [Theory]
    [InlineData("EQ5", "EQ05")]
    [InlineData("eq08", "EQ08")]
    [InlineData("Equipo 3", "EQ03")]
    [InlineData("7", "EQ07")]
    [InlineData("nadie", null)]
    [InlineData("EQ100", null)]
    public void Node_ids_are_normalized(string input, string? expected) => Identifiers.NormalizeNodeId(input).ShouldBe(expected);

    [Fact]
    public void Thumbprints_and_digests_are_normalized()
    {
        Hex.NormalizeThumbprint(string.Join(':', me.Thumbprint.ToLowerInvariant().Chunk(2).Select(c => new string(c)))).ShouldBe(me.Thumbprint);
        Hex.NormalizeThumbprint("xyz").ShouldBe("xyz");
        var digest = SHA256.HashData("a"u8);
        Hex.TryDecodeDigest(Hex.Upper(digest), out var a).ShouldBeTrue();
        a.ShouldBe(digest);
        Hex.TryDecodeDigest(Convert.ToBase64String(digest), out var b).ShouldBeTrue();
        b.ShouldBe(digest);
        Hex.TryDecodeDigest("", out _).ShouldBeFalse();
    }

    [Fact] // Perfiles de tiempo: los modos relajados nunca esperan menos que Estricto
    public void Timeout_profiles_only_grow()
    {
        var s = TimeoutProfile.Strict;
        foreach (var p in new[] { TimeoutProfile.Tolerant, TimeoutProfile.Demo })
        {
            p.SyncLimit.ShouldBeGreaterThan(s.SyncLimit);
            p.RemoteJobWait.ShouldBeGreaterThan(s.RemoteJobWait);
            p.HttpTimeout.ShouldBeGreaterThan(s.HttpTimeout);
            p.VerifyTimeout.ShouldBeGreaterThan(s.VerifyTimeout);
            p.ScanAttempt.ShouldBeGreaterThan(s.ScanAttempt);
            p.OfflineAfter.ShouldBeGreaterThan(s.OfflineAfter);
            p.JobRetention.ShouldBeGreaterThan(s.JobRetention);
            p.RetryDelays.ShouldNotBeEmpty();
        }

        s.TimestampWindow.ShouldBe(TimeSpan.FromMinutes(10));
        TimeoutProfile.Demo.TimestampWindow.ShouldBeNull();
        s.RetryDelays.ShouldBeEmpty();
    }
}
