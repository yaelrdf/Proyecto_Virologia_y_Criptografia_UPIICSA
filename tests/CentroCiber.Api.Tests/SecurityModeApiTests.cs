using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using CentroCiber.Application.Services;
using CentroCiber.Crypto.Protocol;
using CentroCiber.Packaging;
using Microsoft.Extensions.DependencyInjection;

namespace CentroCiber.Api.Tests;

/// <summary>
/// ADR 0018: §13.2 y la bandeja en los tres modos, con peticiones «descuidadas» como las de equipos que no
/// implementaron firma, certificado o sobres. También el endurecimiento: nunca 500 por campos vacíos.
/// </summary>
public sealed class SecurityModeApiTests
{
    private static NodeFactory Factory(SecurityMode mode) => new(new() { ["Node:SecurityMode"] = mode.ToString() });

    /// <summary>Multipart armado a mano: cada parte es opcional.</summary>
    private static async Task<HttpResponseMessage> PostRawAsync(HttpClient client, string operation, string requestJson,
        string? signature = null, string? certificatePem = null, byte[]? payload = null, byte[]? package = null, string? nodeHeader = "EQ05")
    {
        var content = new MultipartFormDataContent();
        content.Add(new StringContent(requestJson, Encoding.UTF8, "application/json"), "request");
        if (signature is not null)
        {
            content.Add(new StringContent(signature), "requestSignature");
        }

        if (certificatePem is not null)
        {
            content.Add(new StringContent(certificatePem), "requesterCertificate");
        }

        if (payload is not null)
        {
            content.Add(new ByteArrayContent(payload), "payload", "mensaje.txt");
        }

        if (package is not null)
        {
            var file = new ByteArrayContent(package);
            file.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
            content.Add(file, "package", "paquete.zip");
        }

        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri("/api/crypto/" + operation, UriKind.Relative)) { Content = content };
        if (nodeHeader is not null)
        {
            message.Headers.Add(ProtocolConstants.HeaderNode, nodeHeader);
        }

        return await client.SendAsync(message);
    }

    private const string SloppyHash = """{"algorithmCode":"hashsha","options":{"Hash":"sha256"}}""";

    [Theory] // Petición sin firma ni certificado, con alias en opciones
    [InlineData(SecurityMode.Strict, HttpStatusCode.BadRequest)]
    [InlineData(SecurityMode.Tolerant, HttpStatusCode.OK)]
    [InlineData(SecurityMode.Demo, HttpStatusCode.OK)]
    public async Task Unsigned_request_without_certificate(SecurityMode mode, HttpStatusCode expected)
    {
        using var f = Factory(mode);
        using var client = f.CreateClient();
        var r = await PostRawAsync(client, "forward", SloppyHash, payload: "hola"u8.ToArray());
        r.StatusCode.ShouldBe(expected);
        if (expected == HttpStatusCode.OK)
        {
            int.Parse(r.Headers.GetValues(ProtocolConstants.HeaderWarnings).Single(), System.Globalization.CultureInfo.InvariantCulture).ShouldBeGreaterThan(0);
            var zip = await r.Content.ReadAsByteArrayAsync();
            var m = ZipValidation.Manifest(zip);
            m.RequestId.ShouldNotBeNull();
            m.PublicParameters["hashAlgorithm"].ShouldBe("SHA-256");

            // Lo que EQ08 envía sigue siendo v2.0 estricto aunque la petición haya sido relajada.
            (await ZipValidation.StrictAsync(zip)).ShouldBeTrue();
        }
        else
        {
            (await r.ProblemCodeAsync()).ShouldBe(ErrorCodes.Request);
        }
    }

    [Theory] // Secretos sin sobre: solo Demostración
    [InlineData(SecurityMode.Strict, "E-REQUEST")]
    [InlineData(SecurityMode.Tolerant, "E-ENV-DECRYPT")]
    [InlineData(SecurityMode.Demo, null)]
    public async Task Plain_secrets(SecurityMode mode, string? expectedCode)
    {
        using var f = Factory(mode);
        using var client = f.CreateClient();
        var json = """{"requesterNode":"EQ05","algorithmCode":"HMACSHA256","secrets":{"key":"clave del equipo cinco"}}""";
        var r = await PostRawAsync(client, "forward", json, payload: "hola"u8.ToArray(),
            certificatePem: mode == SecurityMode.Strict ? null : Ids.Eq05.CertificatePem);
        if (expectedCode is null)
        {
            r.StatusCode.ShouldBe(HttpStatusCode.OK);
            ZipValidation.Manifest(await r.Content.ReadAsByteArrayAsync()).PublicParameters["macHex"].Length.ShouldBe(64);
        }
        else
        {
            (await r.ProblemCodeAsync()).ShouldBe(expectedCode);
        }
    }

    [Theory] // Firma presente e inválida
    [InlineData(SecurityMode.Tolerant, "E-REQUEST-SIGNATURE")]
    [InlineData(SecurityMode.Demo, null)]
    public async Task Invalid_signature(SecurityMode mode, string? expectedCode)
    {
        using var f = Factory(mode);
        using var client = f.CreateClient();
        var r = await PostRawAsync(client, "forward", SloppyHash, signature: Convert.ToBase64String(new byte[256]),
            certificatePem: Ids.Eq05.CertificatePem, payload: "hola"u8.ToArray());
        if (expectedCode is null)
        {
            r.StatusCode.ShouldBe(HttpStatusCode.OK);
        }
        else
        {
            (await r.ProblemCodeAsync()).ShouldBe(expectedCode);
        }
    }

    [Theory] // inverse sin certificado del solicitante: E-CERT en Tolerante, resultado en claro en Demostración
    [InlineData(SecurityMode.Tolerant, "E-CERT")]
    [InlineData(SecurityMode.Demo, null)]
    public async Task Inverse_without_requester_certificate(SecurityMode mode, string? expectedCode)
    {
        using var f = Factory(mode);
        using var client = f.CreateClient();
        var package = ApiHelpers.HashPackage(Ids.Eq03, "texto original").Zip;
        var r = await PostRawAsync(client, "inverse", """{"algorithmCode":"HASHSHA"}""", package: package, nodeHeader: "EQ04");
        if (expectedCode is not null)
        {
            (await r.ProblemCodeAsync()).ShouldBe(expectedCode);
            return;
        }

        r.StatusCode.ShouldBe(HttpStatusCode.OK);
        var zip = await r.Content.ReadAsByteArrayAsync();
        var entries = Packaging.Tests.ZipTools.Read(zip);
        Encoding.UTF8.GetString(entries["resultado.enc"]).ShouldBe("texto original");
        var m = ZipValidation.Manifest(zip);
        m.ResultEnvelope.ShouldBeNull();
        m.Verification!.Valid.ShouldBeTrue();
        m.Verification.Detail.ShouldContain("sin cifrar");
        (await ZipValidation.StrictAsync(zip)).ShouldBeTrue();
    }

    [Fact] // Cambiar el modo en Ajustes surte efecto sin reiniciar
    public async Task Switching_mode_at_runtime()
    {
        using var f = Factory(SecurityMode.Demo);
        using var client = f.CreateClient();
        (await PostRawAsync(client, "forward", SloppyHash, payload: "a"u8.ToArray())).StatusCode.ShouldBe(HttpStatusCode.OK);

        var settings = f.Services.GetRequiredService<SettingsService>();
        var s = await settings.GetAsync();
        s.SecurityMode = (int)SecurityMode.Strict;
        await settings.SaveAsync(s);
        f.Node().Mode.ShouldBe(SecurityMode.Strict);
        (await PostRawAsync(client, "forward", SloppyHash, payload: "a"u8.ToArray())).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact] // Instalación nueva sin forzar modo: arranca en Demostración (decisión del equipo)
    public void Fresh_install_defaults_to_demo()
    {
        using var f = new NodeFactory(new() { ["Node:SecurityMode"] = null });
        f.CreateClient().Dispose();
        f.Node().Mode.ShouldBe(SecurityMode.Demo);
    }

    [Theory] // Bandeja: paquete mínimo sin firma
    [InlineData(SecurityMode.Strict, HttpStatusCode.BadRequest)]
    [InlineData(SecurityMode.Tolerant, HttpStatusCode.Accepted)]
    [InlineData(SecurityMode.Demo, HttpStatusCode.Accepted)]
    public async Task Inbox_accepts_bare_package_when_relaxed(SecurityMode mode, HttpStatusCode expected)
    {
        using var f = Factory(mode);
        using var client = f.CreateClient();
        var zip = Packaging.Tests.ZipTools.Write(new Dictionary<string, byte[]>
        {
            ["manifest.json"] = """{"algorithmCode":"VIGENERE","operation":"forward","sourceNode":"EQ5"}"""u8.ToArray(),
            ["datos.enc"] = "texto"u8.ToArray(),
        });
        var r = await client.PostPackageAsync(zip);
        r.StatusCode.ShouldBe(expected);
        if (expected == HttpStatusCode.Accepted)
        {
            var row = (await f.Services.GetRequiredService<InboxService>().ListAsync()).First(x => x.SourceNode == "EQ05");
            row.ValidationResult.ShouldStartWith("⚠ Con advertencias");
            JsonSerializer.Deserialize<List<string>>(row.WarningsJson!)!.ShouldContain(w => w.Contains("sin firma"));

            // Aceptarlo lo pasa a Consultas con el manifiesto completado al recibir.
            var stored = await f.Services.GetRequiredService<InboxService>().AcceptAsync(row.Id);
            stored.PacketId.ShouldBe(row.PacketId);
            stored.SourceNode.ShouldBe("EQ05");
        }
    }

    [Theory] // Endurecimiento (Estricto): campos nulos o vacíos en el sobre de secretos → 4xx, nunca 500
    [InlineData("""{"envelope":"CC-ENV-1","recipientNode":"EQ08","recipientThumbprintSha256":"THUMB","wrappedKeyBase64":null,"nonceBase64":null,"tagBase64":null,"ciphertextBase64":null}""")]
    [InlineData("""{"envelope":"CC-ENV-1","recipientNode":"EQ08","recipientThumbprintSha256":"THUMB","wrappedKeyBase64":"","nonceBase64":"","tagBase64":"","ciphertextBase64":""}""")]
    [InlineData("""{"envelope":null,"recipientNode":null,"recipientThumbprintSha256":null,"wrappedKeyBase64":"AA==","nonceBase64":"AA==","tagBase64":"AA=="}""")]
    [InlineData("{}")]
    public async Task Empty_envelope_fields_never_500(string secretsJson)
    {
        foreach (var mode in new[] { SecurityMode.Strict, SecurityMode.Tolerant, SecurityMode.Demo })
        {
            using var f = Factory(mode);
            using var client = f.CreateClient();
            var secrets = secretsJson.Replace("THUMB", f.Node().Identity.Thumbprint, StringComparison.Ordinal);
            var req = ApiHelpers.Request(f, Ids.Eq05, "HMACSHA256", "forward");
            var json = JsonSerializer.Serialize(req.Request, ProtocolJson.Compact);
            json = json.Replace("\"secrets\":null", "\"secrets\":" + secrets, StringComparison.Ordinal);
            var signature = Crypto.Signing.RsaPss.SignBase64(Ids.Eq05.PrivateKey, Encoding.UTF8.GetBytes(json));
            var r = await PostRawAsync(client, "forward", json, signature, Ids.Eq05.CertificatePem, "x"u8.ToArray());
            ((int)r.StatusCode).ShouldBeInRange(400, 499, $"{mode}: {await r.Content.ReadAsStringAsync()}");
        }
    }

    [Theory] // Endurecimiento: basura en la petición → 4xx en todos los modos
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{\"requestId\":{},\"options\":[1,2],\"secrets\":5}")]
    [InlineData("{\"timestampUtc\":true,\"algorithmCode\":12,\"requesterNode\":\"\"}")]
    public async Task Garbage_request_never_500(string requestJson)
    {
        foreach (var mode in new[] { SecurityMode.Strict, SecurityMode.Tolerant, SecurityMode.Demo })
        {
            using var f = Factory(mode);
            using var client = f.CreateClient();
            var r = await PostRawAsync(client, "forward", requestJson, "AAAA", Ids.Eq05.CertificatePem, "x"u8.ToArray(), nodeHeader: null);
            ((int)r.StatusCode).ShouldBeInRange(400, 499, $"{mode}: {await r.Content.ReadAsStringAsync()}");
        }
    }
}

/// <summary>Lectura y validación estricta de zips devueltos por EQ08.</summary>
internal static class ZipValidation
{
    public static Manifest Manifest(byte[] zip) =>
        PackageValidator.ParseManifest(Packaging.Tests.ZipTools.Read(zip)["manifest.json"]);

    public static async Task<bool> StrictAsync(byte[] zip)
    {
        var v = new PackageValidator(TimeProvider.System, new Packaging.Tests.MemoryReplayGuard(), new Packaging.Tests.MemoryTrust());
        var report = await v.ValidateWithReportAsync(zip, PackageValidationOptions.Inbox with { Mode = SecurityMode.Strict }, default);
        return report.IsValid;
    }
}
