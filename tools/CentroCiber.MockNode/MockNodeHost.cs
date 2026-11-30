using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CentroCiber.Crypto.Envelope;
using CentroCiber.Crypto.Identity;
using CentroCiber.Crypto.Protocol;
using CentroCiber.Crypto.Signing;
using CentroCiber.Packaging;
using CentroCiber.Packaging.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace CentroCiber.MockNode;

/// <summary>Opciones del nodo simulado.</summary>
public sealed record MockNodeOptions
{
    /// <summary>Equipo simulado (por defecto 1 = EQ01, dueño de AESGCM).</summary>
    public int TeamNumber { get; init; } = 1;

    /// <summary>0 = puerto libre aleatorio.</summary>
    public int Port { get; init; }

    public string BindAddress { get; init; } = "127.0.0.1";

    /// <summary>Responder siempre 202 + jobId (para probar la consulta de trabajos).</summary>
    public bool AlwaysAsync { get; init; }

    /// <summary>Variante observada en la red (EQ01): omitir del manifiesto los campos nulos (ADR 0014/0016).</summary>
    public bool OmitNullFields { get; init; }

    /// <summary>Variante observada (EQ01): el sobre CC-ENV-1 completo va dentro de resultado.enc (ADR 0017).</summary>
    public bool EnvelopeInData { get; init; }

    /// <summary>Variante observada: etiqueta GCM pegada al final del cifrado, sin tagBase64 (ADR 0017).</summary>
    public bool AppendTag { get; init; }

    // ADR 0018: equipos que no implementaron todas las protecciones.

    /// <summary>Sin certificado: <c>/api/certificate</c> responde 404 y los paquetes no traen certificado, huella ni firma.</summary>
    public bool NoCertificate { get; init; }

    /// <summary>Paquetes con la firma del manifiesto vacía.</summary>
    public bool NoSignature { get; init; }

    /// <summary>Huella en minúsculas y <c>encryptedSha256</c> en MAYÚSCULAS (re-firmado así).</summary>
    public bool LowercaseHashes { get; init; }

    /// <summary><c>timestampUtc</c> 2 h atrasado (re-firmado así).</summary>
    public bool BadTimestamp { get; init; }

    /// <summary><c>certificateThumbprintSha256</c> vacío en <c>/api/status</c>.</summary>
    public bool EmptyThumbprint { get; init; }

    /// <summary>Resultado de <c>inverse</c> con la clave envuelta con RSA-OAEP-SHA1.</summary>
    public bool OaepSha1 { get; init; }

    /// <summary>Resultado de <c>inverse</c> sin cifrar (sin <c>resultEnvelope</c>).</summary>
    public bool PlainResult { get; init; }

    /// <summary>Las primeras N peticiones <c>/api/crypto/*</c> responden 503 <c>E-BUSY</c>.</summary>
    public int FailFirst { get; init; }

    /// <summary>Retraso artificial (ms) antes de responder <c>/api/crypto/*</c>.</summary>
    public int SlowMs { get; init; }
}

/// <summary>
/// Nodo simulado que imita a otro equipo según el estándar v2.0: implementa <c>AESGCM</c> (#1)
/// con <c>status</c>, <c>certificate</c>, <c>algorithms</c>, <c>crypto/forward</c>, <c>crypto/inverse</c>
/// y <c>jobs</c>. Sirve para probar la delegación de EQ08 sin otros equipos.
/// </summary>
public sealed class MockNodeHost : IAsyncDisposable
{
    private readonly ConcurrentDictionary<string, (string Requester, byte[] Zip, string Name)> jobs = new();
    private readonly ConcurrentDictionary<string, bool> seen = new();
    private readonly MockNodeOptions options;
    private WebApplication? app;

    private MockNodeHost(MockNodeOptions options)
    {
        this.options = options;
        Identity = NodeIdentity.Create(options.TeamNumber, TimeProvider.System);
    }

    public NodeIdentity Identity { get; }

    public string NodeId => Identity.NodeId;

    public int Port { get; private set; }

    public int ForwardCalls { get; private set; }

    public int InverseCalls { get; private set; }

    public static async Task<MockNodeHost> StartAsync(MockNodeOptions? options = null)
    {
        var host = new MockNodeHost(options ?? new MockNodeOptions());
        await host.StartCoreAsync();
        return host;
    }

    private async Task StartCoreAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.Services.Configure<FormOptions>(f => f.MultipartBodyLengthLimit = ProtocolConstants.MaxBodyBytes + (1024 * 1024));
        builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = ProtocolConstants.MaxBodyBytes + (1024 * 1024));
        builder.WebHost.UseUrls($"http://{options.BindAddress}:{options.Port}");
        app = builder.Build();
        Map(app);
        await app.StartAsync();
        Port = new Uri(app.Urls.First()).Port;
    }

    private void Map(WebApplication web)
    {
        web.MapGet("/api/status", () => Results.Json(new StatusResponse
        {
            NodeId = NodeId,
            TeamNumber = options.TeamNumber,
            ProtocolVersion = ProtocolConstants.ProtocolVersion,
            Status = ProtocolConstants.StatusOnline,
            AcceptingPackages = true,
            HttpPort = Port,
            HttpsPort = null,
            Algorithms = [new StatusAlgorithm(1, AlgorithmCatalog.AesGcm)],
            CertificateThumbprintSha256 = options.EmptyThumbprint || options.NoCertificate ? string.Empty : Identity.Thumbprint,
            ServerTimeUtc = Identifiers.FormatTimestamp(DateTimeOffset.UtcNow),
        }));
        web.MapGet("/api/certificate", () => options.NoCertificate
            ? Results.NotFound()
            : Results.Text(Identity.CertificatePem, ProtocolConstants.PemContentType));
        web.MapGet("/api/algorithms", () => Results.Json(new AlgorithmsResponse(NodeId,
        [
            new AlgorithmProfile
            {
                AlgorithmId = 1,
                AlgorithmCode = AlgorithmCatalog.AesGcm,
                Variants = ["AES-256-GCM", "AES-128-GCM"],
                Operations = new Dictionary<string, ProfileOperation>
                {
                    ["forward"] = new("cifrar", ["payload"]),
                    ["inverse"] = new("descifrar", ["package"]),
                },
                SecretParameters = [new ProfileSecret { Name = "key", Type = "base64", MinBytes = 16, RequiredFor = ["forward", "inverse"] }],
                Options = [new ProfileOption { Name = "keySizeBits", Type = "enum", Values = ["256", "128"], Default = "256" }],
                PublicParameters = ["keySizeBits", "nonceBase64", "tagBase64"],
                PayloadModes = ["text", "file", "image"],
                MaxPayloadBytes = ProtocolConstants.MaxBodyBytes,
            },
        ])));
        web.MapPost("/api/crypto/{operation}", HandleCryptoAsync);
        web.MapGet("/api/jobs/{jobId}", (string jobId) => jobs.ContainsKey(jobId)
            ? Results.Json(new JobStatusResponse { JobId = jobId, State = ProtocolConstants.JobDone, ProgressPercent = 100, ResultUrl = $"/api/jobs/{jobId}/result" })
            : Problem(ErrorCodes.JobNotFound, "jobId desconocido."));
        web.MapGet("/api/jobs/{jobId}/result", (string jobId, HttpRequest req) =>
            jobs.TryGetValue(jobId, out var job) && req.Headers[ProtocolConstants.HeaderNode] == job.Requester
                ? Results.File(job.Zip, ProtocolConstants.ZipContentType, job.Name)
                : Problem(ErrorCodes.JobNotFound, "jobId desconocido."));
    }

    private int cryptoCalls;

    public int CryptoCalls => cryptoCalls;

    private async Task<IResult> HandleCryptoAsync(string operation, HttpRequest http)
    {
        if (Interlocked.Increment(ref cryptoCalls) <= options.FailFirst)
        {
            return Problem(ErrorCodes.Busy, "Ocupado (simulado).");
        }

        if (options.SlowMs > 0)
        {
            await Task.Delay(options.SlowMs);
        }

        try
        {
            var form = await http.ReadFormAsync();
            var requestBytes = await Part(form, ProtocolConstants.PartRequest);
            var signature = Encoding.ASCII.GetString(await Part(form, ProtocolConstants.PartRequestSignature)).Trim();
            var certPem = Encoding.ASCII.GetString(await Part(form, ProtocolConstants.PartRequesterCertificate));
            var request = JsonSerializer.Deserialize<CryptoRequest>(requestBytes, ProtocolJson.Options)
                ?? throw new ProtocolException(ErrorCodes.Request, "request vacío.");
            using var requesterCert = CertificateTools.LoadAndValidate(certPem, request.RequesterNode, DateTimeOffset.UtcNow);
            if (!RsaPss.Verify(requesterCert, requestBytes, signature))
            {
                throw new ProtocolException(ErrorCodes.RequestSignature, "Firma de la petición inválida.");
            }

            if (request.TargetNode != NodeId || request.Operation != operation)
            {
                throw new ProtocolException(ErrorCodes.Request, "targetNode u operation incorrectos.");
            }

            PackageValidator.CheckTimestamp(request.TimestampUtc, TimeProvider.System);
            if (!seen.TryAdd(request.RequestId, true))
            {
                throw new ProtocolException(ErrorCodes.Duplicate, "requestId repetido.");
            }

            if (request.AlgorithmCode != AlgorithmCatalog.AesGcm)
            {
                throw new ProtocolException(ErrorCodes.AlgorithmNotProvided, $"{NodeId} no provee {request.AlgorithmCode}.");
            }

            var secrets = request.Secrets is null
                ? throw new ProtocolException(ErrorCodes.Params, "Falta el secreto key.")
                : EnvelopeCrypto.OpenSecrets(request.Secrets, Identity, request.RequestId);
            var key = Convert.FromBase64String(secrets.GetValueOrDefault("key") ?? throw new ProtocolException(ErrorCodes.Params, "Falta key."));
            if (key.Length is not (16 or 32))
            {
                throw new ProtocolException(ErrorCodes.Params, "key debe medir 16 o 32 bytes.");
            }

            BuiltPackage built;
            if (operation == ProtocolConstants.OperationForward)
            {
                ForwardCalls++;
                var payload = await Part(form, ProtocolConstants.PartPayload);
                built = Encrypt(request, payload, key);
            }
            else
            {
                InverseCalls++;
                var zip = await Part(form, ProtocolConstants.PartPackage);
                built = await DecryptAsync(request, zip, key, requesterCert);
            }

            CryptographicOperations.ZeroMemory(key);
            if (options.OmitNullFields)
            {
                built = OmitNulls(built);
            }

            built = Sloppify(built);

            if (options.AlwaysAsync)
            {
                var jobId = Identifiers.NewUuid();
                jobs[jobId] = (request.RequesterNode, built.Zip, built.FileName);
                return Results.Json(new JobAccepted(jobId, $"/api/jobs/{jobId}", 1), statusCode: StatusCodes.Status202Accepted);
            }

            return Results.File(built.Zip, ProtocolConstants.ZipContentType, built.FileName);
        }
        catch (ProtocolException ex)
        {
            return Problem(ex.Code, ex.Message);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidDataException)
        {
            return Problem(ErrorCodes.Request, ex.Message);
        }
    }

    private BuiltPackage Encrypt(CryptoRequest request, byte[] payload, byte[] key)
    {
        var packetId = Identifiers.NewUuid();
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var ciphertext = new byte[payload.Length];
        using (var aes = new AesGcm(key, 16))
        {
            aes.Encrypt(nonce, payload, ciphertext, tag, Encoding.UTF8.GetBytes(packetId)); // §4.2: AAD = packetId
        }

        var bits = (key.Length * 8).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return PackageBuilder.Build(new PackageContent
        {
            PacketType = ProtocolConstants.PacketTypePackage,
            PacketId = packetId,
            RequestId = request.RequestId,
            AlgorithmCode = AlgorithmCatalog.AesGcm,
            AlgorithmName = $"AES-{bits}-GCM",
            Operation = ProtocolConstants.OperationForward,
            PayloadMode = request.PayloadMode,
            OriginalFileName = request.OriginalFileName,
            OriginalSizeBytes = payload.Length,
            Data = ciphertext,
            PublicParameters = new Dictionary<string, string>
            {
                ["keySizeBits"] = bits,
                ["nonceBase64"] = Convert.ToBase64String(nonce),
                ["tagBase64"] = Convert.ToBase64String(tag),
            },
        }, Identity, $"{options.BindAddress}:{Port}", TimeProvider.System);
    }

    private async Task<BuiltPackage> DecryptAsync(CryptoRequest request, byte[] zip, byte[] key, System.Security.Cryptography.X509Certificates.X509Certificate2 requesterCert)
    {
        var validator = new PackageValidator(TimeProvider.System, new MemoryReplay(), new NoTrust());
        // Un nodo «descuidado» también es tolerante con sus propios paquetes (ADR 0018).
        var sloppy = options.NoCertificate || options.NoSignature || options.LowercaseHashes || options.BadTimestamp;
        var package = await validator.ValidateAsync(zip, PackageValidationOptions.ForInverse with
        {
            Mode = sloppy ? SecurityMode.Demo : SecurityMode.Strict,
        }, CancellationToken.None);
        var m = package.Manifest;
        if (m.AlgorithmCode != AlgorithmCatalog.AesGcm)
        {
            throw new ProtocolException(ErrorCodes.Request, "El paquete no es AESGCM.");
        }

        var plaintext = new byte[package.Data.Length];
        // §4.2: AAD = packetId. Herramienta de pruebas tolerante: también acepta "aadPacketId" en publicParameters.
        var aadCandidates = new List<string> { m.PacketId };
        if (m.PublicParameters.TryGetValue("aadPacketId", out var aadOverride) && aadOverride != m.PacketId)
        {
            aadCandidates.Add(aadOverride);
        }

        byte[] nonce;
        byte[] tag;
        try
        {
            nonce = Convert.FromBase64String(m.PublicParameters["nonceBase64"]);
            tag = Convert.FromBase64String(m.PublicParameters["tagBase64"]);
        }
        catch (Exception ex) when (ex is KeyNotFoundException or FormatException)
        {
            throw new ProtocolException(ErrorCodes.Params, "Faltan nonceBase64/tagBase64 válidos.", ex);
        }

        var opened = false;
        foreach (var aad in aadCandidates)
        {
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Decrypt(nonce, package.Data, tag, plaintext, Encoding.UTF8.GetBytes(aad));
                opened = true;
                break;
            }
            catch (CryptographicException)
            {
                // Probar el siguiente AAD candidato.
            }
        }

        if (!opened)
        {
            throw new ProtocolException(ErrorCodes.Params,
                $"No se pudo descifrar: clave incorrecta o el AAD (packetId {m.PacketId}) no es el del cifrado; " +
                "si el paquete se reenvió con un packetId nuevo, el AAD original se perdió (ADR 0015).");
        }

        var packetId = Identifiers.NewUuid();
        var sealedResult = options.OaepSha1
            ? SealWithOaepSha1(plaintext, requesterCert, request.RequesterNode, packetId)
            : EnvelopeCrypto.Seal(plaintext, requesterCert, request.RequesterNode, packetId, includeCiphertext: false);
        var resultData = options.PlainResult ? plaintext : sealedResult.Ciphertext;
        CcEnvelope? manifestEnvelope = options.PlainResult ? null : sealedResult.Envelope;
        if (options.EnvelopeInData || options.AppendTag)
        {
            var env = new Dictionary<string, string?>
            {
                ["envelope"] = sealedResult.Envelope.Envelope,
                ["recipientNode"] = sealedResult.Envelope.RecipientNode,
                ["recipientThumbprintSha256"] = sealedResult.Envelope.RecipientThumbprintSha256,
                ["wrappedKeyBase64"] = sealedResult.Envelope.WrappedKeyBase64,
                ["nonceBase64"] = sealedResult.Envelope.NonceBase64,
                ["tagBase64"] = options.AppendTag ? null : sealedResult.Envelope.TagBase64,
                ["ciphertextBase64"] = Convert.ToBase64String(options.AppendTag
                    ? [.. sealedResult.Ciphertext, .. Convert.FromBase64String(sealedResult.Envelope.TagBase64)]
                    : sealedResult.Ciphertext),
            };
            resultData = JsonSerializer.SerializeToUtf8Bytes(env.Where(kv => kv.Value is not null).ToDictionary());
            manifestEnvelope = null;
        }

        return PackageBuilder.Build(new PackageContent
        {
            PacketType = ProtocolConstants.PacketTypeResult,
            PacketId = packetId,
            RequestId = request.RequestId,
            AlgorithmCode = AlgorithmCatalog.AesGcm,
            AlgorithmName = m.AlgorithmName,
            Operation = ProtocolConstants.OperationInverse,
            PayloadMode = m.PayloadMode,
            OriginalFileName = m.OriginalFileName,
            OriginalSizeBytes = plaintext.Length,
            ContentType = m.ContentType,
            Data = resultData,
            ResultEnvelope = manifestEnvelope,
        }, Identity, $"{options.BindAddress}:{Port}", TimeProvider.System);
    }

    /// <summary>Sobre CC-ENV-1 con la clave envuelta con OAEP-SHA1 (variante no estándar, ADR 0018).</summary>
    private static SealedEnvelope SealWithOaepSha1(byte[] plaintext, System.Security.Cryptography.X509Certificates.X509Certificate2 recipient,
        string recipientNode, string aad)
    {
        var cek = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var ciphertext = new byte[plaintext.Length];
        using (var aes = new AesGcm(cek, 16))
        {
            aes.Encrypt(nonce, plaintext, ciphertext, tag, Encoding.UTF8.GetBytes(aad));
        }

        using var rsa = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPublicKey(recipient)!;
        var envelope = new CcEnvelope
        {
            Envelope = ProtocolConstants.EnvelopeName,
            RecipientNode = recipientNode,
            RecipientThumbprintSha256 = CertificateTools.Thumbprint(recipient),
            WrappedKeyBase64 = Convert.ToBase64String(rsa.Encrypt(cek, RSAEncryptionPadding.OaepSHA1)),
            NonceBase64 = Convert.ToBase64String(nonce),
            TagBase64 = Convert.ToBase64String(tag),
        };
        CryptographicOperations.ZeroMemory(cek);
        return new SealedEnvelope(envelope, ciphertext);
    }

    /// <summary>Aplica las variantes «descuidadas» (ADR 0018) al zip ya construido y lo re-firma si corresponde.</summary>
    private BuiltPackage Sloppify(BuiltPackage built)
    {
        if (!(options.NoCertificate || options.NoSignature || options.LowercaseHashes || options.BadTimestamp))
        {
            return built;
        }

        using var input = new System.IO.Compression.ZipArchive(new MemoryStream(built.Zip), System.IO.Compression.ZipArchiveMode.Read);
        var entries = input.Entries.ToDictionary(e => e.FullName, e =>
        {
            using var st = e.Open();
            using var ms = new MemoryStream();
            st.CopyTo(ms);
            return ms.ToArray();
        });
        var node = System.Text.Json.Nodes.JsonNode.Parse(entries[ProtocolConstants.EntryManifest])!.AsObject();
        if (options.LowercaseHashes)
        {
            node["certificateThumbprintSha256"] = Identity.Thumbprint.ToLowerInvariant();
            node["encryptedSha256"] = node["encryptedSha256"]!.GetValue<string>().ToUpperInvariant();
        }

        if (options.BadTimestamp)
        {
            node["timestampUtc"] = Identifiers.FormatTimestamp(DateTimeOffset.UtcNow.AddHours(-2));
        }

        var manifest = node.Deserialize<Manifest>(ProtocolJson.Options)!;
        node["manifestSignatureBase64"] = RsaPss.SignBase64(Identity.PrivateKey, SignatureChain.Bytes(manifest));
        if (options.NoSignature || options.NoCertificate)
        {
            node["manifestSignatureBase64"] = string.Empty;
        }

        if (options.NoCertificate)
        {
            node["certificateThumbprintSha256"] = string.Empty;
            entries.Remove(ProtocolConstants.EntryCertificate);
        }

        entries[ProtocolConstants.EntryManifest] = JsonSerializer.SerializeToUtf8Bytes(node);
        var zip = ZipSafety.Write(entries.Select(kv => (kv.Key, kv.Value, kv.Key == ProtocolConstants.EntryManifest)), DateTimeOffset.UtcNow);
        return built with { Zip = zip };
    }

    /// <summary>Variante EQ01: quita del manifiesto los campos nulos (no están en la firma, así que sigue siendo válido).</summary>
    private static BuiltPackage OmitNulls(BuiltPackage built)
    {
        using var input = new System.IO.Compression.ZipArchive(new MemoryStream(built.Zip), System.IO.Compression.ZipArchiveMode.Read);
        var entries = input.Entries.ToDictionary(e => e.FullName, e =>
        {
            using var st = e.Open();
            using var ms = new MemoryStream();
            st.CopyTo(ms);
            return ms.ToArray();
        });
        var node = System.Text.Json.Nodes.JsonNode.Parse(entries[ProtocolConstants.EntryManifest])!.AsObject();
        foreach (var key in node.Where(kv => kv.Value is null).Select(kv => kv.Key).ToList())
        {
            node.Remove(key);
        }

        entries[ProtocolConstants.EntryManifest] = JsonSerializer.SerializeToUtf8Bytes(node);
        var dataName = entries.ContainsKey(ProtocolConstants.EntryResult) ? ProtocolConstants.EntryResult : ProtocolConstants.EntryData;
        var zip = ZipSafety.Write(new[] { dataName, ProtocolConstants.EntryCertificate, ProtocolConstants.EntryManifest }
            .Select(n => (n, entries[n], n != dataName)), DateTimeOffset.UtcNow);
        return built with { Zip = zip };
    }

    private static async Task<byte[]> Part(IFormCollection form, string name)
    {
        var file = form.Files.GetFile(name);
        if (file is not null)
        {
            using var ms = new MemoryStream();
            await file.CopyToAsync(ms);
            return ms.ToArray();
        }

        return form.TryGetValue(name, out var v) ? Encoding.UTF8.GetBytes(v.ToString())
            : throw new ProtocolException(ErrorCodes.Request, $"Falta la parte {name}.");
    }

    private IResult Problem(string code, string detail)
    {
        var def = ErrorCodes.Get(code);
        return Results.Json(new ProblemDocument
        {
            Type = ProtocolConstants.ErrorTypeBase + code,
            Title = def.Title,
            Status = def.HttpStatus,
            Code = code,
            Detail = detail,
            NodeId = NodeId,
            TimestampUtc = Identifiers.FormatTimestamp(DateTimeOffset.UtcNow),
        }, statusCode: def.HttpStatus, contentType: ProtocolConstants.ProblemContentType);
    }

    public async ValueTask DisposeAsync()
    {
        if (app is not null)
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }

        Identity.Dispose();
    }

    private sealed class MemoryReplay : IReplayGuard
    {
        public Task<bool> HasSeenAsync(string kind, string id, CancellationToken ct) => Task.FromResult(false);

        public Task<bool> TryMarkSeenAsync(string kind, string id, CancellationToken ct) => Task.FromResult(true);
    }

    private sealed class NoTrust : ITrustLookup
    {
        public Task<string?> GetPinnedThumbprintAsync(string nodeId, CancellationToken ct) => Task.FromResult<string?>(null);
    }
}
