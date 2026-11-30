
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CentroCiber.Application.Jobs;
using CentroCiber.Application.Providers;
using CentroCiber.Crypto.Envelope;
using CentroCiber.Crypto.Identity;
using CentroCiber.Crypto.Protocol;
using CentroCiber.Crypto.Signing;
using CentroCiber.Infrastructure.Data.Entities;
using CentroCiber.Packaging;
using CentroCiber.Packaging.Contracts;

namespace CentroCiber.Application.Services;

/// <summary>Partes del <c>multipart/form-data</c> de <c>/api/crypto/*</c> (§10.6).</summary>
public sealed record IncomingCryptoRequest
{
    public required string Operation { get; init; }

    public byte[]? RequestBytes { get; init; }

    public string? RequestSignature { get; init; }

    public string? RequesterCertificatePem { get; init; }

    public byte[]? Payload { get; init; }

    public byte[]? Cover { get; init; }

    public byte[]? Package { get; init; }

    public string? RemoteIp { get; init; }

    /// <summary>Encabezado <c>X-CC-Node</c>: respaldo de <c>requesterNode</c> en modos relajados (ADR 0018).</summary>
    public string? HeaderNode { get; init; }
}

/// <summary>Respuesta del proveedor: zip síncrono (200) o trabajo asíncrono (202).</summary>
public sealed record CryptoResponse(byte[]? Zip, string? FileName, JobAccepted? Job, string RequestId)
{
    /// <summary>Advertencias de los modos relajados (ADR 0018); se informa su número en <c>X-CC-Warnings</c>.</summary>
    public IReadOnlyCollection<string> Warnings { get; init; } = [];
}

/// <summary>
/// Proveedor de <c>POST /api/crypto/forward</c> e <c>inverse</c>: aplica las 8 validaciones de §13.2
/// en orden, ejecuta con tope síncrono de 30 s y, si no alcanza, responde 202 con <c>jobId</c>.
/// </summary>
public sealed class CryptoRequestHandler(
    NodeContext node,
    LocalAlgorithmProvider local,
    PackageValidator validator,
    IReplayGuard replay,
    NodeDirectory directory,
    JobQueue jobs,
    AuditService audit,
    Notifications.NotificationHub hub)
{
    public const string SeenKindRequest = "request";

    public Task<CryptoResponse> HandleAsync(IncomingCryptoRequest incoming, CancellationToken ct) =>
        node.Mode.IsRelaxed() ? HandleRelaxedAsync(incoming, node.Mode, ct) : HandleStrictAsync(incoming, ct);

    private async Task<CryptoResponse> HandleStrictAsync(IncomingCryptoRequest incoming, CancellationToken ct)
    {
        var forward = incoming.Operation == ProtocolConstants.OperationForward;

        // Partes obligatorias
        if (incoming.RequestBytes is null || string.IsNullOrWhiteSpace(incoming.RequestSignature)
            || string.IsNullOrWhiteSpace(incoming.RequesterCertificatePem)
            || (forward ? incoming.Payload is null : incoming.Package is null))
        {
            throw new ProtocolException(ErrorCodes.Request,
                forward ? "Faltan partes: request, requestSignature, requesterCertificate y payload son obligatorias."
                        : "Faltan partes: request, requestSignature, requesterCertificate y package son obligatorias.");
        }

        // §13.2 #1: tamaño y, en inverse, las validaciones de §13.1 sobre el paquete (ADR 0005).
        if ((incoming.Payload?.LongLength ?? 0) + (incoming.Cover?.LongLength ?? 0) > ProtocolConstants.MaxBodyBytes)
        {
            throw new ProtocolException(ErrorCodes.Size, "El contenido supera 50 MB.");
        }

        ValidatedPackage? package = null;
        if (!forward)
        {
            package = await validator.ValidateAsync(incoming.Package!, PackageValidationOptions.ForInverse, ct);
        }

        var request = ParseRequest(incoming.RequestBytes, incoming.Operation);

        // §13.2 #2: certificado del solicitante, CN = requesterNode, huella fijada o confirmable.
        X509Certificate2? requesterCert = CertificateTools.LoadAndValidate(incoming.RequesterCertificatePem!, request.RequesterNode, node.Clock.GetUtcNow());
        var thumbprint = CertificateTools.Thumbprint(requesterCert);
        var pinned = await directory.GetPinnedThumbprintAsync(request.RequesterNode, ct);
        if (pinned is not null && !string.Equals(pinned, thumbprint, StringComparison.Ordinal))
        {
            throw new ProtocolException(ErrorCodes.CertUntrusted, $"La huella de {request.RequesterNode} no coincide con la fijada.");
        }

        // §13.2 #3: firma sobre los bytes exactos de la parte request.
        if (!RsaPss.Verify(requesterCert, incoming.RequestBytes, incoming.RequestSignature))
        {
            throw new ProtocolException(ErrorCodes.RequestSignature, "La firma de la petición no es válida.");
        }

        // §13.2 #4
        if (!string.Equals(request.TargetNode, node.NodeId, StringComparison.Ordinal))
        {
            throw new ProtocolException(ErrorCodes.Request, $"La petición es para {request.TargetNode}, no para {node.NodeId}.");
        }

        // §13.2 #5
        PackageValidator.CheckTimestamp(request.TimestampUtc, node.Clock);
        if (!await replay.TryMarkSeenAsync(SeenKindRequest, request.RequestId, ct))
        {
            throw new ProtocolException(ErrorCodes.Duplicate, "El requestId ya fue recibido.");
        }

        // ADR 0006: solicitante no fijado → se acepta y queda pendiente de confirmar en el directorio.
        if (pinned is null)
        {
            await directory.RegisterRequesterAsync(request.RequesterNode, incoming.RemoteIp, incoming.RequesterCertificatePem!, thumbprint, ct);
        }

        // §13.2 #6
        if (AlgorithmCatalog.ByCode(request.AlgorithmCode) is null)
        {
            throw new ProtocolException(ErrorCodes.Algorithm, $"Algoritmo desconocido: {request.AlgorithmCode}.");
        }

        if (!local.CanHandle(request.AlgorithmCode))
        {
            throw new ProtocolException(ErrorCodes.AlgorithmNotProvided, $"{node.NodeId} no provee {request.AlgorithmCode}.");
        }

        if (package is not null && package.Manifest.AlgorithmCode != request.AlgorithmCode)
        {
            throw new ProtocolException(ErrorCodes.Request, "El algoritmo del paquete no coincide con el de la petición.");
        }

        // §13.2 #7
        var secrets = request.Secrets is null
            ? new Dictionary<string, string>()
            : EnvelopeCrypto.OpenSecrets(request.Secrets, node.Identity, request.RequestId);

        return await ExecuteAsync(incoming, request, package, secrets, requesterCert, SecurityMode.Strict, [], ct);
    }

    private async Task<CryptoResponse> ExecuteAsync(IncomingCryptoRequest incoming, CryptoRequest request, ValidatedPackage? package,
        Dictionary<string, string> secrets, X509Certificate2? requesterCert, SecurityMode mode, List<string> warnings, CancellationToken ct)
    {
        var forward = incoming.Operation == ProtocolConstants.OperationForward;
        await audit.LogAsync("crypto." + incoming.Operation, request.RequesterNode, null, $"{request.AlgorithmCode} {request.RequestId}", ct);

        // §13.2 #8 (opciones y secretos según el perfil) se valida dentro del algoritmo → E-PARAMS.
        var options = request.Options ?? new Dictionary<string, string>();
        var work = Task.Run(async () =>
        {
            try
            {
                OperationResult result = forward
                    ? await local.ForwardAsync(new ForwardRequest
                    {
                        AlgorithmCode = request.AlgorithmCode,
                        Payload = incoming.Payload!,
                        PayloadMode = request.PayloadMode,
                        OriginalFileName = string.IsNullOrWhiteSpace(request.OriginalFileName) ? ProtocolConstants.DefaultTextFileName : request.OriginalFileName,
                        Cover = incoming.Cover,
                        Options = options,
                        Secrets = secrets,
                        KeyId = request.KeyId,
                        RequestId = request.RequestId,
                        Mode = mode,
                        Warnings = warnings,
                    }, CancellationToken.None)
                    : await local.InverseValidatedAsync(package!, new InverseRequest
                    {
                        AlgorithmCode = request.AlgorithmCode,
                        PackageZip = incoming.Package!,
                        Options = options,
                        Secrets = secrets,
                        RequestId = request.RequestId,
                        RecipientCertificate = requesterCert,
                        RecipientNode = request.RequesterNode,
                        Mode = mode,
                        Warnings = warnings,
                        PlaintextResult = requesterCert is null,
                    }, CancellationToken.None);
                return (result.Zip!, result.FileName!);
            }
            finally
            {
                // §10.6 #5: descartar secretos de memoria.
                foreach (var key in secrets.Keys.ToList())
                {
                    secrets[key] = string.Empty;
                }
            }
        }, CancellationToken.None);

        var timeout = SyncTimeout(mode);
        if (timeout > TimeSpan.Zero && await Task.WhenAny(work, Task.Delay(timeout, ct)) == work)
        {
            var (zip, name) = await work;
            await LogWarningsAsync(request, warnings, mode, ct);
            return new CryptoResponse(zip, name, null, request.RequestId) { Warnings = warnings };
        }

        var job = jobs.Track(request.RequesterNode, request.RequestId, work, j =>
            hub.Publish(new Notifications.NodeEvent(Notifications.NodeEventKind.JobCompleted,
                $"Trabajo {j.JobId} para {j.RequesterNode}: {j.State}", node.Clock.GetUtcNow(), j.RequesterNode)));
        await directory.RecordOperationAsync(new RemoteOperationEntity
        {
            RequestId = request.RequestId,
            Direction = OperationDirections.Incoming,
            PeerNode = request.RequesterNode,
            AlgorithmCode = request.AlgorithmCode,
            Operation = incoming.Operation,
            JobId = job.JobId,
            State = ProtocolConstants.JobRunning,
        }, ct);
        await LogWarningsAsync(request, warnings, mode, ct);
        return new CryptoResponse(null, null,
            new JobAccepted(job.JobId, $"/api/jobs/{job.JobId}", ProtocolConstants.JobRetryAfterSeconds), request.RequestId)
        { Warnings = warnings };
    }

    /// <summary>
    /// Tope síncrono: en Estricto el configurado (30 s por omisión); en los modos relajados el mayor entre el
    /// configurado y el del modo, salvo que la configuración lo desactive con 0.
    /// </summary>
    private TimeSpan SyncTimeout(SecurityMode mode)
    {
        var configured = TimeSpan.FromSeconds(node.Options.SyncTimeoutSeconds);
        return !mode.IsRelaxed() || configured <= TimeSpan.Zero
            ? configured
            : configured > mode.Timeouts().SyncLimit ? configured : mode.Timeouts().SyncLimit;
    }

    private async Task LogWarningsAsync(CryptoRequest request, List<string> warnings, SecurityMode mode, CancellationToken ct)
    {
        if (warnings.Count > 0)
        {
            await audit.LogAsync(AuditService.EventApiWarning, request.RequesterNode, null,
                $"{request.AlgorithmCode} {request.RequestId} ({mode.DisplayName()}): " + string.Join(" | ", warnings.Take(6)), ct);
        }
    }

    /// <summary>
    /// ADR 0018: las validaciones de §13.2 en modo Tolerante o Demostración. Firma y certificado del
    /// solicitante pueden faltar; los campos de la petición se completan; los secretos aceptan sobres no
    /// estándar (y en Demostración, en claro). Lo presente e incorrecto se rechaza en Tolerante.
    /// </summary>
    private async Task<CryptoResponse> HandleRelaxedAsync(IncomingCryptoRequest incoming, SecurityMode mode, CancellationToken ct)
    {
        var forward = incoming.Operation == ProtocolConstants.OperationForward;
        var demo = mode.IsDemo();
        var warnings = new List<string>();

        void FailOrWarn(string code, string detail)
        {
            if (!demo)
            {
                throw new ProtocolException(code, detail);
            }

            warnings.Add(detail);
        }

        if (incoming.RequestBytes is null || incoming.RequestBytes.Length == 0 || (forward ? incoming.Payload is null : incoming.Package is null))
        {
            throw new ProtocolException(ErrorCodes.Request,
                forward ? "Faltan partes: request y payload son obligatorias." : "Faltan partes: request y package son obligatorias.");
        }

        if ((incoming.Payload?.LongLength ?? 0) + (incoming.Cover?.LongLength ?? 0) > ProtocolConstants.MaxBodyBytes)
        {
            throw new ProtocolException(ErrorCodes.Size, "El contenido supera 50 MB.");
        }

        ValidatedPackage? package = null;
        if (!forward)
        {
            package = await validator.ValidateAsync(incoming.Package!,
                PackageValidationOptions.ForInverse with { Mode = mode, HeaderNode = incoming.HeaderNode }, ct);
            if (package.Warnings is { } pw)
            {
                warnings.AddRange(pw.Select(w => "Paquete: " + w));
            }
        }

        // Certificado del solicitante (puede faltar) para deducir requesterNode.
        var certWarnings = new List<string>();
        var requesterCert = CertificateTools.Load(incoming.RequesterCertificatePem, null, node.Clock.GetUtcNow(), mode, certWarnings);
        var certNode = requesterCert is null ? null : Identifiers.NormalizeNodeId(CertificateTools.CommonName(requesterCert));
        var parsed = ParseRequestRelaxed(incoming.RequestBytes, incoming.Operation, mode, certNode ?? Identifiers.NormalizeNodeId(incoming.HeaderNode),
            node.NodeId, node.Clock.GetUtcNow(), warnings);
        var request = parsed.Request;

        string? requesterPem = incoming.RequesterCertificatePem;
        if (requesterCert is null && await directory.FindAsync(request.RequesterNode, ct) is { CertificatePem: { } stored })
        {
            requesterCert = CertificateTools.Load(stored, request.RequesterNode, node.Clock.GetUtcNow(), mode, certWarnings);
            requesterPem = stored;
            if (requesterCert is not null)
            {
                warnings.Add($"Sin certificado en la petición; se usó el de {request.RequesterNode} guardado en Nodos.");
            }
        }
        else if (requesterCert is not null && certNode is not null && certNode != request.RequesterNode)
        {
            warnings.Add($"El CN del certificado ({certNode}) no coincide con requesterNode {request.RequesterNode}.");
        }

        warnings.AddRange(certWarnings);

        // Huella fijada.
        var thumbprint = requesterCert is null ? null : CertificateTools.Thumbprint(requesterCert);
        var pinned = await directory.GetPinnedThumbprintAsync(request.RequesterNode, ct);
        if (pinned is not null && thumbprint is not null && !string.Equals(pinned, thumbprint, StringComparison.Ordinal))
        {
            FailOrWarn(ErrorCodes.CertUntrusted, $"La huella de {request.RequesterNode} no coincide con la fijada.");
        }

        // Firma sobre los bytes exactos de la parte request.
        if (requesterCert is null || string.IsNullOrWhiteSpace(incoming.RequestSignature))
        {
            warnings.Add("Petición sin firma: no se puede comprobar quién la envió.");
        }
        else if (!RsaPss.Verify(requesterCert, incoming.RequestBytes, incoming.RequestSignature))
        {
            if (RsaPss.VerifyPkcs1(requesterCert, incoming.RequestBytes, incoming.RequestSignature))
            {
                warnings.Add("Petición firmada con RSA PKCS#1 v1.5 (el estándar pide RSA-PSS).");
            }
            else
            {
                FailOrWarn(ErrorCodes.RequestSignature, "La firma de la petición no es válida.");
            }
        }

        if (!string.Equals(request.TargetNode, node.NodeId, StringComparison.Ordinal))
        {
            FailOrWarn(ErrorCodes.Request, $"La petición es para {request.TargetNode}, no para {node.NodeId}.");
        }

        // Ventana de tiempo y anti-repetición según el modo.
        var window = mode.Timeouts().TimestampWindow;
        if (Identifiers.TryParseTimestamp(request.TimestampUtc, out var ts))
        {
            var skew = (node.Clock.GetUtcNow() - ts).Duration();
            if (window is { } w && skew > w)
            {
                throw new ProtocolException(ErrorCodes.Timestamp, $"timestampUtc está fuera de la ventana de ±{w.TotalHours:0} h.");
            }

            if (skew > ProtocolConstants.TimestampWindow)
            {
                warnings.Add($"timestampUtc difiere {skew.TotalMinutes:0} min del reloj local (el estándar permite ±10 min).");
            }
        }

        if (!await replay.TryMarkSeenAsync(SeenKindRequest, request.RequestId, ct))
        {
            FailOrWarn(ErrorCodes.Duplicate, "El requestId ya fue recibido.");
        }

        if (pinned is null && requesterPem is not null && thumbprint is not null && Identifiers.IsNodeId(request.RequesterNode)
            && request.RequesterNode != node.NodeId)
        {
            await directory.RegisterRequesterAsync(request.RequesterNode, incoming.RemoteIp, requesterPem, thumbprint, ct);
        }

        if (AlgorithmCatalog.ByCode(request.AlgorithmCode) is null)
        {
            throw new ProtocolException(ErrorCodes.Algorithm, $"Algoritmo desconocido: {request.AlgorithmCode}.");
        }

        if (!local.CanHandle(request.AlgorithmCode))
        {
            throw new ProtocolException(ErrorCodes.AlgorithmNotProvided, $"{node.NodeId} no provee {request.AlgorithmCode}.");
        }

        if (package is not null && package.Manifest.AlgorithmCode != request.AlgorithmCode)
        {
            FailOrWarn(ErrorCodes.Request, "El algoritmo del paquete no coincide con el de la petición.");
        }

        if (!forward && requesterCert is null && !demo)
        {
            throw new ProtocolException(ErrorCodes.Cert, "Para inverse se necesita el certificado del solicitante (para cifrar el resultado).");
        }

        var secrets = ReadSecretsRelaxed(parsed.Secrets, request.RequestId, mode, warnings);
        return await ExecuteAsync(incoming, request, package, secrets, requesterCert, mode, warnings, ct);
    }

    private Dictionary<string, string> ReadSecretsRelaxed(JsonElement? secrets, string requestId, SecurityMode mode, List<string> warnings)
    {
        if (secrets is not { } element || element.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        if (element.ValueKind == JsonValueKind.String)
        {
            var text = element.GetString() ?? string.Empty;
            try
            {
                using var doc = JsonDocument.Parse(text);
                return ReadSecretsRelaxed(doc.RootElement.Clone(), requestId, mode, warnings);
            }
            catch (JsonException)
            {
                if (!mode.IsDemo())
                {
                    throw new ProtocolException(ErrorCodes.EnvDecrypt, "secrets debe ser un sobre CC-ENV-1.");
                }

                warnings.Add("secrets venía como texto en claro; se usó como 'key'.");
                return new Dictionary<string, string>(StringComparer.Ordinal) { [Crypto.Algorithms.HmacSha256Algorithm.SecretKey] = text };
            }
        }

        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new ProtocolException(ErrorCodes.EnvDecrypt, "secrets debe ser un objeto.");
        }

        var fields = EnvelopeFields.FromLoose(element);
        if (fields.WrappedKeyBase64 is not null || fields.CiphertextBase64 is not null)
        {
            return EnvelopeCrypto.OpenSecrets(element, node.Identity, requestId, mode, warnings);
        }

        if (!mode.IsDemo())
        {
            throw new ProtocolException(ErrorCodes.EnvDecrypt, "Los secretos venían sin cifrar; solo se aceptan en modo Demostración.");
        }

        warnings.Add("Los secretos venían sin cifrar (sin sobre CC-ENV-1).");
        var plain = JsonSerializer.SerializeToUtf8Bytes(element);
        return EnvelopeCrypto.ReadSecrets(plain, mode, warnings);
    }

    /// <summary>Petición leída en modo relajado: la normalizada y el JSON de <c>secrets</c> tal como vino.</summary>
    public sealed record RelaxedRequest(CryptoRequest Request, JsonElement? Secrets);

    private static readonly string[] RequestFields =
    [
        "version", "requestId", "requesterNode", "targetNode", "timestampUtc", "algorithmCode", "operation", "payloadMode",
        "originalFileName", "options", "keyId", "secrets",
    ];

    /// <summary>
    /// ADR 0018: lee la parte <c>request</c> sin exigir el formato exacto. Completa <c>requestId</c>,
    /// <c>requesterNode</c> (del certificado o de <c>X-CC-Node</c>), <c>targetNode</c>, <c>timestampUtc</c>,
    /// <c>operation</c> (de la ruta) y <c>payloadMode</c>; convierte opciones no texto.
    /// </summary>
    public static RelaxedRequest ParseRequestRelaxed(byte[] bytes, string operation, SecurityMode mode, string? fallbackRequester,
        string selfNode, DateTimeOffset now, ICollection<string> warnings)
    {
        System.Text.Json.Nodes.JsonObject root;
        try
        {
            root = System.Text.Json.Nodes.JsonNode.Parse(bytes, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip })
                as System.Text.Json.Nodes.JsonObject
                ?? throw new ProtocolException(ErrorCodes.Request, "La parte request debe ser un objeto JSON.");
        }
        catch (JsonException ex)
        {
            throw new ProtocolException(ErrorCodes.Request, "La parte request no es JSON válido.", ex);
        }

        PackageValidator.NormalizeKeys(root, RequestFields, warnings);
        string Text(string name) => root[name] switch
        {
            System.Text.Json.Nodes.JsonValue v when v.TryGetValue<string>(out var t) => t,
            System.Text.Json.Nodes.JsonValue v => v.ToJsonString().Trim('"'),
            _ => string.Empty,
        };

        var version = Text("version");
        if (version.Length > 0 && version != ProtocolConstants.ProtocolVersion)
        {
            if (!(version.StartsWith('2') || version.StartsWith("v2", StringComparison.OrdinalIgnoreCase)) && !mode.IsDemo())
            {
                throw new ProtocolException(ErrorCodes.Version, $"Versión de protocolo no soportada: {version}.");
            }

            warnings.Add($"Versión «{version}» tratada como 2.0.");
        }

        var requestId = Text("requestId").Trim().ToLowerInvariant();
        if (!Identifiers.IsUuidV4(requestId))
        {
            var raw = Text("requestId");
            if (raw.Length > 0 && Guid.TryParse(raw, out var g))
            {
                requestId = g.ToString("D");
                warnings.Add("requestId no es UUID v4 en minúsculas; se normalizó.");
            }
            else
            {
                warnings.Add(raw.Length == 0 ? "Sin requestId; se asignó uno." : "requestId no es UUID; se asignó uno.");
                requestId = Identifiers.NewUuid();
            }
        }

        var requester = Identifiers.NormalizeNodeId(Text("requesterNode")) ?? fallbackRequester;
        if (requester is null)
        {
            throw new ProtocolException(ErrorCodes.Request, "No se pudo saber quién pide: falta requesterNode, X-CC-Node y certificado.");
        }

        if (requester != Text("requesterNode"))
        {
            warnings.Add($"requesterNode «{Text("requesterNode")}» se interpretó como {requester}.");
        }

        var target = Identifiers.NormalizeNodeId(Text("targetNode"));
        if (target is null)
        {
            warnings.Add("Sin targetNode válido; se asumió " + selfNode + ".");
            target = selfNode;
        }

        var timestamp = Text("timestampUtc");
        string timestampUtc;
        if (Identifiers.TryParseFlexibleTimestamp(timestamp, out var ts))
        {
            timestampUtc = Identifiers.FormatTimestamp(ts);
        }
        else
        {
            warnings.Add(timestamp.Length == 0 ? "Sin timestampUtc; se usó la hora de recepción." : "timestampUtc ilegible; se usó la hora de recepción.");
            timestampUtc = Identifiers.FormatTimestamp(Identifiers.TruncateToSeconds(now));
        }

        var info = AlgorithmCatalog.ByCodeLoose(Text("algorithmCode"));
        var algorithmCode = info?.Code ?? Text("algorithmCode").Trim().ToUpperInvariant();
        if (info is not null && info.Code != Text("algorithmCode"))
        {
            warnings.Add($"algorithmCode «{Text("algorithmCode")}» se interpretó como {info.Code}.");
        }

        var declaredOp = Text("operation").Trim().ToLowerInvariant();
        if (declaredOp.Length > 0 && declaredOp != operation)
        {
            warnings.Add($"operation «{Text("operation")}» no coincide con la ruta; se usó {operation}.");
        }

        var payloadMode = Text("payloadMode").Trim().ToLowerInvariant();
        if (payloadMode is not (ProtocolConstants.PayloadText or ProtocolConstants.PayloadFile or ProtocolConstants.PayloadImage or ProtocolConstants.PayloadMultipart))
        {
            if (payloadMode.Length > 0)
            {
                warnings.Add($"payloadMode «{payloadMode}» desconocido; se usó file.");
            }

            payloadMode = ProtocolConstants.PayloadFile;
        }

        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root["options"] is System.Text.Json.Nodes.JsonObject opts)
        {
            foreach (var (k, v) in opts)
            {
                options[k] = v switch
                {
                    null => string.Empty,
                    System.Text.Json.Nodes.JsonValue jv when jv.TryGetValue<string>(out var t) => t,
                    System.Text.Json.Nodes.JsonValue jv => jv.ToJsonString().Trim('"'),
                    _ => v.ToJsonString(),
                };
            }
        }

        JsonElement? secrets = root["secrets"] is { } sn ? JsonSerializer.SerializeToElement(sn) : null;
        var keyId = Text("keyId");
        var request = new CryptoRequest
        {
            Version = ProtocolConstants.ProtocolVersion,
            RequestId = requestId,
            RequesterNode = requester,
            TargetNode = target,
            TimestampUtc = timestampUtc,
            AlgorithmCode = algorithmCode,
            Operation = operation,
            PayloadMode = payloadMode,
            OriginalFileName = Text("originalFileName"),
            Options = options,
            KeyId = keyId.Length == 0 ? null : keyId,
        };
        return new RelaxedRequest(request, secrets);
    }

    /// <summary>Lee y valida el objeto <c>request</c>; errores → <c>E-REQUEST</c> / <c>E-VERSION</c>.</summary>
    public static CryptoRequest ParseRequest(byte[] bytes, string operation)
    {
        CryptoRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<CryptoRequest>(bytes, ProtocolJson.Options);
        }
        catch (JsonException ex)
        {
            throw new ProtocolException(ErrorCodes.Request, "La parte request no es JSON válido o le faltan campos.", ex);
        }

        if (request is null)
        {
            throw new ProtocolException(ErrorCodes.Request, "La parte request está vacía.");
        }

        if (request.Version != ProtocolConstants.ProtocolVersion)
        {
            throw new ProtocolException(ErrorCodes.Version, $"Versión de protocolo no soportada: {request.Version}.");
        }

        var bad = new List<string>();
        if (!Identifiers.IsUuidV4(request.RequestId))
        {
            bad.Add("requestId");
        }

        if (!Identifiers.IsNodeId(request.RequesterNode))
        {
            bad.Add("requesterNode");
        }

        if (!Identifiers.IsNodeId(request.TargetNode))
        {
            bad.Add("targetNode");
        }

        if (!Identifiers.IsTimestamp(request.TimestampUtc))
        {
            bad.Add("timestampUtc");
        }

        if (request.Operation != operation)
        {
            bad.Add("operation");
        }

        if (request.PayloadMode is not (ProtocolConstants.PayloadText or ProtocolConstants.PayloadFile
            or ProtocolConstants.PayloadImage or ProtocolConstants.PayloadMultipart))
        {
            bad.Add("payloadMode");
        }

        if (request.Options?.Values.Any(v => v is null) == true)
        {
            bad.Add("options");
        }

        if (bad.Count > 0)
        {
            throw new ProtocolException(ErrorCodes.Request, "Campos inválidos en request: " + string.Join(", ", bad) + ".");
        }

        return request;
    }

}
