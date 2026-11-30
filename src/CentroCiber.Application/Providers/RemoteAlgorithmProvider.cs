using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CentroCiber.Application.Services;
using CentroCiber.Crypto.Envelope;
using CentroCiber.Crypto.Protocol;
using CentroCiber.Infrastructure.Data.Entities;
using CentroCiber.Infrastructure.Http;
using CentroCiber.Packaging;
using CentroCiber.Packaging.Client;
using CentroCiber.Packaging.Contracts;

namespace CentroCiber.Application.Providers;

/// <summary>Disponibilidad de un algoritmo para la interfaz (§11.6).</summary>
public sealed record ProviderAvailability(AlgorithmInfo Algorithm, string? ProviderNode, bool IsLocal, bool Available, string Reason);

/// <summary>El dueño del algoritmo no se puede usar (fuera de línea, sin confirmar, sin proveedor…).</summary>
public sealed class ProviderUnavailableException(string message) : Exception(message)
{
    public ProviderUnavailableException()
        : this("Proveedor no disponible.")
    {
    }

    public ProviderUnavailableException(string message, Exception inner)
        : this(message + " " + inner.Message)
    {
    }
}

/// <summary>
/// Proveedor remoto (plan §3.2): elige al dueño del algoritmo, firma la petición, cifra los secretos
/// para él (§8.3), envía <c>/api/crypto/*</c> y maneja <c>200</c>, <c>202</c> (consulta de <c>jobId</c>)
/// y <c>problem+json</c>. Todo paquete recibido se valida con §13.1.
/// </summary>
public sealed class RemoteAlgorithmProvider(
    NodeContext node,
    NodeDirectory directory,
    NodeHttpClientFactory httpFactory,
    PackageValidator validator,
    AuditService audit)
{
    private readonly TimeSpan? fixedJobWait;

    /// <summary>Tiempo máximo esperando un trabajo asíncrono antes de devolverlo como pendiente (2 min en Estricto).</summary>
    public TimeSpan JobWait
    {
        get => fixedJobWait ?? node.Timeouts.RemoteJobWait;
        init => fixedJobWait = value;
    }

    /// <summary>§4.4: preferir al dueño de la tabla 4.1; para reservados, el <c>teamNumber</c> menor.</summary>
    public async Task<ProviderAvailability> GetAvailabilityAsync(AlgorithmInfo info, CancellationToken ct = default)
    {
        if (info.OwnerTeam == node.TeamNumber)
        {
            return new ProviderAvailability(info, node.NodeId, true, true, "Algoritmo propio (local).");
        }

        var nodes = (await directory.ListAsync(ct)).Where(n => !n.IsSelf).ToList();
        var announcing = nodes.Where(n => n.Algorithms.Split(',').Contains(info.Code, StringComparer.Ordinal)).ToList();
        NodeEntity? candidate = info.OwnerNodeId is { } owner
            ? nodes.FirstOrDefault(n => n.NodeId == owner) ?? announcing.OrderBy(n => n.TeamNumber).FirstOrDefault()
            : announcing.Where(Usable).OrderBy(n => n.TeamNumber).FirstOrDefault() ?? announcing.OrderBy(n => n.TeamNumber).FirstOrDefault();

        if (candidate is null)
        {
            return new ProviderAvailability(info, info.OwnerNodeId, false, false, info.OwnerNodeId is null
                ? "Sin proveedor: ningún nodo anuncia este algoritmo reservado."
                : $"{info.OwnerNodeId} no está en el directorio. Búscalo en Nodos o dalo de alta manualmente.");
        }

        var relaxed = node.Mode.IsRelaxed();
        var reason = candidate.Status != ProtocolConstants.StatusOnline && !relaxed ? $"{candidate.NodeId} está fuera de línea."
            : candidate.TrustState == TrustStates.ThumbprintChanged ? $"La huella de {candidate.NodeId} cambió; acéptala de nuevo en Nodos."
            : candidate.TrustState != TrustStates.Pinned ? $"Confirma la huella de {candidate.NodeId} en Nodos (TOFU)."
            : !candidate.Algorithms.Split(',').Contains(info.Code, StringComparer.Ordinal) ? $"{candidate.NodeId} no anuncia {info.Code}."
            : candidate.CertificatePem is null && !node.Mode.IsDemo() ? $"Falta el certificado de {candidate.NodeId}."
            : candidate.Status != ProtocolConstants.StatusOnline ? $"{candidate.NodeId} aparece fuera de línea; se intentará de todos modos ({node.Mode.DisplayName()})."
            : candidate.CertificatePem is null ? $"Disponible en {candidate.NodeId} sin certificado (solo sin secretos, Demostración)."
            : $"Disponible en {candidate.NodeId}.";
        return new ProviderAvailability(info, candidate.NodeId, false, Usable(candidate) && candidate.Algorithms.Split(',').Contains(info.Code, StringComparer.Ordinal), reason);
    }

    public async Task<OperationResult> ForwardAsync(ForwardRequest request, CancellationToken ct)
    {
        var owner = await RequireOwnerAsync(request.AlgorithmCode, ct);
        var warnings = new List<string>();
        using var ownerCert = OwnerCertificate(owner, request.Secrets.Count > 0);
        var signed = CryptoRequestBuilder.Create(node.Identity, new CryptoRequestSpec
        {
            TargetNode = owner.NodeId,
            TargetCertificate = ownerCert,
            AlgorithmCode = request.AlgorithmCode,
            Operation = ProtocolConstants.OperationForward,
            PayloadMode = request.PayloadMode,
            OriginalFileName = request.OriginalFileName,
            Options = request.Options,
            Secrets = request.Secrets,
            KeyId = request.KeyId,
        }, node.Clock);
        var (zip, jobId) = await SendAsync(owner, "/api/crypto/forward", signed.Request,
            () => signed.ToMultipart(request.Payload, request.OriginalFileName, request.Cover), warnings, ct);
        if (zip is null)
        {
            return new OperationResult { PendingJobId = jobId, PendingRequestId = signed.Request.RequestId, ProviderNode = owner.NodeId, Warnings = warnings };
        }

        var package = await ValidateResponseAsync(zip, owner.NodeId, ProtocolConstants.PacketTypePackage, signed.Request.RequestId, warnings, ct);
        await directory.UpdateOperationAsync(signed.Request.RequestId, ProtocolConstants.JobDone, null, null, null, null, ct);
        return new OperationResult
        {
            Zip = zip,
            FileName = PackageNaming.FileName(package.Manifest),
            Manifest = package.Manifest,
            ProviderNode = owner.NodeId,
            Warnings = warnings,
        };
    }

    public async Task<OperationResult> InverseAsync(InverseRequest request, CancellationToken ct)
    {
        var owner = await RequireOwnerAsync(request.AlgorithmCode, ct);
        var warnings = new List<string>();
        using var ownerCert = OwnerCertificate(owner, request.Secrets.Count > 0);
        var source = await validator.ValidateAsync(request.PackageZip, PackageValidationOptions.ForInverse, ct);
        var signed = CryptoRequestBuilder.Create(node.Identity, new CryptoRequestSpec
        {
            TargetNode = owner.NodeId,
            TargetCertificate = ownerCert,
            AlgorithmCode = request.AlgorithmCode,
            Operation = ProtocolConstants.OperationInverse,
            PayloadMode = source.Manifest.PayloadMode,
            OriginalFileName = source.Manifest.OriginalFileName,
            Options = request.Options,
            Secrets = request.Secrets,
            KeyId = source.Manifest.KeyRef?.KeyId,
        }, node.Clock);
        var (zip, jobId) = await SendAsync(owner, "/api/crypto/inverse", signed.Request, () => signed.ToMultipart(packageZip: request.PackageZip), warnings, ct);
        if (zip is null)
        {
            return new OperationResult { PendingJobId = jobId, PendingRequestId = signed.Request.RequestId, ProviderNode = owner.NodeId, Warnings = warnings };
        }

        return await CompleteInverseAsync(zip, owner.NodeId, signed.Request.RequestId, ct, source.RawPacketId ?? source.Manifest.PacketId, warnings);
    }

    /// <summary>Valida un <c>result</c> y abre su <c>resultEnvelope</c> con la llave propia (§11.4).</summary>
    public async Task<OperationResult> CompleteInverseAsync(byte[] zip, string ownerNode, string requestId, CancellationToken ct,
        string? sourcePacketId = null, List<string>? warnings = null)
    {
        warnings ??= [];
        var result = await ValidateResponseAsync(zip, ownerNode, ProtocolConstants.PacketTypeResult, requestId, warnings, ct);

        // ADR 0017: AAD estándar = packetId del resultado; se toleran requestId y packetId de origen.
        // ADR 0018: en modos relajados, además las variantes no estándar del sobre (y en Demostración, resultado en claro).
        var original = ResultEnvelopeOpener.Open(result.Manifest.ResultEnvelope, result.Data, node.Identity,
            [result.Manifest.PacketId, result.RawPacketId, requestId, result.Manifest.RequestId, sourcePacketId], node.Mode, warnings);
        await directory.UpdateOperationAsync(requestId, ProtocolConstants.JobDone, null, null, null, null, ct);
        return new OperationResult
        {
            Zip = zip,
            FileName = PackageNaming.FileName(result.Manifest),
            Manifest = result.Manifest,
            Original = original,
            ProviderNode = ownerNode,
            Warnings = warnings,
        };
    }

    /// <summary>Consulta un trabajo pendiente y descarga su resultado si ya terminó (§10.7).</summary>
    public async Task<byte[]?> TryFetchJobAsync(string ownerNode, string jobId, string requestId, CancellationToken ct)
    {
        var owner = await directory.FindAsync(ownerNode, ct) ?? throw new ProviderUnavailableException($"{ownerNode} ya no está en el directorio.");
        var relaxed = node.Mode.IsRelaxed();
        using var statusResponse = await SendResilientAsync(owner, b => Message(HttpMethod.Get, new Uri(b, $"/api/jobs/{jobId}"), requestId), null, ct);
        await ThrowIfProblemAsync(statusResponse, owner.NodeId, ct);
        var body = await statusResponse.Content.ReadAsStringAsync(ct);
        var status = relaxed
            ? LooseContracts.JobStatus(body, jobId) ?? throw new ProtocolException(ErrorCodes.Internal, $"{owner.NodeId} respondió un estado de trabajo ilegible.")
            : JsonSerializer.Deserialize<JobStatusResponse>(body)!;
        if (status.State == ProtocolConstants.JobFailed)
        {
            await directory.UpdateOperationAsync(requestId, ProtocolConstants.JobFailed, jobId, status.Error?.Code, status.Error?.Detail, null, ct);
            throw new ProtocolException(status.Error?.Code ?? ErrorCodes.Internal, $"{owner.NodeId}: {status.Error?.Detail ?? "el trabajo falló."}");
        }

        if (status.State != ProtocolConstants.JobDone)
        {
            return null;
        }

        var resultPath = status.ResultUrl is { Length: > 0 } url && (relaxed || url.StartsWith('/')) ? url : $"/api/jobs/{jobId}/result";
        using var resultResponse = await SendResilientAsync(owner, b => Message(HttpMethod.Get, new Uri(b, resultPath), requestId), null, ct);
        await ThrowIfProblemAsync(resultResponse, owner.NodeId, ct);
        var zip = await resultResponse.Content.ReadAsByteArrayAsync(ct);
        return relaxed ? LooseContracts.ZipBody(zip, null) : zip;
    }

    /// <summary>Envía un paquete a la bandeja de otro nodo (§11.3), re-firmado (§9.6).</summary>
    public async Task<ReceiveResponse> SendToInboxAsync(string targetNode, byte[] zip, CancellationToken ct)
    {
        var target = await directory.FindAsync(targetNode, ct) ?? throw new ProviderUnavailableException($"{targetNode} no está en el directorio.");
        if (!Usable(target))
        {
            throw new ProviderUnavailableException($"{targetNode} no está disponible (en línea y con huella confirmada).");
        }

        var original = await validator.ValidateAsync(zip, PackageValidationOptions.ForInverse with { ExpectedPacketType = null }, ct);
        var forwarded = PackageForwarder.Forward(original, node.Identity, node.SourceIp, node.Clock);
        HttpContent BuildContent()
        {
            var content = new MultipartFormDataContent();
            var file = new ByteArrayContent(forwarded.Zip);
            file.Headers.ContentType = new MediaTypeHeaderValue(ProtocolConstants.ZipContentType);
            content.Add(file, ProtocolConstants.PartPackage, forwarded.FileName);
            return content;
        }

        HttpResponseMessage response;
        try
        {
            response = await SendResilientAsync(target, b =>
            {
                var msg = Message(HttpMethod.Post, new Uri(b, "/api/requests/receive"), forwarded.Manifest.PacketId);
                msg.Content = BuildContent();
                return msg;
            }, null, ct);
            await ThrowIfProblemAsync(response, target.NodeId, ct);
        }
        catch (ProtocolException ex)
        {
            await audit.LogAsync(AuditService.EventDelegateError, targetNode, ex.Code, "Envío a bandeja: " + ex.Message, ct);
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            await audit.LogAsync(AuditService.EventDelegateError, targetNode, ErrorCodes.Timeout, "Envío a bandeja: " + ex.Message, ct);
            throw new ProviderUnavailableException($"No se pudo contactar a {targetNode}: {ex.Message}");
        }

        using var _ = response;
        await audit.LogAsync(AuditService.EventOutboxSent, targetNode, null, $"{forwarded.Manifest.AlgorithmCode} {forwarded.Manifest.PacketId}", ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        try
        {
            return JsonSerializer.Deserialize<ReceiveResponse>(body, LooseJson)
                ?? new ReceiveResponse(forwarded.Manifest.PacketId, RequestStates.Pending, Identifiers.FormatTimestamp(node.Clock.GetUtcNow()));
        }
        catch (JsonException) when (node.Mode.IsRelaxed())
        {
            // Algunos nodos responden 200/202 sin cuerpo JSON: el envío sí llegó.
            return new ReceiveResponse(forwarded.Manifest.PacketId, RequestStates.Pending, Identifiers.FormatTimestamp(node.Clock.GetUtcNow()));
        }
    }

    private static readonly JsonSerializerOptions LooseJson = new() { PropertyNameCaseInsensitive = true };

    /// <summary>
    /// Nodo utilizable: en Estricto, en línea, con huella confirmada y certificado. En los modos relajados también si
    /// aparece fuera de línea (se intenta igual); en Demostración, también sin certificado (confirmado por IP).
    /// </summary>
    private bool Usable(NodeEntity n) =>
        (n.Status == ProtocolConstants.StatusOnline || node.Mode.IsRelaxed())
        && n.TrustState == TrustStates.Pinned
        && (n.CertificatePem is not null || node.Mode.IsDemo());

    /// <summary>Certificado del dueño; sin certificado solo se puede pedir algo sin secretos (Demostración).</summary>
    private static X509Certificate2? OwnerCertificate(NodeEntity owner, bool needsSecrets)
    {
        if (owner.CertificatePem is { } pem)
        {
            return X509Certificate2.CreateFromPem(pem);
        }

        return needsSecrets
            ? throw new ProviderUnavailableException($"{owner.NodeId} no publicó certificado: EQ08 no envía secretos sin cifrar.")
            : null;
    }

    private async Task<NodeEntity> RequireOwnerAsync(string code, CancellationToken ct)
    {
        var info = AlgorithmCatalog.ByCode(code) ?? throw new ProtocolException(ErrorCodes.Algorithm, $"Algoritmo desconocido: {code}.");
        var availability = await GetAvailabilityAsync(info, ct);
        if (!availability.Available || availability.ProviderNode is null)
        {
            throw new ProviderUnavailableException($"{code} no disponible: {availability.Reason}");
        }

        return (await directory.FindAsync(availability.ProviderNode, ct))!;
    }

    /// <summary>Destino HTTP: URL base, si es HTTPS con huella fijada y la fábrica del cliente.</summary>
    private sealed record Endpoint(Uri BaseUri, bool Https, Func<HttpClient> Create);

    /// <summary>
    /// §5.2: si ambos ofrecen HTTPS, usarlo y validar la huella fijada. En los modos relajados se agregan, en orden,
    /// HTTP en el puerto anunciado y HTTP en el puerto del estándar (5000 + n) si es distinto (ADR 0018).
    /// </summary>
    private List<Endpoint> Endpoints(NodeEntity target)
    {
        var list = new List<Endpoint>();
        if (node.HttpsActive && target.HttpsPort is { } https && target.PinnedThumbprintSha256 is { } pin)
        {
            list.Add(new Endpoint(new Uri($"https://{target.Ip}:{https}"), true, () => httpFactory.CreatePinned(pin)));
        }

        if (list.Count == 0 || node.Mode.IsRelaxed())
        {
            list.Add(new Endpoint(new Uri($"http://{target.Ip}:{target.HttpPort}"), false, httpFactory.CreatePlain));
        }

        var standardPort = ProtocolConstants.HttpPortFor(target.TeamNumber);
        if (node.Mode.IsRelaxed() && standardPort != target.HttpPort && target.TeamNumber is > 0 and < 100)
        {
            list.Add(new Endpoint(new Uri($"http://{target.Ip}:{standardPort}"), false, httpFactory.CreatePlain));
        }

        return list;
    }

    private static bool IsTransient(HttpStatusCode code) =>
        code is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests or HttpStatusCode.InternalServerError
            or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    /// <summary>
    /// Envía la petición que arma <paramref name="build"/> para cada URL base. En Estricto: un solo intento al destino
    /// de §5.2. En los modos relajados (ADR 0018): reintentos con espera (1 s, 3 s, 7 s, o <c>Retry-After</c>) ante
    /// errores de red, tiempo agotado, 408/429/5xx; respaldo de HTTPS a HTTP y puerto alterno. Un error de huella TLS
    /// solo se salta en Demostración.
    /// </summary>
    private async Task<HttpResponseMessage> SendResilientAsync(NodeEntity target, Func<Uri, HttpRequestMessage> build,
        ICollection<string>? warnings, CancellationToken ct)
    {
        var mode = node.Mode;
        var endpoints = Endpoints(target);
        var delays = mode.Timeouts().RetryDelays;
        Exception? last = null;
        for (var attempt = 0; attempt <= delays.Count; attempt++)
        {
            TimeSpan? retryAfter = null;
            foreach (var endpoint in endpoints)
            {
                using var http = endpoint.Create();
                var msg = build(endpoint.BaseUri);
                try
                {
                    var response = await http.SendAsync(msg, ct);
                    if (mode.IsRelaxed() && IsTransient(response.StatusCode) && attempt < delays.Count)
                    {
                        retryAfter = response.Headers.RetryAfter?.Delta;
                        last = new HttpRequestException($"{target.NodeId} respondió HTTP {(int)response.StatusCode}.");
                        response.Dispose();
                        break;
                    }

                    if (endpoint != endpoints[0] || attempt > 0)
                    {
                        var note = $"{target.NodeId} respondió en {endpoint.BaseUri} (intento {attempt + 1}).";
                        warnings?.Add(note);
                        await audit.LogAsync(AuditService.EventApiWarning, target.NodeId, null, note, ct);
                        if (!endpoint.Https && endpoint.BaseUri.Port != target.HttpPort)
                        {
                            await directory.UpdateHttpPortAsync(target.NodeId, endpoint.BaseUri.Port, ct);
                        }
                    }

                    return response;
                }
                catch (HttpRequestException ex) when (ex.InnerException is AuthenticationException)
                {
                    if (!mode.IsDemo())
                    {
                        throw new ProtocolException(ErrorCodes.CertUntrusted, $"El certificado TLS de {target.NodeId} no coincide con la huella fijada.", ex);
                    }

                    last = ex;
                }
                catch (Exception ex) when (mode.IsRelaxed() && !ct.IsCancellationRequested && ex is HttpRequestException or TaskCanceledException)
                {
                    last = ex;
                }
                finally
                {
                    msg.Dispose();
                }
            }

            if (attempt < delays.Count)
            {
                var wait = retryAfter is { } ra && ra > TimeSpan.Zero && ra < TimeSpan.FromSeconds(30) ? ra : delays[attempt];
                await Task.Delay(wait, ct);
            }
        }

        throw last switch
        {
            HttpRequestException h => h,
            TaskCanceledException t => t,
            null => new HttpRequestException($"No se pudo contactar a {target.NodeId}."),
            _ => new HttpRequestException(last.Message, last),
        };
    }

    private HttpRequestMessage Message(HttpMethod method, Uri uri, string requestId)
    {
        var msg = new HttpRequestMessage(method, uri);
        CryptoRequestBuilder.AddProtocolHeaders(msg, node.NodeId, requestId);
        return msg;
    }

    /// <summary>Devuelve el zip (200) o nulo si quedó un trabajo pendiente tras <see cref="JobWait"/>.</summary>
    private async Task<(byte[]? Zip, string? JobId)> SendAsync(NodeEntity owner, string path, CryptoRequest request, Func<HttpContent> content,
        List<string> warnings, CancellationToken ct)
    {
        await directory.RecordOperationAsync(new RemoteOperationEntity
        {
            RequestId = request.RequestId,
            Direction = OperationDirections.Outgoing,
            PeerNode = owner.NodeId,
            AlgorithmCode = request.AlgorithmCode,
            Operation = request.Operation,
            State = ProtocolConstants.JobRunning,
        }, ct);
        await audit.LogAsync("delegate." + request.Operation, owner.NodeId, null, $"{request.AlgorithmCode} {request.RequestId}", ct);
        var relaxed = node.Mode.IsRelaxed();
        try
        {
            using var response = await SendResilientAsync(owner, b =>
            {
                var msg = Message(HttpMethod.Post, new Uri(b, path), request.RequestId);
                msg.Content = content();
                return msg;
            }, warnings, ct);
            if (response.StatusCode == HttpStatusCode.Accepted)
            {
                var text = await response.Content.ReadAsStringAsync(ct);
                var job = (relaxed ? LooseContracts.Accepted(text) : JsonSerializer.Deserialize<JobAccepted>(text))
                    ?? throw new ProtocolException(ErrorCodes.Internal, "Respuesta 202 sin jobId.");
                await directory.UpdateOperationAsync(request.RequestId, ProtocolConstants.JobQueued, job.JobId, null, null, null, ct);
                return await WaitForJobAsync(owner.NodeId, job, request.RequestId, ct);
            }

            await ThrowIfProblemAsync(response, owner.NodeId, ct);
            var body = await response.Content.ReadAsByteArrayAsync(ct);
            return (relaxed ? LooseContracts.ZipBody(body, warnings) : body, null);
        }
        catch (ProtocolException ex)
        {
            await directory.UpdateOperationAsync(request.RequestId, ProtocolConstants.JobFailed, null, ex.Code, ex.Message, null, ct);
            await audit.LogAsync(AuditService.EventDelegateError, owner.NodeId, ex.Code, ex.Message, ct);
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            await directory.UpdateOperationAsync(request.RequestId, ProtocolConstants.JobFailed, null, ErrorCodes.Timeout, ex.Message, null, ct);
            throw new ProviderUnavailableException($"No se pudo contactar a {owner.NodeId}: {ex.Message}");
        }
    }

    private async Task<(byte[]? Zip, string? JobId)> WaitForJobAsync(string ownerNode, JobAccepted job, string requestId, CancellationToken ct)
    {
        var deadline = node.Clock.GetUtcNow() + JobWait;
        var delay = TimeSpan.FromSeconds(Math.Clamp(job.RetryAfterSeconds, 1, 30));
        while (node.Clock.GetUtcNow() < deadline)
        {
            await Task.Delay(delay, ct);
            try
            {
                var zip = await TryFetchJobAsync(ownerNode, job.JobId, requestId, ct);
                if (zip is not null)
                {
                    return (zip, job.JobId);
                }
            }
            catch (Exception ex) when (node.Mode.IsRelaxed() && !ct.IsCancellationRequested
                && (ex is HttpRequestException or TaskCanceledException || (ex is ProtocolException p && p.Code == ErrorCodes.JobNotFound)))
            {
                // ADR 0018: un 404 o un corte transitorio no detienen la espera.
            }
        }

        return (null, job.JobId);
    }

    private static async Task ThrowIfProblemAsync(HttpResponseMessage response, string nodeId, CancellationToken ct)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        var body = await response.Content.ReadAsStringAsync(ct);
        string code = ErrorCodes.Internal;
        var detail = $"HTTP {(int)response.StatusCode}";
        try
        {
            var problem = JsonSerializer.Deserialize<ProblemDocument>(body);
            if (problem is not null)
            {
                code = problem.Code is { } c && ErrorCodes.Catalog.ContainsKey(c) ? c : ErrorCodes.Internal;
                detail = problem.Detail ?? detail;
            }
        }
        catch (JsonException)
        {
        }

        throw new ProtocolException(code, $"{nodeId} respondió {code}: {detail}");
    }

    private async Task<ValidatedPackage> ValidateResponseAsync(byte[] zip, string ownerNode, string expectedType, string requestId,
        List<string> warnings, CancellationToken ct)
    {
        var p = await validator.ValidateAsync(zip, PackageValidationOptions.Inbox with { ExpectedPacketType = expectedType, HeaderNode = ownerNode }, ct);
        if (p.Warnings is { } pw)
        {
            warnings.AddRange(pw);
        }

        if (p.Manifest.SourceNode != ownerNode || p.Manifest.ProducerNode != ownerNode)
        {
            if (!node.Mode.IsDemo())
            {
                throw new ProtocolException(ErrorCodes.Cert, $"El paquete no fue producido por {ownerNode}.");
            }

            warnings.Add($"El paquete dice venir de {p.Manifest.SourceNode}/{p.Manifest.ProducerNode}, no de {ownerNode}.");
        }

        if (p.Manifest.RequestId is not null && p.Manifest.RequestId != requestId)
        {
            if (!node.Mode.IsDemo())
            {
                throw new ProtocolException(ErrorCodes.Request, "El paquete corresponde a otra petición.");
            }

            warnings.Add("El paquete trae otro requestId.");
        }

        return p;
    }
}
