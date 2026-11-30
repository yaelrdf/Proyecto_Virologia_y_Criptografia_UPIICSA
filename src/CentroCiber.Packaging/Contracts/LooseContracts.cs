using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using CentroCiber.Crypto.Protocol;

namespace CentroCiber.Packaging.Contracts;

/// <summary>
/// ADR 0018: lectura tolerante de respuestas de otros nodos (<c>/api/status</c>, <c>202</c> y
/// <c>/api/jobs/{id}</c>) en los modos relajados: nombres sin distinguir mayúsculas, campos faltantes y
/// estados escritos de otra forma.
/// </summary>
public static class LooseContracts
{
    private static readonly JsonSerializerOptions CaseInsensitive = new() { PropertyNameCaseInsensitive = true };

    private static JsonObject? Parse(string json)
    {
        try
        {
            return JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true }) as JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static JsonNode? Get(JsonObject obj, params string[] names)
    {
        foreach (var (k, v) in obj)
        {
            if (names.Any(n => string.Equals(n, k, StringComparison.OrdinalIgnoreCase)))
            {
                return v;
            }
        }

        return null;
    }

    private static string? Text(JsonNode? node) => node switch
    {
        JsonValue v when v.TryGetValue<string>(out var s) => s,
        JsonValue v => v.ToJsonString().Trim('"'),
        _ => null,
    };

    private static int? Number(JsonNode? node) =>
        int.TryParse(Text(node), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    /// <summary><c>/api/status</c> de otro nodo, completando lo que falte. Nulo si no es un objeto JSON.</summary>
    public static StatusResponse? Status(string json, string? expectedNodeId, int fallbackHttpPort)
    {
        var o = Parse(json);
        if (o is null)
        {
            return null;
        }

        var nodeId = Identifiers.NormalizeNodeId(Text(Get(o, "nodeId", "node", "id", "nodo"))) ?? expectedNodeId;
        if (nodeId is null)
        {
            return null;
        }

        var algorithms = new List<StatusAlgorithm>();
        if (Get(o, "algorithms", "algoritmos") is JsonArray list)
        {
            foreach (var item in list)
            {
                var code = item is JsonObject a ? Text(Get(a, "algorithmCode", "code", "codigo")) : Text(item);
                if (AlgorithmCatalog.ByCodeLoose(code) is { } info)
                {
                    algorithms.Add(new StatusAlgorithm(info.Id, info.Code));
                }
            }
        }

        return new StatusResponse
        {
            NodeId = nodeId,
            TeamNumber = int.Parse(nodeId.AsSpan(2), CultureInfo.InvariantCulture),
            ProtocolVersion = Text(Get(o, "protocolVersion", "version")) ?? ProtocolConstants.ProtocolVersion,
            Status = Text(Get(o, "status", "estado")) is { } st && st.Equals(ProtocolConstants.StatusOffline, StringComparison.OrdinalIgnoreCase)
                ? ProtocolConstants.StatusOffline
                : ProtocolConstants.StatusOnline,
            AcceptingPackages = !string.Equals(Text(Get(o, "acceptingPackages")), "false", StringComparison.OrdinalIgnoreCase),
            HttpPort = Number(Get(o, "httpPort", "port", "puerto")) ?? fallbackHttpPort,
            HttpsPort = Number(Get(o, "httpsPort")),
            Algorithms = algorithms,
            CertificateThumbprintSha256 = Hex.NormalizeThumbprint(Text(Get(o, "certificateThumbprintSha256", "certificateThumbprint", "thumbprint", "huella"))),
            ServerTimeUtc = Text(Get(o, "serverTimeUtc", "timestampUtc", "time")) ?? string.Empty,
        };
    }

    /// <summary>Respuesta <c>202</c>: <c>jobId</c> obligatorio; <c>retryAfterSeconds</c> por omisión 5 s y como máximo 30 s.</summary>
    public static JobAccepted? Accepted(string json)
    {
        var o = Parse(json);
        if (o is null || Text(Get(o, "jobId", "job", "id")) is not { Length: > 0 } jobId)
        {
            return null;
        }

        var retry = Number(Get(o, "retryAfterSeconds", "retryAfter")) ?? ProtocolConstants.JobRetryAfterSeconds;
        return new JobAccepted(jobId, Text(Get(o, "statusUrl")) ?? $"/api/jobs/{jobId}",
            retry <= 0 ? ProtocolConstants.JobRetryAfterSeconds : Math.Min(retry, 30));
    }

    /// <summary><c>/api/jobs/{id}</c> con estados escritos de otra forma (<c>completed</c>, <c>DONE</c>, <c>error</c>…).</summary>
    public static JobStatusResponse? JobStatus(string json, string jobId)
    {
        var o = Parse(json);
        if (o is null)
        {
            return null;
        }

        var state = (Text(Get(o, "state", "status", "estado")) ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "done" or "completed" or "complete" or "finished" or "success" or "succeeded" or "ok" or "terminado" => ProtocolConstants.JobDone,
            "failed" or "error" or "fail" or "fallido" => ProtocolConstants.JobFailed,
            "queued" or "pending" or "en cola" => ProtocolConstants.JobQueued,
            _ => ProtocolConstants.JobRunning,
        };
        JobError? error = null;
        if (Get(o, "error") is JsonObject e)
        {
            error = e.Deserialize<JobError>(CaseInsensitive);
        }
        else if (Text(Get(o, "error")) is { Length: > 0 } message)
        {
            error = new JobError(ErrorCodes.Internal, message);
        }

        return new JobStatusResponse
        {
            JobId = Text(Get(o, "jobId", "id")) ?? jobId,
            State = state,
            ProgressPercent = Number(Get(o, "progressPercent", "progress")) ?? 0,
            ResultUrl = Text(Get(o, "resultUrl", "result")),
            Error = error,
        };
    }

    /// <summary>
    /// Cuerpo de un <c>200</c> que debería ser un zip: si no empieza con <c>PK</c> y es JSON con un campo en Base64
    /// (<c>package</c>, <c>zip</c>, <c>file</c>, <c>data</c>…), se decodifica. Si no, se devuelve tal cual.
    /// </summary>
    public static byte[] ZipBody(byte[] body, ICollection<string>? warnings)
    {
        if (body.Length >= 2 && body[0] == (byte)'P' && body[1] == (byte)'K')
        {
            return body;
        }

        JsonObject? o;
        try
        {
            o = JsonNode.Parse(body) as JsonObject;
        }
        catch (JsonException)
        {
            return body;
        }

        if (o is null || Text(Get(o, "package", "zip", "file", "data", "result", "content", "paquete")) is not { Length: > 0 } b64)
        {
            return body;
        }

        try
        {
            var bytes = Convert.FromBase64String(b64);
            warnings?.Add("La respuesta traía el zip en Base64 dentro de un JSON.");
            return bytes;
        }
        catch (FormatException)
        {
            return body;
        }
    }
}
