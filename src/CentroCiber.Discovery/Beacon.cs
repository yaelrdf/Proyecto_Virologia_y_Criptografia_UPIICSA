using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CentroCiber.Crypto.Protocol;

namespace CentroCiber.Discovery;

/// <summary>Anuncio UDP <c>CC-BEACON</c> (§6.1).</summary>
public sealed record Beacon
{
    [JsonPropertyName("type")]
    public string Type { get; init; } = ProtocolConstants.BeaconType;

    [JsonPropertyName("protocolVersion")]
    public string ProtocolVersion { get; init; } = ProtocolConstants.ProtocolVersion;

    [JsonPropertyName("nodeId")]
    public required string NodeId { get; init; }

    [JsonPropertyName("teamNumber")]
    public required int TeamNumber { get; init; }

    [JsonPropertyName("ip")]
    public required string Ip { get; init; }

    [JsonPropertyName("httpPort")]
    public required int HttpPort { get; init; }

    [JsonPropertyName("httpsPort")]
    public int? HttpsPort { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("algorithms")]
    public required IReadOnlyList<string> Algorithms { get; init; }

    [JsonPropertyName("certificateThumbprintSha256")]
    public required string CertificateThumbprintSha256 { get; init; }

    [JsonPropertyName("timestampUtc")]
    public required string TimestampUtc { get; init; }
}

/// <summary>Serialización y filtrado de anuncios (§6.1).</summary>
public static class BeaconCodec
{
    private static readonly JsonSerializerOptions Options = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>JSON UTF-8 sin compresión, ≤ 1024 bytes.</summary>
    public static byte[] Encode(Beacon beacon)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(beacon, Options);
        return bytes.Length <= ProtocolConstants.BeaconMaxBytes
            ? bytes
            : throw new InvalidOperationException("El anuncio supera 1024 bytes.");
    }

    /// <summary>
    /// Devuelve el anuncio si es válido y ajeno; nulo si debe ignorarse: propio, <c>type</c> o
    /// <c>protocolVersion</c> distintos, demasiado grande o mal formado.
    /// </summary>
    public static Beacon? Decode(ReadOnlySpan<byte> datagram, string ownNodeId, SecurityMode mode = SecurityMode.Strict)
    {
        if (datagram.Length is 0 or > ProtocolConstants.BeaconMaxBytes)
        {
            return null;
        }

        if (mode.IsRelaxed())
        {
            return DecodeLoose(datagram, ownNodeId);
        }

        try
        {
            var beacon = JsonSerializer.Deserialize<Beacon>(datagram, Options);
            if (beacon is null
                || beacon.Type != ProtocolConstants.BeaconType
                || beacon.ProtocolVersion != ProtocolConstants.ProtocolVersion
                || !Identifiers.IsNodeId(beacon.NodeId)
                || beacon.NodeId == ownNodeId
                || beacon.NodeId != ProtocolConstants.NodeIdFor(beacon.TeamNumber)
                || beacon.HttpPort is <= 0 or > 65535
                || string.IsNullOrWhiteSpace(beacon.Ip))
            {
                return null;
            }

            return beacon;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// ADR 0018: anuncio de un nodo que no sigue §6.1 al pie de la letra. Acepta nombres sin distinguir mayúsculas,
    /// <c>protocolVersion</c> <c>2</c>/<c>2.0.x</c> o ausente, <c>teamNumber</c> y huella ausentes, y la IP vacía (se
    /// usa la del remitente). Sigue exigiendo <c>type</c> = <c>CC-BEACON</c> (o ausente) y un <c>nodeId</c> reconocible.
    /// </summary>
    private static Beacon? DecodeLoose(ReadOnlySpan<byte> datagram, string ownNodeId)
    {
        System.Text.Json.Nodes.JsonObject? o;
        try
        {
            o = System.Text.Json.Nodes.JsonNode.Parse(datagram.ToArray()) as System.Text.Json.Nodes.JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }

        if (o is null)
        {
            return null;
        }

        string? Text(string name)
        {
            foreach (var (k, v) in o)
            {
                if (string.Equals(k, name, StringComparison.OrdinalIgnoreCase) && v is System.Text.Json.Nodes.JsonValue jv)
                {
                    return jv.TryGetValue<string>(out var s) ? s : jv.ToJsonString().Trim('"');
                }
            }

            return null;
        }

        int? Number(string name) => int.TryParse(Text(name), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : null;

        var type = Text("type");
        var version = Text("protocolVersion") ?? ProtocolConstants.ProtocolVersion;
        var nodeId = Identifiers.NormalizeNodeId(Text("nodeId"));
        if ((type is not null && !type.Equals(ProtocolConstants.BeaconType, StringComparison.OrdinalIgnoreCase))
            || !(version.StartsWith('2') || version.StartsWith("v2", StringComparison.OrdinalIgnoreCase))
            || nodeId is null || nodeId == ownNodeId)
        {
            return null;
        }

        var team = int.Parse(nodeId.AsSpan(2), System.Globalization.CultureInfo.InvariantCulture);
        var httpPort = Number("httpPort") ?? Number("port") ?? ProtocolConstants.HttpPortFor(team);
        if (httpPort is <= 0 or > 65535)
        {
            return null;
        }

        var algorithms = new List<string>();
        foreach (var (k, v) in o)
        {
            if (string.Equals(k, "algorithms", StringComparison.OrdinalIgnoreCase) && v is System.Text.Json.Nodes.JsonArray list)
            {
                algorithms.AddRange(list.Select(a => AlgorithmCatalog.ByCodeLoose(a is System.Text.Json.Nodes.JsonValue av && av.TryGetValue<string>(out var c) ? c : null)?.Code)
                    .OfType<string>());
            }
        }

        return new Beacon
        {
            NodeId = nodeId,
            TeamNumber = team,
            Ip = Text("ip") ?? string.Empty,
            HttpPort = httpPort,
            HttpsPort = Number("httpsPort"),
            Status = string.Equals(Text("status"), ProtocolConstants.StatusOffline, StringComparison.OrdinalIgnoreCase)
                ? ProtocolConstants.StatusOffline
                : ProtocolConstants.StatusOnline,
            Algorithms = algorithms,
            CertificateThumbprintSha256 = Hex.NormalizeThumbprint(Text("certificateThumbprintSha256")),
            TimestampUtc = Text("timestampUtc") ?? string.Empty,
        };
    }

    public static string Describe(byte[] encoded) => Encoding.UTF8.GetString(encoded);
}
