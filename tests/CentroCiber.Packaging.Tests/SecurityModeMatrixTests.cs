using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using CentroCiber.Crypto.Identity;
using CentroCiber.Crypto.Protocol;
using Microsoft.Extensions.Time.Testing;

namespace CentroCiber.Packaging.Tests;

/// <summary>
/// ADR 0018: la matriz de §13.1 en los tres modos. «ok» = aceptado sin advertencias, «warn» = aceptado con
/// advertencias y cualquier otro valor = código <c>E-*</c> con el que se rechaza.
/// </summary>
public sealed class SecurityModeMatrixTests
{
    private const string Ok = "ok";
    private const string Warn = "warn";
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 15, 47, 0, TimeSpan.Zero);
    private readonly FakeTimeProvider clock = new(Now);
    private readonly NodeIdentity eq08 = TestIdentities.Eq08;
    private readonly NodeIdentity eq01 = TestIdentities.Eq01;
    private readonly MemoryReplayGuard replay = new();
    private readonly MemoryTrust trust = new();

    private BuiltPackage HashPackage()
    {
        var data = "contenido de prueba"u8.ToArray();
        return PackageBuilder.Build(new PackageContent
        {
            PacketType = "package",
            AlgorithmCode = "HASHSHA",
            AlgorithmName = "SHA-256",
            Operation = "forward",
            PayloadMode = "file",
            OriginalFileName = "documento.pdf",
            OriginalSizeBytes = data.Length,
            Data = data,
            PublicParameters = new Dictionary<string, string>
            {
                ["hashAlgorithm"] = "SHA-256",
                ["digestHex"] = Hex.Lower(System.Security.Cryptography.SHA256.HashData(data)),
            },
        }, eq08, "192.168.1.14:5008", clock);
    }

    private async Task<(string Outcome, ValidatedPackage? Package)> Run(SecurityMode mode, byte[] zip, string? headerNode = null)
    {
        var validator = new PackageValidator(clock, replay, trust);
        var report = await validator.ValidateWithReportAsync(zip, PackageValidationOptions.Inbox with { Mode = mode, HeaderNode = headerNode }, default);
        if (report.Error is { } error)
        {
            return (error.Code, null);
        }

        return (report.Package!.HasWarnings ? Warn : Ok, report.Package);
    }

    private async Task Expect(Func<byte[]> build, string strict, string tolerant, string demo, string? headerNode = null)
    {
        (await Run(SecurityMode.Strict, build(), headerNode)).Outcome.ShouldBe(strict, "Estricto");
        (await Run(SecurityMode.Tolerant, build(), headerNode)).Outcome.ShouldBe(tolerant, "Tolerante");
        (await Run(SecurityMode.Demo, build(), headerNode)).Outcome.ShouldBe(demo, "Demostración");
    }

    private byte[] Edit(Action<JsonObject> edit, NodeIdentity? signer = null) => ZipTools.EditManifest(HashPackage().Zip, edit, signer);

    [Fact] // Un paquete correcto pasa igual en los tres modos, sin advertencias
    public Task Standard_package_is_clean_in_every_mode() => Expect(() => HashPackage().Zip, Ok, Ok, Ok);

    [Fact] // Huella en minúsculas y con dos puntos (firmada así por el remitente)
    public Task Thumbprint_in_other_format() => Expect(
        () => Edit(m => m["certificateThumbprintSha256"] = string.Join(':', eq08.Thumbprint.ToLowerInvariant().Chunk(2).Select(c => new string(c))), eq08),
        ErrorCodes.Manifest, Warn, Warn);

    [Fact] // Huella vacía
    public Task Empty_thumbprint() => Expect(() => Edit(m => m["certificateThumbprintSha256"] = "", eq08), ErrorCodes.Manifest, Warn, Warn);

    [Fact] // Firma vacía: paquete sin firma
    public Task Empty_signature() => Expect(() => Edit(m => m["manifestSignatureBase64"] = ""), ErrorCodes.Manifest, Warn, Warn);

    [Fact] // Sin certificado.pem
    public Task Missing_certificate()
    {
        byte[] Build()
        {
            var e = ZipTools.Read(HashPackage().Zip);
            e.Remove("certificado.pem");
            return ZipTools.Write(e);
        }

        return Expect(Build, ErrorCodes.ZipStructure, Warn, Warn);
    }

    [Fact] // Certificado vacío
    public Task Empty_certificate()
    {
        byte[] Build()
        {
            var e = ZipTools.Read(HashPackage().Zip);
            e["certificado.pem"] = [];
            return ZipTools.Write(e);
        }

        return Expect(Build, ErrorCodes.Cert, Warn, Warn);
    }

    [Fact] // Firma presente pero inválida (firmada con otra llave)
    public Task Wrong_signature() => Expect(() => Edit(_ => { }, eq01), ErrorCodes.Signature, ErrorCodes.Signature, Warn);

    [Fact] // Hash presente e incorrecto
    public Task Wrong_hash() => Expect(() => Edit(m => m["encryptedSha256"] = new string('a', 64), eq08), ErrorCodes.Hash, ErrorCodes.Hash, Warn);

    [Fact] // Hash en MAYÚSCULAS
    public Task Uppercase_hash() => Expect(
        () => Edit(m => m["encryptedSha256"] = m["encryptedSha256"]!.GetValue<string>().ToUpperInvariant(), eq08),
        ErrorCodes.Manifest, Warn, Warn);

    [Fact] // publicParametersSha256 distinto
    public Task Wrong_params_hash() => Expect(() => Edit(m => m["publicParametersSha256"] = new string('b', 64), eq08),
        ErrorCodes.ParamsHash, ErrorCodes.ParamsHash, Warn);

    [Fact] // Reloj 2 h atrasado: fuera de ±10 min pero dentro de ±24 h
    public Task Timestamp_two_hours_old() => Expect(() => Edit(m => m["timestampUtc"] = "2026-11-25T13:47:00Z", eq08),
        ErrorCodes.Timestamp, Warn, Warn);

    [Fact] // Tres días atrás: fuera de ±24 h
    public Task Timestamp_three_days_old() => Expect(() => Edit(m => m["timestampUtc"] = "2026-11-22T15:47:00Z", eq08),
        ErrorCodes.Timestamp, ErrorCodes.Timestamp, Warn);

    [Fact] // version "2"
    public Task Version_written_as_two() => Expect(() => Edit(m => m["version"] = "2", eq08), ErrorCodes.Version, Warn, Warn);

    [Fact] // Nombres en snake_case y números como texto (la firma sigue valiendo: los valores no cambian)
    public Task Snake_case_and_numbers_as_text() => Expect(() => Edit(m =>
    {
        m["packet_id"] = m["packetId"]!.GetValue<string>();
        m.Remove("packetId");
        m["SourceNode"] = m["sourceNode"]!.GetValue<string>();
        m.Remove("sourceNode");
        m["algorithmId"] = "15";
    }), ErrorCodes.Manifest, Warn, Warn);

    [Fact] // Archivos dentro de una carpeta y un extra
    public Task Files_inside_folder()
    {
        byte[] Build()
        {
            var e = ZipTools.Read(HashPackage().Zip).ToDictionary(kv => "paquete/" + kv.Key, kv => kv.Value);
            e["paquete/LEEME.txt"] = "hola"u8.ToArray();
            return ZipTools.Write(e);
        }

        return Expect(Build, ErrorCodes.ZipStructure, Warn, Warn);
    }

    [Fact] // Huella fijada distinta
    public async Task Pinned_thumbprint_mismatch()
    {
        trust.Pinned["EQ08"] = eq01.Thumbprint;
        await Expect(() => HashPackage().Zip, ErrorCodes.CertUntrusted, ErrorCodes.CertUntrusted, Warn);
    }

    [Theory] // packetId repetido: Demostración lo acepta con un id local nuevo
    [InlineData(SecurityMode.Strict, "E-DUPLICATE")]
    [InlineData(SecurityMode.Tolerant, "E-DUPLICATE")]
    [InlineData(SecurityMode.Demo, Warn)]
    public async Task Duplicate_packet(SecurityMode mode, string expected)
    {
        var zip = HashPackage().Zip;
        (await Run(mode, zip)).Outcome.ShouldBe(Ok);
        var (outcome, package) = await Run(mode, zip);
        outcome.ShouldBe(expected);
        if (package is not null)
        {
            package.Manifest.PacketId.ShouldNotBe(package.RawPacketId);
            Identifiers.IsUuidV4(package.Manifest.PacketId).ShouldBeTrue();
        }
    }

    [Fact] // Equipo que no implementó nada: sin certificado, sin firma, sin hashes ni ids
    public async Task Bare_minimum_package_is_accepted_when_relaxed()
    {
        byte[] Build()
        {
            var manifest = new JsonObject { ["algorithmCode"] = "hashsha", ["operation"] = "cifrar", ["originalFileName"] = "nota.txt" };
            return ZipTools.Write(new Dictionary<string, byte[]>
            {
                ["manifest.json"] = JsonSerializer.SerializeToUtf8Bytes(manifest),
                ["datos.enc"] = "hola"u8.ToArray(),
            });
        }

        await Expect(Build, ErrorCodes.ZipStructure, Warn, Warn, headerNode: "EQ05");
        var (_, p) = await Run(SecurityMode.Tolerant, Build(), "EQ05");
        p!.Manifest.SourceNode.ShouldBe("EQ05");
        p.Manifest.AlgorithmCode.ShouldBe("HASHSHA");
        p.Manifest.Operation.ShouldBe("forward");
        p.Signed.ShouldBeFalse();
        Identifiers.IsUuidV4(p.Manifest.PacketId).ShouldBeTrue();
        PackageNaming.FileName(p.Manifest).ShouldStartWith("EQ05_HASHSHA_");
    }

    [Fact] // Un packetId con ruta nunca llega al disco: se reemplaza por un UUID local
    public async Task Path_like_packet_id_is_replaced()
    {
        var zip = Edit(m => m["packetId"] = "../../etc/passwd");
        var (outcome, p) = await Run(SecurityMode.Demo, zip);
        outcome.ShouldBe(Warn);
        Identifiers.IsUuidV4(p!.Manifest.PacketId).ShouldBeTrue();
        p.RawPacketId.ShouldBe("../../etc/passwd");
    }

    [Theory] // Invariantes: zip-bomb, tamaño y zip cifrado no se relajan nunca
    [InlineData(SecurityMode.Strict)]
    [InlineData(SecurityMode.Tolerant)]
    [InlineData(SecurityMode.Demo)]
    public async Task Bomb_and_size_limits_hold_in_every_mode(SecurityMode mode)
    {
        var e = ZipTools.Read(HashPackage().Zip);
        e["datos.enc"] = new byte[5 * 1024 * 1024];
        (await Run(mode, ZipTools.Write(e, CompressionLevel.SmallestSize))).Outcome.ShouldBe(ErrorCodes.ZipBomb);
        (await Run(mode, new byte[ProtocolConstants.MaxBodyBytes + 1])).Outcome.ShouldBe(ErrorCodes.Size);
        (await Run(mode, Encoding.UTF8.GetBytes("no es zip"))).Outcome.ShouldBe(ErrorCodes.ZipInvalid);
    }

    [Theory] // Basura dentro del manifiesto nunca termina en una excepción no controlada
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{\"packetId\": {}}")]
    [InlineData("{\"publicParameters\": 5, \"resultEnvelope\": \"x\", \"parts\": 3, \"verification\": []}")]
    [InlineData("{\"algorithmId\": \"quince\", \"originalSizeBytes\": \"mucho\", \"timestampUtc\": 12}")]
    public async Task Garbage_manifest_never_throws_unhandled(string manifestJson)
    {
        foreach (var mode in new[] { SecurityMode.Strict, SecurityMode.Tolerant, SecurityMode.Demo })
        {
            var e = ZipTools.Read(HashPackage().Zip);
            e["manifest.json"] = Encoding.UTF8.GetBytes(manifestJson);
            var (outcome, _) = await Run(mode, ZipTools.Write(e));
            outcome.ShouldNotBeNullOrEmpty();
        }
    }

    [Fact] // La firma de un remitente relajado se verifica sobre sus valores originales
    public async Task Signature_uses_original_values()
    {
        var zip = Edit(m => m["timestampUtc"] = "2026-11-25T15:46:30.123Z", eq08);
        var (outcome, p) = await Run(SecurityMode.Tolerant, zip);
        outcome.ShouldBe(Warn);
        p!.Signed.ShouldBeTrue();
        p.Manifest.TimestampUtc.ShouldBe("2026-11-25T15:46:30Z");
    }
}
