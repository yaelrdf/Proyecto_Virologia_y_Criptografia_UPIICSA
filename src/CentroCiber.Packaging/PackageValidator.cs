using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using CentroCiber.Crypto.Identity;
using CentroCiber.Crypto.Protocol;
using CentroCiber.Crypto.Signing;

namespace CentroCiber.Packaging;

/// <summary>Registro de identificadores vistos (§13.1 #14, §13.2 #5).</summary>
public interface IReplayGuard
{
    Task<bool> HasSeenAsync(string kind, string id, CancellationToken ct);

    /// <summary>Marca el id; devuelve falso si ya existía.</summary>
    Task<bool> TryMarkSeenAsync(string kind, string id, CancellationToken ct);
}

/// <summary>Consulta de huellas fijadas en el directorio (§6.3, §13.1 nota).</summary>
public interface ITrustLookup
{
    /// <summary>Huella fijada por el usuario para <paramref name="nodeId"/>, o nulo si no está fijado.</summary>
    Task<string?> GetPinnedThumbprintAsync(string nodeId, CancellationToken ct);
}

/// <summary>Opciones de validación de un paquete recibido.</summary>
public sealed record PackageValidationOptions
{
    /// <summary>§13.1 #13. Ver ADR 0005: en <c>inverse</c> se aplica a la petición, no al paquete.</summary>
    public bool CheckTimestamp { get; init; } = true;

    /// <summary>§13.1 #14. Ver ADR 0005.</summary>
    public bool CheckReplay { get; init; } = true;

    /// <summary>Si no es nulo, exige ese <c>packetType</c>.</summary>
    public string? ExpectedPacketType { get; init; }

    /// <summary>Fuerza un modo de seguridad (ADR 0018); nulo = el modo vigente del nodo.</summary>
    public SecurityMode? Mode { get; init; }

    /// <summary>Encabezado <c>X-CC-Node</c> del remitente: respaldo de <c>sourceNode</c> en modos relajados.</summary>
    public string? HeaderNode { get; init; }

    public static PackageValidationOptions Inbox { get; } = new();

    public static PackageValidationOptions ForInverse { get; } = new()
    {
        CheckTimestamp = false,
        CheckReplay = false,
        ExpectedPacketType = ProtocolConstants.PacketTypePackage,
    };
}

/// <summary>Paso de validación mostrado en la interfaz (“validación paso a paso”).</summary>
public sealed record ValidationStep(int Number, string Description, bool Passed, string? Code = null, string? Detail = null, bool Warning = false);

/// <summary>Paquete que pasó las validaciones.</summary>
public sealed record ValidatedPackage(
    byte[] Zip,
    Manifest Manifest,
    byte[] Data,
    string CertificatePem,
    X509Certificate2? Certificate,
    bool SenderPinned,
    IReadOnlyList<byte[]>? Parts,
    IReadOnlyList<string>? OmittedFields = null,
    IReadOnlyList<string>? Warnings = null,
    string? RawPacketId = null,
    bool Signed = true)
{
    /// <summary>¿Se aceptó con advertencias (modos relajados, ADR 0018)?</summary>
    public bool HasWarnings => Warnings is { Count: > 0 };
}

/// <summary>Contexto para leer un manifiesto en modos relajados (ADR 0018).</summary>
public sealed record ManifestContext(SecurityMode Mode, string? InferredPacketType, string? FallbackSourceNode, DateTimeOffset Now);

/// <summary>Manifiesto leído: el normalizado, lo omitido, las advertencias y los valores originales de la cadena §8.4.</summary>
public sealed record ParsedManifest(Manifest Manifest, IReadOnlyList<string> Omitted, IReadOnlyList<string> Warnings, Manifest ChainSource, string RawPacketId);

/// <summary>Reporte completo de validación (incluye el paso que falló).</summary>
public sealed record ValidationReport(IReadOnlyList<ValidationStep> Steps, ValidatedPackage? Package, ProtocolException? Error)
{
    public bool IsValid => Error is null;
}

/// <summary>
/// Las 14 validaciones de recepción de §13.1, en orden; se detiene en la primera que falla.
/// Después de la #13 se revisa la huella fijada (<c>E-CERT-UNTRUSTED</c>) y al final la #14,
/// que registra el <c>packetId</c> solo si todo lo anterior pasó.
/// </summary>
public sealed class PackageValidator(TimeProvider clock, IReplayGuard replay, ITrustLookup trust, ISecurityModeSource? modes = null)
{
    public const string SeenKindPacket = "packet";

    /// <summary>
    /// Campos que DEBEN venir con valor: los de la cadena de firma §8.4 y la firma misma. Sin ellos no se puede
    /// verificar el paquete (ADR 0016).
    /// </summary>
    private static readonly string[] RequiredFields =
    [
        "version", "packetType", "packetId", "sourceNode", "producerNode", "algorithmCode", "operation",
        "timestampUtc", "encryptedSha256", "publicParametersSha256", "certificateThumbprintSha256", "manifestSignatureBase64",
    ];

    /// <summary>
    /// Campos informativos de §9.5 que no entran en la firma. Si otro nodo los omite se completan con un valor
    /// deducible y se informan como «omitidos» (ADR 0016). EQ08 siempre los envía.
    /// </summary>
    public static readonly IReadOnlyList<string> InformationalFields =
    [
        "sourceTeam", "sourceIp", "algorithmId", "algorithmName", "operationName", "payloadMode", "originalFileName",
        "originalExtension", "originalSizeBytes", "contentType", "encryptedSizeBytes", "publicParameters", "signatureAlgorithm",
    ];

    /// <summary>Valor centinela de <c>encryptedSizeBytes</c> omitido: se toma el tamaño real del contenido.</summary>
    private const long UnknownSize = -1;

    /// <summary>
    /// Campos anulables (<c>requestId</c>, <c>parts</c>, <c>keyRef</c>, y en <c>result</c> <c>verification</c> y
    /// <c>resultEnvelope</c>): si otro nodo los omite se tratan como <c>null</c> (ADR 0014). Ninguno entra en la
    /// cadena de firma §8.4. EQ08 siempre los envía.
    /// </summary>
    public static readonly IReadOnlyList<string> NullableFields = ["requestId", "parts", "keyRef", "verification", "resultEnvelope"];

    private static readonly string[] PayloadModes =
    [
        ProtocolConstants.PayloadText, ProtocolConstants.PayloadFile, ProtocolConstants.PayloadImage, ProtocolConstants.PayloadMultipart,
    ];

    public async Task<ValidatedPackage> ValidateAsync(byte[] zip, PackageValidationOptions options, CancellationToken ct)
    {
        var report = await ValidateWithReportAsync(zip, options, ct);
        return report.Error is null ? report.Package! : throw report.Error;
    }

    public async Task<ValidationReport> ValidateWithReportAsync(byte[] zip, PackageValidationOptions options, CancellationToken ct)
    {
        var mode = options.Mode ?? modes?.Current ?? SecurityMode.Strict;
        return mode.IsRelaxed()
            ? await ValidateRelaxedAsync(zip, options, mode, ct)
            : await ValidateStrictAsync(zip, options, ct);
    }

    private async Task<ValidationReport> ValidateStrictAsync(byte[] zip, PackageValidationOptions options, CancellationToken ct)
    {
        var steps = new List<ValidationStep>();
        var current = 0;
        var description = string.Empty;

        void Begin(int n, string d)
        {
            current = n;
            description = d;
        }

        void Pass() => steps.Add(new ValidationStep(current, description, true));

        try
        {
            Begin(1, "Tamaño ≤ 50 MB");
            if (zip.LongLength > ProtocolConstants.MaxBodyBytes)
            {
                throw new ProtocolException(ErrorCodes.Size, "El paquete supera 50 MB.");
            }

            Pass();

            Begin(2, "Es un zip válido");
            using var archive = ZipSafety.Open(zip);
            var entries = archive.Entries.ToList();
            if (entries.Any(IsEncrypted))
            {
                throw new ProtocolException(ErrorCodes.ZipInvalid, "El zip no debe estar protegido con contraseña.");
            }

            Pass();

            Begin(3, "Exactamente 3 archivos con los nombres de §9.3");
            var names = entries.Select(e => e.FullName).ToHashSet(StringComparer.Ordinal);
            var isPackageSet = names.SetEquals([ProtocolConstants.EntryData, ProtocolConstants.EntryCertificate, ProtocolConstants.EntryManifest]);
            var isResultSet = names.SetEquals([ProtocolConstants.EntryResult, ProtocolConstants.EntryCertificate, ProtocolConstants.EntryManifest]);
            if (entries.Count != ProtocolConstants.ZipEntryCount || entries.Any(e => !ZipSafety.IsFlatName(e.FullName))
                || (!isPackageSet && !isResultSet))
            {
                throw new ProtocolException(ErrorCodes.ZipStructure,
                    "El zip debe tener exactamente datos.enc (o resultado.enc), certificado.pem y manifest.json en la raíz.");
            }

            Pass();

            Begin(4, "Descomprimido ≤ 200 MB y razón ≤ 100:1");
            ZipSafety.CheckBomb(entries, ProtocolConstants.MaxUncompressedBytes);
            Pass();

            Begin(5, "manifest.json válido y completo");
            var manifestBytes = ZipSafety.ReadAll(archive.GetEntry(ProtocolConstants.EntryManifest)!);
            var (manifest, omitted) = ParseManifestDetailed(manifestBytes);
            var dataEntryName = manifest.PacketType == ProtocolConstants.PacketTypeResult
                ? ProtocolConstants.EntryResult
                : ProtocolConstants.EntryData;
            if (!names.Contains(dataEntryName))
            {
                throw new ProtocolException(ErrorCodes.Manifest, "packetType no coincide con los archivos del zip.");
            }

            if (options.ExpectedPacketType is { } expected && manifest.PacketType != expected)
            {
                throw new ProtocolException(ErrorCodes.Manifest, $"Se esperaba un paquete tipo {expected}.");
            }

            Pass();

            Begin(6, "version = 2.0");
            if (!string.Equals(manifest.Version, ProtocolConstants.ProtocolVersion, StringComparison.Ordinal))
            {
                throw new ProtocolException(ErrorCodes.Version, $"Versión de protocolo no soportada: {manifest.Version}.");
            }

            Pass();

            Begin(7, "algorithmId y algorithmCode de la tabla 4.1");
            if (!AlgorithmCatalog.IsConsistent(manifest.AlgorithmId, manifest.AlgorithmCode))
            {
                throw new ProtocolException(ErrorCodes.Algorithm, "algorithmId y algorithmCode no coinciden con la tabla 4.1.");
            }

            Pass();

            Begin(8, "SHA-256 del contenido = encryptedSha256");
            var data = ZipSafety.ReadAll(archive.GetEntry(dataEntryName)!);
            if (manifest.EncryptedSizeBytes == UnknownSize)
            {
                manifest = manifest with { EncryptedSizeBytes = data.LongLength };
            }

            if (data.LongLength != manifest.EncryptedSizeBytes
                || !Hex.TryDecode(manifest.EncryptedSha256, out var declaredHash)
                || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(data), declaredHash))
            {
                throw new ProtocolException(ErrorCodes.Hash, $"El SHA-256 de {dataEntryName} no coincide con encryptedSha256.");
            }

            IReadOnlyList<byte[]>? parts = null;
            if (manifest.PayloadMode == ProtocolConstants.PayloadMultipart)
            {
                parts = Multipart.ReadAndVerify(data, manifest.Parts);
            }

            Pass();

            Begin(9, "publicParametersSha256 (texto canónico §8.5)");
            var paramsHash = CanonicalParameters.Hash(manifest.PublicParameters);
            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(paramsHash), Encoding.ASCII.GetBytes(manifest.PublicParametersSha256)))
            {
                throw new ProtocolException(ErrorCodes.ParamsHash, "publicParametersSha256 no coincide con el texto canónico.");
            }

            Pass();

            Begin(10, "Certificado X.509 RSA-2048, CN = sourceNode, vigente");
            var pem = Encoding.ASCII.GetString(ZipSafety.ReadAll(archive.GetEntry(ProtocolConstants.EntryCertificate)!));
            var cert = CertificateTools.LoadAndValidate(pem, manifest.SourceNode, clock.GetUtcNow());
            Pass();

            Begin(11, "Huella del certificado = certificateThumbprintSha256");
            var thumbprint = CertificateTools.Thumbprint(cert);
            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(thumbprint), Encoding.ASCII.GetBytes(manifest.CertificateThumbprintSha256)))
            {
                throw new ProtocolException(ErrorCodes.CertThumbprint, "La huella de certificado.pem no coincide con el manifiesto.");
            }

            Pass();

            Begin(12, "Firma RSA-PSS-SHA256 sobre la cadena §8.4");
            if (!RsaPss.Verify(cert, SignatureChain.Bytes(manifest), manifest.ManifestSignatureBase64))
            {
                throw new ProtocolException(ErrorCodes.Signature, "La firma del manifiesto no es válida.");
            }

            Pass();

            Begin(13, "timestampUtc dentro de ±10 min");
            if (options.CheckTimestamp)
            {
                CheckTimestamp(manifest.TimestampUtc, clock);
                Pass();
            }
            else
            {
                steps.Add(new ValidationStep(13, description + " (no aplica: se valida la petición, ADR 0005)", true));
            }

            Begin(13, "Huella fijada del remitente (§13.1 nota)");
            var pinned = await trust.GetPinnedThumbprintAsync(manifest.SourceNode, ct);
            if (pinned is not null && !string.Equals(pinned, thumbprint, StringComparison.Ordinal))
            {
                throw new ProtocolException(ErrorCodes.CertUntrusted, $"La huella de {manifest.SourceNode} no coincide con la fijada.");
            }

            Begin(14, "packetId no visto antes");
            if (options.CheckReplay)
            {
                if (!await replay.TryMarkSeenAsync(SeenKindPacket, manifest.PacketId, ct))
                {
                    throw new ProtocolException(ErrorCodes.Duplicate, "El packetId ya fue recibido.");
                }

                Pass();
            }
            else
            {
                steps.Add(new ValidationStep(14, description + " (no aplica: se valida requestId, ADR 0005)", true));
            }

            return new ValidationReport(steps, new ValidatedPackage(zip, manifest, data, pem, cert, pinned is not null, parts, omitted,
                RawPacketId: manifest.PacketId), null);
        }
        catch (ProtocolException ex)
        {
            steps.Add(new ValidationStep(current, description, false, ex.Code, ex.Message));
            return new ValidationReport(steps, null, ex);
        }
    }

    /// <summary>
    /// ADR 0018: las mismas 14 validaciones en modo Tolerante o Demostración. Los límites de tamaño, zip-bomb y
    /// zip cifrado no se relajan. Lo que falta o tiene otro formato se completa y se informa; lo presente e
    /// incorrecto se rechaza en Tolerante y se vuelve advertencia en Demostración.
    /// </summary>
    private async Task<ValidationReport> ValidateRelaxedAsync(byte[] zip, PackageValidationOptions options, SecurityMode mode, CancellationToken ct)
    {
        var demo = mode.IsDemo();
        var steps = new List<ValidationStep>();
        var warnings = new List<string>();
        var current = 0;
        var description = string.Empty;
        var warnedInStep = false;

        void Begin(int n, string d)
        {
            current = n;
            description = d;
            warnedInStep = false;
        }

        void Pass()
        {
            if (!warnedInStep)
            {
                steps.Add(new ValidationStep(current, description, true));
            }
        }

        void Warn(string detail)
        {
            warnedInStep = true;
            warnings.Add(detail);
            steps.Add(new ValidationStep(current, description, true, null, detail, Warning: true));
        }

        // Falla en Tolerante; advertencia en Demostración.
        void FailOrWarn(string code, string detail)
        {
            if (!demo)
            {
                throw new ProtocolException(code, detail);
            }

            Warn(detail);
        }

        try
        {
            Begin(1, "Tamaño ≤ 50 MB");
            if (zip.LongLength > ProtocolConstants.MaxBodyBytes)
            {
                throw new ProtocolException(ErrorCodes.Size, "El paquete supera 50 MB.");
            }

            Pass();

            Begin(2, "Es un zip válido");
            using var archive = ZipSafety.Open(zip);
            var entries = archive.Entries.ToList();
            if (entries.Any(IsEncrypted))
            {
                throw new ProtocolException(ErrorCodes.ZipInvalid, "El zip no debe estar protegido con contraseña.");
            }

            Pass();

            Begin(3, "Archivos del paquete (§9.3, nombres flexibles)");
            var files = entries.Where(e => !e.FullName.EndsWith('/') && !e.FullName.EndsWith('\\') && !IsJunk(e.FullName)).ToList();
            if (files.Count > ProtocolConstants.MultipartMaxEntries)
            {
                throw new ProtocolException(ErrorCodes.ZipStructure, "El zip tiene demasiados archivos.");
            }

            System.IO.Compression.ZipArchiveEntry? Find(string name) =>
                files.FirstOrDefault(e => string.Equals(BaseName(e.FullName), name, StringComparison.OrdinalIgnoreCase));

            var manifestEntry = Find(ProtocolConstants.EntryManifest)
                ?? files.FirstOrDefault(e => BaseName(e.FullName).EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                ?? throw new ProtocolException(ErrorCodes.ZipStructure, "El zip no trae manifest.json.");
            var certEntry = Find(ProtocolConstants.EntryCertificate)
                ?? files.FirstOrDefault(e => e != manifestEntry && HasCertExtension(e.FullName));
            var dataEntry = Find(ProtocolConstants.EntryData) ?? Find(ProtocolConstants.EntryResult);
            if (dataEntry is null)
            {
                var others = files.Where(e => e != manifestEntry && e != certEntry).ToList();
                dataEntry = others.Count == 1
                    ? others[0]
                    : throw new ProtocolException(ErrorCodes.ZipStructure, "El zip no trae datos.enc ni resultado.enc.");
            }

            var standard = files.Count == ProtocolConstants.ZipEntryCount && files.All(e => ZipSafety.IsFlatName(e.FullName))
                && manifestEntry.FullName == ProtocolConstants.EntryManifest && certEntry?.FullName == ProtocolConstants.EntryCertificate
                && dataEntry.FullName is ProtocolConstants.EntryData or ProtocolConstants.EntryResult;
            if (!standard)
            {
                Warn("Estructura no estándar: " + string.Join(", ", files.Select(e => e.FullName)) + ".");
            }

            Pass();

            Begin(4, "Descomprimido ≤ 200 MB y razón ≤ 100:1");
            ZipSafety.CheckBomb(entries, ProtocolConstants.MaxUncompressedBytes);
            Pass();

            Begin(5, "manifest.json legible (campos faltantes completados)");
            var pem = certEntry is null ? string.Empty : Encoding.ASCII.GetString(ZipSafety.ReadAll(certEntry));
            var inferredType = BaseName(dataEntry.FullName).Equals(ProtocolConstants.EntryResult, StringComparison.OrdinalIgnoreCase)
                ? ProtocolConstants.PacketTypeResult
                : ProtocolConstants.PacketTypePackage;
            var fallbackNode = Identifiers.NormalizeNodeId(TryCommonName(pem)) ?? Identifiers.NormalizeNodeId(options.HeaderNode);
            var parsed = ParseManifest(ZipSafety.ReadAll(manifestEntry), new ManifestContext(mode, inferredType, fallbackNode, clock.GetUtcNow()));
            var manifest = parsed.Manifest;
            foreach (var w in parsed.Warnings)
            {
                Warn(w);
            }

            if (parsed.Omitted.Count > 0)
            {
                Warn("Campos omitidos: " + string.Join(", ", parsed.Omitted) + ".");
            }

            if (manifest.PacketType != inferredType)
            {
                Warn($"packetType {manifest.PacketType} no coincide con el archivo {dataEntry.FullName}.");
            }

            if (options.ExpectedPacketType is { } expected && manifest.PacketType != expected)
            {
                FailOrWarn(ErrorCodes.Manifest, $"Se esperaba un paquete tipo {expected}.");
            }

            Pass();

            Begin(6, "version = 2.0");
            if (!string.Equals(manifest.Version, ProtocolConstants.ProtocolVersion, StringComparison.Ordinal))
            {
                if (IsVersionTwo(manifest.Version))
                {
                    Warn($"Versión escrita como «{manifest.Version}»; se trató como 2.0.");
                }
                else
                {
                    FailOrWarn(ErrorCodes.Version, $"Versión de protocolo no soportada: {manifest.Version}.");
                }
            }

            Pass();

            Begin(7, "algorithmId y algorithmCode de la tabla 4.1");
            if (!AlgorithmCatalog.IsConsistent(manifest.AlgorithmId, manifest.AlgorithmCode))
            {
                if (AlgorithmCatalog.ByCode(manifest.AlgorithmCode) is { } info)
                {
                    Warn($"algorithmId {manifest.AlgorithmId} no corresponde a {info.Code}; se usó {info.Id}.");
                    manifest = manifest with { AlgorithmId = info.Id };
                }
                else
                {
                    FailOrWarn(ErrorCodes.Algorithm, $"Algoritmo desconocido: {manifest.AlgorithmCode}.");
                }
            }

            Pass();

            Begin(8, "SHA-256 del contenido = encryptedSha256");
            var data = ZipSafety.ReadAll(dataEntry);
            if (manifest.EncryptedSizeBytes != data.LongLength)
            {
                if (manifest.EncryptedSizeBytes != UnknownSize)
                {
                    Warn($"encryptedSizeBytes = {manifest.EncryptedSizeBytes}, pero el contenido mide {data.LongLength} bytes.");
                }

                manifest = manifest with { EncryptedSizeBytes = data.LongLength };
            }

            var actualHash = SHA256.HashData(data);
            if (string.IsNullOrWhiteSpace(manifest.EncryptedSha256))
            {
                Warn("Sin encryptedSha256: no se pudo verificar la integridad del contenido.");
            }
            else if (!Hex.TryDecodeDigest(manifest.EncryptedSha256, out var declared) || !CryptographicOperations.FixedTimeEquals(actualHash, declared))
            {
                FailOrWarn(ErrorCodes.Hash, $"El SHA-256 de {dataEntry.FullName} no coincide con encryptedSha256.");
            }
            else if (manifest.EncryptedSha256 != Hex.Lower(actualHash))
            {
                Warn("encryptedSha256 en otro formato (el estándar pide hex minúsculas).");
            }

            IReadOnlyList<byte[]>? parts = null;
            if (manifest.PayloadMode == ProtocolConstants.PayloadMultipart)
            {
                try
                {
                    parts = Multipart.ReadAndVerify(data, manifest.Parts);
                }
                catch (ProtocolException ex)
                {
                    FailOrWarn(ex.Code, ex.Message);
                }
            }

            Pass();

            Begin(9, "publicParametersSha256 (texto canónico §8.5)");
            var paramsHash = CanonicalParameters.Hash(manifest.PublicParameters);
            if (string.IsNullOrWhiteSpace(manifest.PublicParametersSha256))
            {
                Warn("Sin publicParametersSha256: no se pudieron verificar los parámetros públicos.");
            }
            else if (!Hex.TryDecodeDigest(manifest.PublicParametersSha256, out var declaredParams)
                || !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(paramsHash), declaredParams))
            {
                FailOrWarn(ErrorCodes.ParamsHash, "publicParametersSha256 no coincide con el texto canónico.");
            }

            Pass();

            Begin(10, "Certificado X.509 del remitente");
            var certWarnings = new List<string>();
            var cert = CertificateTools.Load(pem, manifest.SourceNode, clock.GetUtcNow(), mode, certWarnings);
            foreach (var w in certWarnings)
            {
                Warn(w);
            }

            Pass();

            Begin(11, "Huella del certificado = certificateThumbprintSha256");
            var thumbprint = cert is null ? null : CertificateTools.Thumbprint(cert);
            var declaredThumb = Hex.NormalizeThumbprint(manifest.CertificateThumbprintSha256);
            if (thumbprint is null)
            {
                Warn("Sin certificado: no se comparó la huella.");
            }
            else if (declaredThumb.Length == 0)
            {
                Warn("Sin certificateThumbprintSha256 en el manifiesto.");
            }
            else if (!string.Equals(declaredThumb, thumbprint, StringComparison.Ordinal))
            {
                FailOrWarn(ErrorCodes.CertThumbprint, "La huella del certificado no coincide con el manifiesto.");
            }
            else if (declaredThumb != manifest.CertificateThumbprintSha256)
            {
                Warn("Huella en otro formato (el estándar pide 64 hex MAYÚSCULAS).");
            }

            Pass();

            Begin(12, "Firma RSA-PSS-SHA256 sobre la cadena §8.4");
            var signed = false;
            if (cert is null || string.IsNullOrWhiteSpace(manifest.ManifestSignatureBase64))
            {
                Warn("Paquete sin firma: no se puede comprobar quién lo produjo ni que no se modificó.");
            }
            else
            {
                var chain = SignatureChain.Bytes(parsed.ChainSource);
                if (RsaPss.Verify(cert, chain, manifest.ManifestSignatureBase64))
                {
                    signed = true;
                }
                else if (RsaPss.VerifyPkcs1(cert, chain, manifest.ManifestSignatureBase64))
                {
                    signed = true;
                    Warn("Firma con RSA PKCS#1 v1.5 (el estándar pide RSA-PSS).");
                }
                else
                {
                    FailOrWarn(ErrorCodes.Signature, "La firma del manifiesto no es válida.");
                }
            }

            Pass();

            var timeouts = mode.Timeouts();
            Begin(13, timeouts.TimestampWindow is { } window ? $"timestampUtc dentro de ±{window.TotalHours:0} h" : "timestampUtc (no se exige ventana)");
            if (options.CheckTimestamp)
            {
                var hasTs = Identifiers.TryParseTimestamp(manifest.TimestampUtc, out var ts);
                var skew = hasTs ? (clock.GetUtcNow() - ts).Duration() : TimeSpan.Zero;
                if (!hasTs)
                {
                    Warn("timestampUtc ilegible.");
                }
                else if (timeouts.TimestampWindow is { } w && skew > w)
                {
                    throw new ProtocolException(ErrorCodes.Timestamp, $"timestampUtc está fuera de la ventana de ±{w.TotalHours:0} h.");
                }
                else if (skew > ProtocolConstants.TimestampWindow)
                {
                    Warn($"timestampUtc difiere {skew.TotalMinutes:0} min del reloj local (el estándar permite ±10 min).");
                }

                Pass();
            }
            else
            {
                steps.Add(new ValidationStep(13, description + " (no aplica: se valida la petición, ADR 0005)", true));
            }

            Begin(13, "Huella fijada del remitente (§13.1 nota)");
            var pinned = await trust.GetPinnedThumbprintAsync(manifest.SourceNode, ct);
            if (pinned is not null && thumbprint is null)
            {
                Warn($"{manifest.SourceNode} tiene huella fijada, pero el paquete no trae certificado.");
            }
            else if (pinned is not null && !string.Equals(pinned, thumbprint, StringComparison.Ordinal))
            {
                FailOrWarn(ErrorCodes.CertUntrusted, $"La huella de {manifest.SourceNode} no coincide con la fijada.");
            }

            Begin(14, "packetId no visto antes");
            if (options.CheckReplay)
            {
                if (!await replay.TryMarkSeenAsync(SeenKindPacket, parsed.RawPacketId, ct))
                {
                    FailOrWarn(ErrorCodes.Duplicate, "El packetId ya fue recibido.");
                    manifest = manifest with { PacketId = Identifiers.NewUuid() };
                }

                Pass();
            }
            else
            {
                steps.Add(new ValidationStep(14, description + " (no aplica: se valida requestId, ADR 0005)", true));
            }

            var senderPinned = pinned is not null && string.Equals(pinned, thumbprint, StringComparison.Ordinal);
            return new ValidationReport(steps, new ValidatedPackage(zip, manifest, data, pem, cert, senderPinned, parts, parsed.Omitted,
                warnings, parsed.RawPacketId, signed), null);
        }
        catch (ProtocolException ex)
        {
            steps.Add(new ValidationStep(current, description, false, ex.Code, ex.Message));
            return new ValidationReport(steps, null, ex);
        }
    }

    private static string BaseName(string fullName)
    {
        var i = fullName.LastIndexOfAny(['/', '\\']);
        return i < 0 ? fullName : fullName[(i + 1)..];
    }

    private static bool IsJunk(string fullName) =>
        fullName.StartsWith("__MACOSX", StringComparison.OrdinalIgnoreCase)
        || BaseName(fullName) is ".DS_Store" or "Thumbs.db" or "desktop.ini";

    private static bool HasCertExtension(string fullName) =>
        fullName.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) || fullName.EndsWith(".crt", StringComparison.OrdinalIgnoreCase)
        || fullName.EndsWith(".cer", StringComparison.OrdinalIgnoreCase);

    private static bool IsVersionTwo(string? version) =>
        string.IsNullOrWhiteSpace(version) || version.Trim() is "2" or "v2" or "v2.0" or "2.0.0" || version.Trim().StartsWith("2.0.", StringComparison.Ordinal);

    /// <summary>CN del primer certificado del PEM, sin validar nada; nulo si no se puede leer.</summary>
    private static string? TryCommonName(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem))
        {
            return null;
        }

        try
        {
            var warnings = new List<string>();
            using var cert = CertificateTools.Load(pem, null, DateTimeOffset.UtcNow, SecurityMode.Demo, warnings);
            return cert is null ? null : CertificateTools.CommonName(cert);
        }
        catch (ProtocolException)
        {
            return null;
        }
    }

    /// <summary>Ventana de ±10 min (§13.1 #13, §13.2 #5).</summary>
    public static void CheckTimestamp(string timestampUtc, TimeProvider clock)
    {
        if (!Identifiers.TryParseTimestamp(timestampUtc, out var ts)
            || (clock.GetUtcNow() - ts).Duration() > ProtocolConstants.TimestampWindow)
        {
            throw new ProtocolException(ErrorCodes.Timestamp, "timestampUtc está fuera de la ventana de ±10 minutos.");
        }
    }

    private static bool IsEncrypted(System.IO.Compression.ZipArchiveEntry entry) => entry.IsEncrypted;

    /// <summary>§13.1 #5: JSON válido, campos obligatorios y formatos de la sección 3.</summary>
    public static Manifest ParseManifest(byte[] json) => ParseManifestDetailed(json).Manifest;

    /// <summary>Como <see cref="ParseManifest"/>, e informa qué campos informativos omitió el remitente.</summary>
    public static (Manifest Manifest, IReadOnlyList<string> Omitted) ParseManifestDetailed(byte[] json)
    {
        Manifest? manifest;
        var omitted = new List<string>();
        try
        {
            if (JsonNode.Parse(json) is not JsonObject root)
            {
                throw new ProtocolException(ErrorCodes.Manifest, "manifest.json debe ser un objeto JSON.");
            }

            var missing = RequiredFields.Where(f => root[f] is null).ToList();
            if (missing.Count > 0)
            {
                throw new ProtocolException(ErrorCodes.Manifest, "Faltan campos obligatorios: " + string.Join(", ", missing) + ".");
            }

            FillInformationalDefaults(root, omitted);
            var isResult = root["packetType"] is JsonValue pt && pt.TryGetValue<string>(out var type) && type == ProtocolConstants.PacketTypeResult;
            omitted.AddRange(NullableFields.Where(f => !root.ContainsKey(f) && (isResult || f is not ("verification" or "resultEnvelope"))));
            if (root["publicParameters"] is not JsonObject pp || pp.Any(p => p.Value is not JsonValue v || v.GetValueKind() != JsonValueKind.String))
            {
                throw new ProtocolException(ErrorCodes.Manifest, "publicParameters debe ser un objeto plano de cadenas.");
            }

            manifest = root.Deserialize<Manifest>(ProtocolJson.Options);
        }
        catch (JsonException ex)
        {
            throw new ProtocolException(ErrorCodes.Manifest, "manifest.json no es JSON válido o tiene tipos incorrectos.", ex);
        }
        catch (InvalidOperationException ex)
        {
            throw new ProtocolException(ErrorCodes.Manifest, "manifest.json tiene tipos incorrectos.", ex);
        }

        return (Validate(manifest), omitted);
    }

    private static readonly string[] AllManifestFields =
    [
        "version", "packetType", "packetId", "requestId", "sourceNode", "sourceTeam", "sourceIp", "producerNode", "timestampUtc",
        "algorithmId", "algorithmCode", "algorithmName", "operation", "operationName", "payloadMode", "originalFileName",
        "originalExtension", "originalSizeBytes", "contentType", "encryptedSha256", "encryptedSizeBytes", "parts", "keyRef",
        "publicParameters", "publicParametersSha256", "verification", "resultEnvelope", "certificateThumbprintSha256",
        "signatureAlgorithm", "manifestSignatureBase64",
    ];

    private static readonly string[] NumberFields = ["sourceTeam", "algorithmId", "originalSizeBytes", "encryptedSizeBytes"];

    private static readonly string[] EnvelopeKeys =
        ["envelope", "recipientNode", "recipientThumbprintSha256", "wrappedKeyBase64", "nonceBase64", "tagBase64"];

    /// <summary>
    /// Lee el manifiesto según <paramref name="context"/>. En Estricto equivale a <see cref="ParseManifestDetailed(byte[])"/>.
    /// En los modos relajados (ADR 0018) acepta nombres sin distinguir mayúsculas (o en <c>snake_case</c>), números como
    /// texto y viceversa, y completa también los campos firmados faltantes; guarda sus valores originales para verificar
    /// la firma tal como la calculó el remitente.
    /// </summary>
    public static ParsedManifest ParseManifest(byte[] json, ManifestContext context)
    {
        if (!context.Mode.IsRelaxed())
        {
            var (strict, omittedStrict) = ParseManifestDetailed(json);
            return new ParsedManifest(strict, omittedStrict, [], strict, strict.PacketId);
        }

        var warnings = new List<string>();
        var omitted = new List<string>();
        JsonObject root;
        try
        {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip }) as JsonObject
                ?? throw new ProtocolException(ErrorCodes.Manifest, "manifest.json debe ser un objeto JSON.");
        }
        catch (JsonException ex)
        {
            throw new ProtocolException(ErrorCodes.Manifest, "manifest.json no es JSON válido.", ex);
        }

        NormalizeKeys(root, AllManifestFields, warnings);
        foreach (var f in NumberFields)
        {
            if (root[f] is JsonValue v && v.GetValueKind() == JsonValueKind.String)
            {
                root[f] = long.TryParse(v.GetValue<string>(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n)
                    ? JsonValue.Create(n)
                    : null;
            }
            else if (root[f] is not null and not JsonValue)
            {
                root[f] = null;
            }
        }

        foreach (var f in AllManifestFields.Except(NumberFields).Except(["parts", "keyRef", "publicParameters", "verification", "resultEnvelope"]))
        {
            if (root[f] is JsonValue v && v.GetValueKind() is JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
            {
                root[f] = v.ToJsonString().Trim('"');
            }
            else if (root[f] is JsonObject or JsonArray)
            {
                warnings.Add($"{f} tenía un tipo incorrecto; se ignoró.");
                root[f] = null;
            }
        }

        string Text(string name) => root[name] is JsonValue v && v.TryGetValue<string>(out var t) ? t : string.Empty;

        // Valores originales de la cadena §8.4 (antes de completar o normalizar).
        var chain = SignatureChainFields.ToDictionary(f => f, Text, StringComparer.Ordinal);
        var rawPacketId = Text("packetId");

        void Default(string name, string value, string? note = null)
        {
            if (string.IsNullOrWhiteSpace(Text(name)))
            {
                root[name] = value;
                omitted.Add(name);
                if (note is not null)
                {
                    warnings.Add(note);
                }
            }
        }

        Default("version", ProtocolConstants.ProtocolVersion);
        var packetType = Text("packetType").Trim().ToLowerInvariant();
        root["packetType"] = packetType is ProtocolConstants.PacketTypePackage or ProtocolConstants.PacketTypeResult
            ? packetType
            : context.InferredPacketType ?? ProtocolConstants.PacketTypePackage;
        if (packetType.Length == 0)
        {
            omitted.Add("packetType");
        }

        var packetId = Text("packetId").Trim().ToLowerInvariant();
        if (!Identifiers.IsUuidV4(packetId))
        {
            if (rawPacketId.Length == 0)
            {
                omitted.Add("packetId");
            }
            else
            {
                warnings.Add($"packetId «{Shorten(rawPacketId)}» no es UUID v4; se asignó uno local.");
            }

            packetId = Identifiers.NewUuid();
        }

        root["packetId"] = packetId;
        if (rawPacketId.Length == 0)
        {
            rawPacketId = packetId;
        }

        var requestId = Text("requestId").Trim().ToLowerInvariant();
        root["requestId"] = Identifiers.IsUuidV4(requestId) ? requestId : null;

        var sourceNode = Identifiers.NormalizeNodeId(Text("sourceNode"));
        if (sourceNode is null)
        {
            sourceNode = context.FallbackSourceNode ?? Identifiers.NormalizeNodeId(Text("producerNode")) ?? "EQ00";
            warnings.Add(Text("sourceNode").Length == 0
                ? $"Sin sourceNode; se usó {sourceNode}."
                : $"sourceNode «{Shorten(Text("sourceNode"))}» no es EQnn; se usó {sourceNode}.");
        }
        else if (sourceNode != Text("sourceNode"))
        {
            warnings.Add($"sourceNode «{Text("sourceNode")}» se interpretó como {sourceNode}.");
        }

        root["sourceNode"] = sourceNode;
        root["producerNode"] = Identifiers.NormalizeNodeId(Text("producerNode")) ?? sourceNode;
        var team = int.Parse(sourceNode.AsSpan(2), System.Globalization.CultureInfo.InvariantCulture);
        if (root["sourceTeam"] is JsonValue st && st.TryGetValue<long>(out var declaredTeam) && declaredTeam != team && team != 0)
        {
            warnings.Add($"sourceTeam {declaredTeam} no corresponde a {sourceNode}; se usó {team}.");
        }

        root["sourceTeam"] = team;

        var algorithm = AlgorithmCatalog.ByCodeLoose(Text("algorithmCode"))
            ?? (root["algorithmId"] is JsonValue aid && aid.TryGetValue<long>(out var id) ? AlgorithmCatalog.ById((int)id) : null);
        if (algorithm is not null)
        {
            if (algorithm.Code != Text("algorithmCode"))
            {
                warnings.Add($"algorithmCode «{Text("algorithmCode")}» se interpretó como {algorithm.Code}.");
            }

            root["algorithmCode"] = algorithm.Code;
        }
        else
        {
            Default("algorithmCode", "DESCONOCIDO");
            root["algorithmCode"] = Text("algorithmCode").Trim().ToUpperInvariant();
        }

        root["operation"] = NormalizeOperation(Text("operation"), warnings, omitted);
        var timestamp = Text("timestampUtc");
        if (Identifiers.TryParseFlexibleTimestamp(timestamp, out var ts))
        {
            var formatted = Identifiers.FormatTimestamp(ts);
            if (formatted != timestamp)
            {
                warnings.Add($"timestampUtc «{Shorten(timestamp)}» se normalizó a {formatted}.");
            }

            root["timestampUtc"] = formatted;
        }
        else
        {
            if (timestamp.Length > 0)
            {
                warnings.Add($"timestampUtc «{Shorten(timestamp)}» es ilegible; se usó la hora de recepción.");
            }
            else
            {
                omitted.Add("timestampUtc");
            }

            root["timestampUtc"] = Identifiers.FormatTimestamp(Identifiers.TruncateToSeconds(context.Now));
        }

        foreach (var f in new[] { "encryptedSha256", "publicParametersSha256", "certificateThumbprintSha256", "manifestSignatureBase64" })
        {
            if (string.IsNullOrWhiteSpace(Text(f)))
            {
                root[f] = string.Empty;
                omitted.Add(f);
            }
        }

        var payloadMode = Text("payloadMode").Trim().ToLowerInvariant();
        root["payloadMode"] = PayloadModes.Contains(payloadMode) ? payloadMode : null;
        NormalizePublicParameters(root, warnings);
        NormalizeNested(root, warnings);
        FillInformationalDefaults(root, omitted);
        if (Text("signatureAlgorithm") != ProtocolConstants.SignatureAlgorithm)
        {
            warnings.Add($"signatureAlgorithm «{Text("signatureAlgorithm")}» (el estándar pide {ProtocolConstants.SignatureAlgorithm}).");
        }

        Manifest manifest;
        try
        {
            manifest = root.Deserialize<Manifest>(ProtocolJson.Options)
                ?? throw new ProtocolException(ErrorCodes.Manifest, "manifest.json está vacío.");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            throw new ProtocolException(ErrorCodes.Manifest, "manifest.json tiene tipos que no se pudieron interpretar.", ex);
        }

        manifest = manifest with
        {
            SourceIp = string.IsNullOrWhiteSpace(manifest.SourceIp) ? "desconocida" : manifest.SourceIp,
            OriginalSizeBytes = Math.Max(0, manifest.OriginalSizeBytes),
        };

        var chainSource = manifest with
        {
            Version = chain["version"],
            PacketType = chain["packetType"],
            PacketId = chain["packetId"],
            SourceNode = chain["sourceNode"],
            ProducerNode = chain["producerNode"],
            AlgorithmCode = chain["algorithmCode"],
            Operation = chain["operation"],
            TimestampUtc = chain["timestampUtc"],
            EncryptedSha256 = chain["encryptedSha256"],
            PublicParametersSha256 = chain["publicParametersSha256"],
            CertificateThumbprintSha256 = chain["certificateThumbprintSha256"],
        };
        return new ParsedManifest(manifest, omitted.Distinct().ToList(), warnings, chainSource, rawPacketId);
    }

    private static readonly string[] SignatureChainFields =
    [
        "version", "packetType", "packetId", "sourceNode", "producerNode", "algorithmCode", "operation", "timestampUtc",
        "encryptedSha256", "publicParametersSha256", "certificateThumbprintSha256",
    ];

    private static string Shorten(string value) => value.Length <= 40 ? value : value[..40] + "…";

    /// <summary>Renombra llaves escritas con otras mayúsculas, guiones o <c>snake_case</c> al nombre del estándar.</summary>
    public static void NormalizeKeys(JsonObject obj, IEnumerable<string> canonical, ICollection<string> warnings)
    {
        static string Simplify(string v) => new string([.. v.Where(char.IsLetterOrDigit)]).ToLowerInvariant();
        var map = canonical.ToDictionary(Simplify, c => c);
        foreach (var name in obj.Select(p => p.Key).ToList())
        {
            if (map.TryGetValue(Simplify(name), out var canon) && canon != name && !obj.ContainsKey(canon))
            {
                var value = obj[name];
                obj.Remove(name);
                obj[canon] = value;
                warnings.Add($"Campo «{name}» leído como {canon}.");
            }
        }
    }

    private static string NormalizeOperation(string value, ICollection<string> warnings, ICollection<string> omitted)
    {
        var v = value.Trim().ToLowerInvariant();
        var op = v switch
        {
            "forward" => ProtocolConstants.OperationForward,
            "inverse" => ProtocolConstants.OperationInverse,
            "encrypt" or "cifrar" or "firmar" or "sign" or "hash" or "ida" or "ocultar" or "embed" or "compress" or "comprimir"
                => ProtocolConstants.OperationForward,
            "decrypt" or "descifrar" or "verify" or "verificar" or "vuelta" or "extraer" or "extract" or "decompress" or "descomprimir"
                => ProtocolConstants.OperationInverse,
            _ => null,
        };
        if (op is null)
        {
            if (v.Length == 0)
            {
                omitted.Add("operation");
            }
            else
            {
                warnings.Add($"operation «{value}» desconocida; se usó forward.");
            }

            return ProtocolConstants.OperationForward;
        }

        if (op != value)
        {
            warnings.Add($"operation «{value}» se interpretó como {op}.");
        }

        return op;
    }

    private static void NormalizePublicParameters(JsonObject root, ICollection<string> warnings)
    {
        var node = root["publicParameters"];
        if (node is JsonValue v && v.TryGetValue<string>(out var text))
        {
            try
            {
                node = JsonNode.Parse(text);
                warnings.Add("publicParameters venía como texto JSON; se interpretó como objeto.");
            }
            catch (JsonException)
            {
                node = null;
            }
        }

        if (node is null)
        {
            root["publicParameters"] = null;
            return;
        }

        if (node is not JsonObject obj)
        {
            warnings.Add("publicParameters no era un objeto; se ignoró.");
            root["publicParameters"] = new JsonObject();
            return;
        }

        var fixedObj = new JsonObject();
        var converted = false;
        foreach (var (k, val) in obj)
        {
            if (val is JsonValue jv && jv.GetValueKind() == JsonValueKind.String)
            {
                fixedObj[k] = jv.GetValue<string>();
            }
            else
            {
                converted = true;
                fixedObj[k] = val is null ? string.Empty : (val is JsonValue sv ? sv.ToJsonString().Trim('"') : val.ToJsonString());
            }
        }

        if (converted)
        {
            warnings.Add("publicParameters tenía valores que no eran texto; se convirtieron.");
        }

        root["publicParameters"] = fixedObj;
    }

    /// <summary>Objetos anidados opcionales: si no se pueden interpretar se descartan (con advertencia).</summary>
    private static void NormalizeNested(JsonObject root, ICollection<string> warnings)
    {
        if (root["resultEnvelope"] is JsonObject env)
        {
            NormalizeKeys(env, [.. EnvelopeKeys, "ciphertextBase64"], warnings);
            foreach (var k in EnvelopeKeys)
            {
                if (env[k] is not JsonValue ev || ev.GetValueKind() != JsonValueKind.String)
                {
                    env[k] = string.Empty;
                }
            }
        }
        else if (root["resultEnvelope"] is not null)
        {
            warnings.Add("resultEnvelope no era un objeto; se ignoró.");
            root["resultEnvelope"] = null;
        }

        if (root["verification"] is JsonObject ver)
        {
            NormalizeKeys(ver, ["valid", "detail"], warnings);
            var valid = ver["valid"] is JsonValue vv && (vv.GetValueKind() == JsonValueKind.True
                || (vv.TryGetValue<string>(out var vs) && vs.Equals("true", StringComparison.OrdinalIgnoreCase)));
            var detail = ver["detail"] is JsonValue dv && dv.TryGetValue<string>(out var ds) ? ds : string.Empty;
            root["verification"] = new JsonObject { ["valid"] = valid, ["detail"] = detail };
        }
        else if (root["verification"] is not null)
        {
            root["verification"] = null;
        }

        if (root["parts"] is JsonArray parts)
        {
            var ok = parts.All(p => p is JsonObject po && po["name"] is JsonValue && po["sha256"] is JsonValue
                && po["sizeBytes"] is JsonValue sz && sz.GetValueKind() == JsonValueKind.Number);
            if (!ok)
            {
                warnings.Add("parts tiene un formato no estándar; se ignoró.");
                root["parts"] = null;
            }
        }
        else if (root["parts"] is not null)
        {
            root["parts"] = null;
        }

        if (root["keyRef"] is JsonObject kr && !(kr["keyId"] is JsonValue && kr["ownerNode"] is JsonValue))
        {
            root["keyRef"] = null;
        }
        else if (root["keyRef"] is not null and not JsonObject)
        {
            root["keyRef"] = null;
        }
    }

    /// <summary>ADR 0016: completa los campos informativos omitidos con valores deducibles.</summary>
    private static void FillInformationalDefaults(JsonObject m, List<string> omitted)
    {
        void Default(string name, Func<JsonNode?> value)
        {
            if (!m.ContainsKey(name) || m[name] is null)
            {
                m[name] = value();
                omitted.Add(name);
            }
        }

        string Text(string name) => m[name] is JsonValue v && v.TryGetValue<string>(out var t) ? t : string.Empty;

        var info = AlgorithmCatalog.ByCode(Text("algorithmCode"));
        Default("sourceTeam", () => Identifiers.IsNodeId(Text("sourceNode"))
            ? int.Parse(Text("sourceNode").AsSpan(2), System.Globalization.CultureInfo.InvariantCulture)
            : 0);
        Default("sourceIp", () => "desconocida");
        Default("algorithmId", () => info?.Id ?? 0);
        Default("algorithmName", () => Text("algorithmCode"));
        Default("operationName", () => info?.OperationName(Text("operation")) ?? Text("operation"));
        Default("payloadMode", () => ProtocolConstants.PayloadFile);
        Default("originalFileName", () => "datos.bin");
        Default("originalExtension", () => Path.GetExtension(Text("originalFileName")));
        Default("originalSizeBytes", () => 0);
        Default("contentType", () => ContentTypes.ForFile(Text("originalFileName"), Text("payloadMode")));
        Default("encryptedSizeBytes", () => UnknownSize);
        Default("publicParameters", () => new JsonObject());
        Default("signatureAlgorithm", () => ProtocolConstants.SignatureAlgorithm);
    }

    private static Manifest Validate(Manifest? manifest)
    {
        if (manifest is null)
        {
            throw new ProtocolException(ErrorCodes.Manifest, "manifest.json está vacío.");
        }

        var problems = new List<string>();
        void Require(bool ok, string field)
        {
            if (!ok)
            {
                problems.Add(field);
            }
        }

        Require(manifest.Version is not null, "version");
        Require(manifest.PacketType is ProtocolConstants.PacketTypePackage or ProtocolConstants.PacketTypeResult, "packetType");
        Require(Identifiers.IsUuidV4(manifest.PacketId), "packetId");
        Require(manifest.RequestId is null || Identifiers.IsUuidV4(manifest.RequestId), "requestId");
        Require(Identifiers.IsNodeId(manifest.SourceNode), "sourceNode");
        Require(Identifiers.IsTeamNumber(manifest.SourceTeam)
            && manifest.SourceNode == ProtocolConstants.NodeIdFor(manifest.SourceTeam), "sourceTeam");
        Require(!string.IsNullOrWhiteSpace(manifest.SourceIp), "sourceIp");
        Require(Identifiers.IsNodeId(manifest.ProducerNode), "producerNode");
        Require(Identifiers.IsTimestamp(manifest.TimestampUtc), "timestampUtc");
        Require(!string.IsNullOrEmpty(manifest.AlgorithmCode), "algorithmCode");
        Require(manifest.AlgorithmName is not null, "algorithmName");
        Require(Identifiers.IsOperation(manifest.Operation), "operation");
        Require(manifest.OperationName is not null, "operationName");
        Require(PayloadModes.Contains(manifest.PayloadMode), "payloadMode");
        Require(manifest.OriginalFileName is not null, "originalFileName");
        Require(manifest.OriginalExtension is not null, "originalExtension");
        Require(manifest.OriginalSizeBytes >= 0, "originalSizeBytes");
        Require(manifest.ContentType is not null, "contentType");
        Require(Identifiers.IsContentHash(manifest.EncryptedSha256), "encryptedSha256");
        Require(manifest.EncryptedSizeBytes >= UnknownSize, "encryptedSizeBytes");
        Require(manifest.PayloadMode != ProtocolConstants.PayloadMultipart
            || (manifest.Parts is { Count: > 0 and <= ProtocolConstants.MultipartMaxEntries }
                && manifest.Parts.All(p => p is not null && ZipSafety.IsFlatName(p.Name) && Identifiers.IsContentHash(p.Sha256) && p.SizeBytes >= 0)), "parts");
        Require(manifest.KeyRef is null || (Identifiers.IsKeyId(manifest.KeyRef.KeyId) && Identifiers.IsNodeId(manifest.KeyRef.OwnerNode)), "keyRef");
        Require(manifest.PublicParameters is not null && manifest.PublicParameters.Values.All(v => v is not null), "publicParameters");
        Require(Identifiers.IsContentHash(manifest.PublicParametersSha256), "publicParametersSha256");
        Require(Identifiers.IsThumbprint(manifest.CertificateThumbprintSha256), "certificateThumbprintSha256");
        Require(manifest.SignatureAlgorithm == ProtocolConstants.SignatureAlgorithm, "signatureAlgorithm");
        Require(!string.IsNullOrEmpty(manifest.ManifestSignatureBase64), "manifestSignatureBase64");
        Require(manifest.ResultEnvelope is null || (Identifiers.IsNodeId(manifest.ResultEnvelope.RecipientNode)
            && Identifiers.IsThumbprint(manifest.ResultEnvelope.RecipientThumbprintSha256)), "resultEnvelope");

        if (problems.Count > 0)
        {
            throw new ProtocolException(ErrorCodes.Manifest, "Campos con formato inválido: " + string.Join(", ", problems) + ".");
        }

        return manifest;
    }
}
