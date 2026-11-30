namespace CentroCiber.Crypto.Protocol;

/// <summary>
/// Nivel de seguridad y compatibilidad del nodo (ADR 0018). Solo afecta lo que EQ08 <b>acepta</b> de otros
/// nodos y cuánto espera; lo que EQ08 envía siempre cumple el Estándar v2.0.
/// </summary>
public enum SecurityMode
{
    /// <summary>Estándar v2.0 al pie de la letra.</summary>
    Strict = 0,

    /// <summary>Acepta campos vacíos u omitidos y formatos alternos; rechaza lo presente e incorrecto.</summary>
    Tolerant = 1,

    /// <summary>Acepta todo lo legible; las verificaciones fallidas se vuelven advertencias.</summary>
    Demo = 2,
}

/// <summary>Fuente del modo vigente (se cambia en Ajustes sin reiniciar).</summary>
public interface ISecurityModeSource
{
    SecurityMode Current { get; }
}

/// <summary>Modo fijo, para pruebas y herramientas.</summary>
public sealed class FixedSecurityMode(SecurityMode mode) : ISecurityModeSource
{
    public static FixedSecurityMode Strict { get; } = new(SecurityMode.Strict);

    public SecurityMode Current { get; } = mode;
}

/// <summary>Modo que cambia en tiempo de ejecución (Ajustes).</summary>
public sealed class MutableSecurityMode(SecurityMode initial = SecurityMode.Strict) : ISecurityModeSource
{
    private volatile int current = (int)initial;

    public SecurityMode Current
    {
        get => (SecurityMode)current;
        set => current = (int)value;
    }
}

/// <summary>Tiempos de espera y reintentos según el modo (plan v1.2, §5 bis).</summary>
public sealed record TimeoutProfile(
    TimeSpan SyncLimit,
    TimeSpan RemoteJobWait,
    TimeSpan HttpTimeout,
    TimeSpan VerifyTimeout,
    TimeSpan ScanAttempt,
    TimeSpan OfflineAfter,
    TimeSpan ProbeQuietAfter,
    TimeSpan JobRetention,
    TimeSpan? TimestampWindow,
    TimeSpan ScanMinInterval,
    int MaxConcurrentCrypto,
    IReadOnlyList<TimeSpan> RetryDelays)
{
    public static TimeoutProfile Strict { get; } = new(
        ProtocolConstants.SyncOperationLimit,
        TimeSpan.FromMinutes(2),
        TimeSpan.FromSeconds(100),
        TimeSpan.FromSeconds(5),
        ProtocolConstants.ScanAttemptTimeout,
        ProtocolConstants.OfflineAfter,
        TimeSpan.FromSeconds(60),
        ProtocolConstants.JobRetention,
        ProtocolConstants.TimestampWindow,
        ProtocolConstants.ScanMinAutomaticInterval,
        ProtocolConstants.MaxConcurrentCryptoRequests,
        []);

    public static TimeoutProfile Tolerant { get; } = new(
        TimeSpan.FromSeconds(60),
        TimeSpan.FromMinutes(5),
        TimeSpan.FromSeconds(180),
        TimeSpan.FromSeconds(10),
        TimeSpan.FromSeconds(1),
        TimeSpan.FromMinutes(3),
        TimeSpan.FromSeconds(60),
        TimeSpan.FromHours(4),
        TimeSpan.FromHours(24),
        ProtocolConstants.ScanMinAutomaticInterval,
        ProtocolConstants.MaxConcurrentCryptoRequests,
        [TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(7)]);

    public static TimeoutProfile Demo { get; } = new(
        TimeSpan.FromSeconds(120),
        TimeSpan.FromMinutes(10),
        TimeSpan.FromSeconds(300),
        TimeSpan.FromSeconds(20),
        TimeSpan.FromSeconds(2),
        TimeSpan.FromMinutes(10),
        TimeSpan.FromSeconds(30),
        TimeSpan.FromHours(24),
        null,
        TimeSpan.FromMinutes(2),
        ProtocolConstants.MaxConcurrentCryptoRequests * 2,
        [TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(7)]);

    public static TimeoutProfile For(SecurityMode mode) => mode switch
    {
        SecurityMode.Tolerant => Tolerant,
        SecurityMode.Demo => Demo,
        _ => Strict,
    };
}

/// <summary>Atajos para preguntar qué permite cada modo.</summary>
public static class SecurityModeExtensions
{
    /// <summary>Tolerante o Demostración: campos vacíos y formatos alternos.</summary>
    public static bool IsRelaxed(this SecurityMode mode) => mode != SecurityMode.Strict;

    /// <summary>Solo Demostración: verificaciones fallidas como advertencias y atajos sin cifrado.</summary>
    public static bool IsDemo(this SecurityMode mode) => mode == SecurityMode.Demo;

    public static TimeoutProfile Timeouts(this SecurityMode mode) => TimeoutProfile.For(mode);

    public static string DisplayName(this SecurityMode mode) => mode switch
    {
        SecurityMode.Tolerant => "Tolerante",
        SecurityMode.Demo => "Demostración",
        _ => "Estricto",
    };
}
