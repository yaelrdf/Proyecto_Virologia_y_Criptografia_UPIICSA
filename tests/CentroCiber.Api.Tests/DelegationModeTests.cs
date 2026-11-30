using System.Text;
using CentroCiber.Application.Providers;
using CentroCiber.Application.Services;
using CentroCiber.Crypto.Protocol;
using CentroCiber.MockNode;

namespace CentroCiber.Api.Tests;

/// <summary>
/// ADR 0018: EQ08 delegando a dueños «descuidados» (nodo simulado con variantes) en los tres modos, y los
/// reintentos de conectividad.
/// </summary>
public class DelegationModeTests
{
    private static Task<RealNode> StartAsync(SecurityMode mode) =>
        RealNode.StartAsync(8, new() { ["Node:SecurityMode"] = mode.ToString() });

    private static MockNodeOptions Variant(string name) => name switch
    {
        "lowercase-hashes" => new MockNodeOptions { LowercaseHashes = true },
        "bad-timestamp" => new MockNodeOptions { BadTimestamp = true },
        "no-signature" => new MockNodeOptions { NoSignature = true },
        "oaep-sha1" => new MockNodeOptions { OaepSha1 = true },
        "plain-result" => new MockNodeOptions { PlainResult = true },
        "empty-thumbprint" => new MockNodeOptions { EmptyThumbprint = true },
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    [Theory]
    [InlineData("lowercase-hashes", SecurityMode.Strict, false)]
    [InlineData("lowercase-hashes", SecurityMode.Tolerant, true)]
    [InlineData("bad-timestamp", SecurityMode.Strict, false)]
    [InlineData("bad-timestamp", SecurityMode.Tolerant, true)]
    [InlineData("no-signature", SecurityMode.Strict, false)]
    [InlineData("no-signature", SecurityMode.Demo, true)]
    [InlineData("oaep-sha1", SecurityMode.Strict, false)]
    [InlineData("oaep-sha1", SecurityMode.Tolerant, true)]
    [InlineData("plain-result", SecurityMode.Tolerant, false)]
    [InlineData("plain-result", SecurityMode.Demo, true)]
    [InlineData("empty-thumbprint", SecurityMode.Strict, false)]
    [InlineData("empty-thumbprint", SecurityMode.Tolerant, true)]
    public async Task Round_trip_with_sloppy_owner(string variant, SecurityMode mode, bool succeeds)
    {
        await using var mock = await MockNodeHost.StartAsync(Variant(variant));
        await using var eq08 = await StartAsync(mode);
        var ops = eq08.Services.GetRequiredService<OperationsService>();

        async Task RoundTripAsync()
        {
            await DelegationTests.TrustAsync(eq08, mock.Port);
            var fwd = await ops.ForwardAsync(DelegationTests.AesForward("demo con todos"));
            var inv = await ops.InverseAsync(new InverseRequest { AlgorithmCode = "AESGCM", PackageZip = fwd.Result.Zip!, Secrets = DelegationTests.AesKey });
            inv.Result.Original.ShouldBe(Encoding.UTF8.GetBytes("demo con todos"));
            if (variant != "empty-thumbprint")
            {
                // Lo aceptado gracias al modo relajado queda a la vista como advertencia.
                ((fwd.Result.Warnings?.Count ?? 0) + (inv.Result.Warnings?.Count ?? 0)).ShouldBeGreaterThan(0);
            }
        }

        if (succeeds)
        {
            await RoundTripAsync();
        }
        else
        {
            await Should.ThrowAsync<Exception>(RoundTripAsync);
        }
    }

    [Theory] // Conectividad: las 2 primeras peticiones fallan con 503; los modos relajados reintentan
    [InlineData(SecurityMode.Strict, false)]
    [InlineData(SecurityMode.Tolerant, true)]
    public async Task Transient_busy_owner_is_retried_when_relaxed(SecurityMode mode, bool succeeds)
    {
        await using var mock = await MockNodeHost.StartAsync(new MockNodeOptions { FailFirst = 2 });
        await using var eq08 = await StartAsync(mode);
        await DelegationTests.TrustAsync(eq08, mock.Port);
        var ops = eq08.Services.GetRequiredService<OperationsService>();
        if (succeeds)
        {
            var fwd = await ops.ForwardAsync(DelegationTests.AesForward("reintento"));
            fwd.Result.Manifest!.AlgorithmCode.ShouldBe("AESGCM");
            mock.CryptoCalls.ShouldBe(3);
        }
        else
        {
            (await Should.ThrowAsync<ProtocolException>(() => ops.ForwardAsync(DelegationTests.AesForward("x")))).Code.ShouldBe(ErrorCodes.Busy);
            mock.CryptoCalls.ShouldBe(1);
        }
    }

    [Theory] // Dueño sin certificado: Demostración permite confirmarlo por IP; los secretos nunca viajan en claro
    [InlineData(SecurityMode.Strict)]
    [InlineData(SecurityMode.Demo)]
    public async Task Owner_without_certificate(SecurityMode mode)
    {
        await using var mock = await MockNodeHost.StartAsync(new MockNodeOptions { NoCertificate = true });
        await using var eq08 = await StartAsync(mode);
        var dir = eq08.Services.GetRequiredService<NodeDirectory>();
        var n = await dir.AddManualAsync("127.0.0.1", mock.Port);
        if (mode == SecurityMode.Strict)
        {
            await Should.ThrowAsync<InvalidOperationException>(() => dir.ConfirmAsync(n.NodeId));
            return;
        }

        (await dir.ConfirmAsync(n.NodeId)).TrustState.ShouldBe(Infrastructure.Data.Entities.TrustStates.Pinned);
        var ops = eq08.Services.GetRequiredService<OperationsService>();
        (await ops.AvailabilityAsync(AlgorithmCatalog.ByCode("AESGCM")!)).Available.ShouldBeTrue();
        var ex = await Should.ThrowAsync<ProviderUnavailableException>(() => ops.ForwardAsync(DelegationTests.AesForward("x")));
        ex.Message.ShouldContain("sin cifrar");
    }
}

/// <summary>ADR 0018: anuncios UDP y respuestas de otros nodos con formato no estándar.</summary>
public class LooseDiscoveryTests
{
    [Fact]
    public void Sloppy_beacon_only_when_relaxed()
    {
        var datagram = Encoding.UTF8.GetBytes("""{"Type":"cc-beacon","NodeId":"eq5","Port":5005,"Algorithms":["vigenere","nada"]}""");
        Discovery.BeaconCodec.Decode(datagram, "EQ08").ShouldBeNull();
        var b = Discovery.BeaconCodec.Decode(datagram, "EQ08", SecurityMode.Tolerant)!;
        b.NodeId.ShouldBe("EQ05");
        b.TeamNumber.ShouldBe(5);
        b.HttpPort.ShouldBe(5005);
        b.Algorithms.ShouldBe(["VIGENERE"]);
        b.CertificateThumbprintSha256.ShouldBeEmpty();
        b.Ip.ShouldBeEmpty();
        Discovery.BeaconCodec.Decode(Encoding.UTF8.GetBytes("""{"type":"OTRO","nodeId":"EQ05"}"""), "EQ08", SecurityMode.Demo).ShouldBeNull();
        Discovery.BeaconCodec.Decode(Encoding.UTF8.GetBytes("""{"nodeId":"EQ08"}"""), "EQ08", SecurityMode.Demo).ShouldBeNull();
    }

    [Fact]
    public void Loose_status_job_and_zip_body()
    {
        var status = Packaging.Contracts.LooseContracts.Status("""{"NodeID":"EQ3","algorithms":[{"code":"rsa"}],"thumbprint":"aa:bb"}""", null, 5003)!;
        status.NodeId.ShouldBe("EQ03");
        status.HttpPort.ShouldBe(5003);
        status.Algorithms.Single().AlgorithmCode.ShouldBe("RSA");

        var accepted = Packaging.Contracts.LooseContracts.Accepted("""{"JobId":"j1"}""")!;
        accepted.RetryAfterSeconds.ShouldBe(5);
        Packaging.Contracts.LooseContracts.Accepted("""{"jobId":"j1","retryAfterSeconds":600}""")!.RetryAfterSeconds.ShouldBe(30);
        Packaging.Contracts.LooseContracts.Accepted("{}").ShouldBeNull();

        Packaging.Contracts.LooseContracts.JobStatus("""{"status":"COMPLETED"}""", "j1")!.State.ShouldBe(ProtocolConstants.JobDone);
        Packaging.Contracts.LooseContracts.JobStatus("""{"state":"error","error":"falló"}""", "j1")!.Error!.Detail.ShouldBe("falló");

        var zip = "PK\u0003\u0004resto"u8.ToArray();
        var warnings = new List<string>();
        Packaging.Contracts.LooseContracts.ZipBody(Encoding.UTF8.GetBytes($$"""{"package":"{{Convert.ToBase64String(zip)}}"}"""), warnings).ShouldBe(zip);
        warnings.ShouldHaveSingleItem();
    }
}
