using Bunit;
using CentroCiber.Application;
using CentroCiber.Crypto.Identity;
using CentroCiber.Infrastructure.Configuration;
using CentroCiber.Web.Components.Shared;
using Microsoft.Extensions.DependencyInjection;

namespace CentroCiber.Web.Tests;

/// <summary>Impresora térmica YHK: chip de la barra de estado (conectar, prueba) y botón de la Bandeja.</summary>
public sealed class ThermalPrintTests : BunitContext
{
    private static readonly NodeIdentity Identity = NodeIdentity.Create(8, TimeProvider.System);

    public ThermalPrintTests()
    {
        Services.AddSingleton(new NodeContext(new NodeOptions { AdvertisedIp = "192.168.1.14" }, Identity,
            Path.Combine(Path.GetTempPath(), "cc-bunit"), httpsActive: false, TimeProvider.System));
    }

    private BunitJSModuleInterop Module(bool supported, string? connected = null, ThermalPrintButton.PrintSettings? settings = null)
    {
        var module = JSInterop.SetupModule(ThermalPrintButton.ModulePath);
        module.Setup<bool>("isSupported").SetResult(supported);
        module.Setup<string?>("subscribe", _ => true).SetResult(connected);
        module.Setup<string?>("restore", "YHK").SetResult(connected);
        module.Setup<ThermalPrintButton.PrintSettings?>("loadSettings").SetResult(settings);
        module.Setup<string>("unsupportedReason").SetResult("Este navegador no tiene Web Bluetooth: usa Chrome o Edge.");
        module.SetupVoid("unsubscribe", _ => true).SetVoidResult();
        return module;
    }

    private IRenderedComponent<ThermalPrintButton> RenderButton() => Render<ThermalPrintButton>(p => p
        .Add(x => x.Text, "hola EQ08")
        .Add(x => x.SourceNode, "EQ05")
        .Add(x => x.TargetNode, "EQ08")
        .Add(x => x.TimestampUtc, "2026-11-30T22:29:08Z")
        .Add(x => x.AlgorithmCode, "HMACSHA256"));

    [Fact] // El encabezado del ticket lleva remitente, destino, fecha y algoritmo (con operación y archivo)
    public void Header_has_team_timestamp_and_algorithm()
    {
        var lines = ThermalPrintButton.HeaderLines("EQ05", "EQ08", "2026-11-30T22:29:08Z", "VIGENERE", "Vigenère", "descifrar", "nota.txt");
        lines.ShouldBe(["EQ05 → EQ08 · 2026-11-30 22:29 UTC", "VIGENERE (Vigenère) · descifrar · nota.txt"]);
        ThermalPrintButton.HeaderLines("EQ01", "", "x", "HASHSHA", "HASHSHA", null, null).ShouldBe(["EQ01 · x", "HASHSHA"]);
    }

    [Fact] // Sin Web Bluetooth: pista en la Bandeja y «no disponible» en la barra
    public void Unsupported_browser_shows_hints()
    {
        Module(supported: false);
        var button = RenderButton();
        button.WaitForAssertion(() => button.Markup.ShouldContain("usa Chrome o Edge"));
        button.FindAll("button").ShouldBeEmpty();
        var chip = Render<PrinterChip>();
        chip.WaitForAssertion(() => chip.Markup.ShouldContain("🖨 no disponible"));
        chip.FindAll("button").ShouldBeEmpty();
    }

    [Fact] // Sin impresora conectada, la Bandeja remite al chip de la barra inferior
    public void Print_button_asks_to_connect_in_status_bar()
    {
        Module(supported: true);
        var cut = RenderButton();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("Conecta la impresora en la barra inferior"));
        cut.FindAll("button").ShouldBeEmpty();
    }

    [Fact] // La conexión hecha en la barra (aviso del módulo) habilita al instante «Imprimir ticket»
    public async Task Connection_notice_enables_printing()
    {
        var module = Module(supported: true);
        module.Setup<ThermalPrintButton.PrintResult>("printTicket", _ => true).SetResult(new ThermalPrintButton.PrintResult(4000, 9));
        var cut = RenderButton();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("barra inferior"));
        await cut.InvokeAsync(() => cut.Instance.OnPrinterChanged("YHK-962D"));
        cut.Find("button").TextContent.ShouldContain("Imprimir ticket (YHK-962D)");
        cut.Find("button").Click();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("Impreso: 9 mm"));
        Json(module.Invocations["printTicket"].Single().Arguments).ShouldContain("\"feedMm\":10"); // avance por omisión
        await cut.InvokeAsync(() => cut.Instance.OnPrinterChanged(PrinterChip.Reconnecting));
        cut.Markup.ShouldContain("Reconectando la impresora");
    }

    [Fact] // Chip de la barra: conectar antes de recibir paquetes, página de prueba y desconectar
    public void Chip_connects_and_prints_test_page()
    {
        var module = Module(supported: true);
        module.Setup<string>("connect", "YHK").SetResult("YHK-962D");
        var test = module.Setup<ThermalPrintButton.PrintResult>("printTest", _ => true);
        test.SetResult(new ThermalPrintButton.PrintResult(1500, 18));
        module.SetupVoid("disconnect").SetVoidResult();
        var chip = Render<PrinterChip>();
        chip.WaitForAssertion(() => chip.Find("button.printer-chip").TextContent.ShouldContain("Sin impresora"));
        chip.Find("button.printer-chip").Click();
        chip.FindAll(".printer-panel button").Select(b => b.TextContent).ShouldBe(["Conectar impresora", "Página de prueba", "Desconectar"]);
        chip.Markup.ShouldContain("Avance final (mm)");
        chip.FindAll(".printer-panel button")[0].Click();
        chip.WaitForAssertion(() => chip.Find("button.printer-chip.on").TextContent.ShouldContain("YHK-962D"));
        chip.FindAll(".printer-panel button")[1].Click();
        chip.WaitForAssertion(() => chip.Markup.ShouldContain("Prueba impresa: 18 mm"));
        var json = System.Text.Json.JsonSerializer.Serialize(test.Invocations.Single().Arguments,
            new System.Text.Json.JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        json.ShouldContain("Atalaya EQ08 · prueba de impresora");
        json.ShouldContain("192.168.1.14:5008");
        json.ShouldContain("\"feedMm\":10");
        chip.FindAll(".printer-panel button")[2].Click();
        chip.WaitForAssertion(() => chip.Find("button.printer-chip").TextContent.ShouldContain("Sin impresora"));
    }

    [Fact] // Avance final guardado (25 mm) se respeta en el ticket de la Bandeja
    public async Task Saved_feed_is_used_for_tickets()
    {
        var module = Module(supported: true, settings: new ThermalPrintButton.PrintSettings { DelayMs = 40, FontPx = 20, FeedMm = 25 });
        module.Setup<ThermalPrintButton.PrintResult>("printTicket", _ => true).SetResult(new ThermalPrintButton.PrintResult(4000, 34));
        var cut = RenderButton();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("barra inferior"));
        await cut.InvokeAsync(() => cut.Instance.OnPrinterChanged("YHK-962D"));
        cut.Find("button").Click();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("Impreso: 34 mm"));
        Json(module.Invocations["printTicket"].Single().Arguments).ShouldContain("\"feedMm\":25");
        new ThermalPrintButton.PrintSettings().FeedOrDefault.ShouldBe(10);
        new ThermalPrintButton.PrintSettings { FeedMm = 99 }.FeedOrDefault.ShouldBe(10);
    }

    private static string Json(object? value) => System.Text.Json.JsonSerializer.Serialize(value,
        new System.Text.Json.JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

    [Fact] // Encabezado de la página de prueba
    public void Test_page_lines()
    {
        var lines = PrinterChip.TestLines("EQ08", new DateTimeOffset(2026, 12, 1, 7, 5, 0, TimeSpan.Zero), "192.168.1.14:5008", "1.2.1-thermal", new string('A', 64));
        lines.ShouldBe(["Atalaya EQ08 · prueba de impresora", "2026-12-01 07:05 UTC · 192.168.1.14:5008", "v1.2.1-thermal · huella AAAAAAAAAAAAAAAA…"]);
    }
}
