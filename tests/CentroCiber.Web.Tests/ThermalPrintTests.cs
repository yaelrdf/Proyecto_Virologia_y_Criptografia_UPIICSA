using Bunit;
using CentroCiber.Web.Components.Shared;

namespace CentroCiber.Web.Tests;

/// <summary>Botón auxiliar de impresión térmica (YHK por Web Bluetooth) en la Bandeja.</summary>
public sealed class ThermalPrintTests : BunitContext
{
    private BunitJSModuleInterop Module(bool supported)
    {
        var module = JSInterop.SetupModule(ThermalPrintButton.ModulePath);
        module.Setup<bool>("isSupported").SetResult(supported);
        module.Setup<string?>("connectedName").SetResult(null);
        module.Setup<ThermalPrintButton.PrintSettings?>("loadSettings").SetResult(null);
        module.Setup<string>("unsupportedReason").SetResult("Este navegador no tiene Web Bluetooth: usa Chrome o Edge.");
        return module;
    }

    private IRenderedComponent<ThermalPrintButton> RenderButton() => Render<ThermalPrintButton>(p => p
        .Add(x => x.Text, "hola EQ08")
        .Add(x => x.SourceNode, "EQ05")
        .Add(x => x.TargetNode, "EQ08")
        .Add(x => x.TimestampUtc, "2026-11-30T22:29:08Z")
        .Add(x => x.AlgorithmCode, "VIGENERE")
        .Add(x => x.AlgorithmName, "Vigenère")
        .Add(x => x.OperationName, "descifrar")
        .Add(x => x.FileName, "nota.txt"));

    [Fact] // El encabezado lleva remitente, destino, fecha y algoritmo (con operación y archivo)
    public void Header_has_team_timestamp_and_algorithm()
    {
        var lines = ThermalPrintButton.HeaderLines("EQ05", "EQ08", "2026-11-30T22:29:08Z", "VIGENERE", "Vigenère", "descifrar", "nota.txt");
        lines.ShouldBe(["EQ05 → EQ08 · 2026-11-30 22:29 UTC", "VIGENERE (Vigenère) · descifrar · nota.txt"]);
        ThermalPrintButton.HeaderLines("EQ01", "", "x", "HASHSHA", "HASHSHA", null, null).ShouldBe(["EQ01 · x", "HASHSHA"]);
    }

    [Fact] // Navegador con Web Bluetooth: botones Conectar e Imprimir (deshabilitado hasta conectar)
    public void Supported_browser_shows_connect_and_print()
    {
        Module(supported: true);
        var cut = RenderButton();
        cut.WaitForAssertion(() => cut.FindAll("button").Select(b => b.TextContent.Trim()).ShouldBe(["Conectar impresora", "Imprimir ticket"]));
        cut.FindAll("button")[1].HasAttribute("disabled").ShouldBeTrue();
    }

    [Fact] // Sin Web Bluetooth: solo una pista, sin botones
    public void Unsupported_browser_shows_hint()
    {
        Module(supported: false);
        var cut = RenderButton();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("usa Chrome o Edge"));
        cut.FindAll("button").ShouldBeEmpty();
    }

    [Fact] // Conectar e imprimir: el módulo recibe el encabezado y el texto
    public void Connect_then_print_sends_header_and_text()
    {
        var module = Module(supported: true);
        module.Setup<string>("connect", "YHK").SetResult("YHK-962D");
        var print = module.Setup<ThermalPrintButton.PrintResult>("printTicket", _ => true);
        print.SetResult(new ThermalPrintButton.PrintResult(4000, 9));
        var printed = 0;
        var cut = Render<ThermalPrintButton>(p => p
            .Add(x => x.Text, "hola EQ08")
            .Add(x => x.SourceNode, "EQ05")
            .Add(x => x.TimestampUtc, "2026-11-30T22:29:08Z")
            .Add(x => x.AlgorithmCode, "HMACSHA256")
            .Add(x => x.OnPrinted, () => printed++));
        cut.WaitForAssertion(() => cut.FindAll("button").Count.ShouldBe(2));
        cut.FindAll("button")[0].Click();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("Conectada: YHK-962D"));
        cut.FindAll("button")[1].Click();
        cut.WaitForAssertion(() => cut.Markup.ShouldContain("Impreso: 9 mm"));
        printed.ShouldBe(1);
        var json = System.Text.Json.JsonSerializer.Serialize(print.Invocations.Single().Arguments, new System.Text.Json.JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        json.ShouldContain("hola EQ08");
        json.ShouldContain("EQ05 · 2026-11-30 22:29 UTC");
        json.ShouldContain("HMACSHA256");
    }
}
