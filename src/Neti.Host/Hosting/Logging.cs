using System.Globalization;
using Neti.Abstractions.Hosting;
using Serilog;
using Serilog.Events;
using Serilog.Formatting.Json;

namespace Neti.Host.Hosting;

internal static class Logging {
    public static void UseNetiLogging(this WebApplicationBuilder builder) {
        var json = string.Equals(builder.Configuration["LOG_FORMAT"], "json", StringComparison.OrdinalIgnoreCase);
        builder.Services.AddSerilog(config => {
            config
                .MinimumLevel.Information()
                .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
                .MinimumLevel.Override("Wolverine", LogEventLevel.Warning)
                .MinimumLevel.Override("JasperFx", LogEventLevel.Warning)
                .Enrich.FromLogContext();
            if (json) {
                config.WriteTo.Console(new JsonFormatter(renderMessage: true), syncRoot: ConsoleOutput.SyncRoot);
            } else {
                config.WriteTo.Console(formatProvider: CultureInfo.InvariantCulture, syncRoot: ConsoleOutput.SyncRoot);
            }
        });
    }
}
