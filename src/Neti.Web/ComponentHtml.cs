using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Neti.Web;

/// <summary>Renders a component to an HTML string outside a request, for message bodies such as email.</summary>
public static class ComponentHtml {
    public static async Task<string> RenderAsync<TComponent>(IServiceProvider services, IReadOnlyDictionary<string, object?> parameters)
        where TComponent : IComponent {
        var scope = services.CreateAsyncScope();
        await using (scope.ConfigureAwait(false)) {
            var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
            await using (renderer.ConfigureAwait(false)) {
                return await renderer.Dispatcher.InvokeAsync(async () =>
                    (await renderer.RenderComponentAsync<TComponent>(ParameterView.FromDictionary(parameters.ToDictionary())).ConfigureAwait(false))
                        .ToHtmlString()).ConfigureAwait(false);
            }
        }
    }
}
