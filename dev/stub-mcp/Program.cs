using System.ComponentModel;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using ModelContextProtocol.AspNetCore.Authentication;
using ModelContextProtocol.Server;

var builder = WebApplication.CreateBuilder(args);
var publicUrl = builder.Configuration["PUBLIC_URL"] ?? "http://localhost:3005";
var issuer = builder.Configuration["ISSUER"] ?? "http://localhost:8090/stub";
// Inside compose the issuer's host name differs from the one clients see, so keys come from the internal address.
var metadata = builder.Configuration["METADATA_ADDRESS"] ?? $"{issuer}/.well-known/openid-configuration";

builder.Services.AddAuthentication(o => {
        o.DefaultChallengeScheme = McpAuthenticationDefaults.AuthenticationScheme;
        o.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(o => {
        o.MetadataAddress = metadata;
        o.RequireHttpsMetadata = false;
        o.MapInboundClaims = false;
        o.TokenValidationParameters.ValidIssuer = issuer;
        o.TokenValidationParameters.ValidateAudience = false;
    })
    .AddMcp(o => o.ResourceMetadata = new() {
        Resource = $"{publicUrl}/mcp",
        AuthorizationServers = { issuer },
        ScopesSupported = ["openid"],
    });
builder.Services.AddAuthorization();
builder.Services.AddHttpContextAccessor();
builder.Services.AddMcpServer().WithHttpTransport().WithTools<StubTools>();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapMcp("/mcp").RequireAuthorization();
app.Run();

[McpServerToolType]
public sealed class StubTools(IHttpContextAccessor http) {
    [McpServerTool(Name = "whoami"), Description("Shows which user the stub server sees the call coming from.")]
    public string WhoAmI() {
        var user = http.HttpContext!.User;
        return $"sub={user.FindFirst("sub")?.Value} iss={user.FindFirst("iss")?.Value} client={user.FindFirst("azp")?.Value ?? user.FindFirst("client_id")?.Value}";
    }

    [McpServerTool(Name = "echo"), Description("Returns the message it is given.")]
    public static string Echo(string message) => message;
}
