namespace Neti.Modules.Auth.Pages;

/// <summary>One row of what a provider sent about an account; a group's display name, when known, shows beside its ID.</summary>
public sealed record ClaimRow(string Type, string Value, string? GroupName = null);

/// <summary>A provider that's already set up, offered on the setup wizard's provider step.</summary>
public sealed record ProviderChoice(string Name, string DisplayName, string Note);

/// <summary>A group or role from the test sign-in that sign-in can be limited to.</summary>
public sealed record GroupChoice(string Id, string? Name, bool IsRole, bool Ticked);
