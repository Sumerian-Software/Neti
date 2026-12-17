using Neti.Modules.Access.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Auth;

/// <summary>The Access module's answers about owners, setup, people and permissions, asked for by message.</summary>
public sealed class AccessQueries(IWolverineRuntime runtime) {
    private Wolverine.Runtime.MessageBus Bus => new(runtime);

    /// <summary>Whether Neti has an owner yet.</summary>
    public async ValueTask<bool> HasOwnerAsync(CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<OwnershipState>(new GetOwnershipState(), cancellationToken).ConfigureAwait(false)).HasOwner;

    /// <summary>Checks a setup code without using it up.</summary>
    public async ValueTask<(SetupCodeCheck Result, int AttemptsLeft)> CheckSetupCodeAsync(string code, CancellationToken cancellationToken) {
        var result = await Bus.InvokeAsync<SetupCodeResult>(new CheckSetupCode(code), cancellationToken).ConfigureAwait(false);
        return (result.Result, result.AttemptsLeft);
    }

    /// <summary>What a person may do in Neti.</summary>
    public async ValueTask<PersonPermissions> ForAsync(string subject, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<PersonPermissions>(new GetPermissions(subject), cancellationToken).ConfigureAwait(false);

    /// <summary>Everyone who has signed in.</summary>
    public async ValueTask<IReadOnlyList<PersonInfo>> ListPeopleAsync(CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<People>(new ListPeople(), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>Who counts as an owner.</summary>
    public async ValueTask<OwnerRules> OwnersAsync(CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<OwnerRules>(new GetOwnerRules(), cancellationToken).ConfigureAwait(false);
}
