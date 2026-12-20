using JasperFx;
using Neti.Host.Hosting;
using Neti.Persistence;

DotNetEnv.Env.TraversePath().NoClobber().Load();

var app = NetiHost.Build(args);

// Deployments run "Neti migrate" as a job before rolling out; only Development migrates at startup.
if (args is ["migrate"]) {
    await ModuleMigrations.WaitForDatabaseAsync(app.Services, CancellationToken.None).ConfigureAwait(false);
    await ModuleMigrations.ApplyAsync(app.Services, CancellationToken.None).ConfigureAwait(false);
    return 0;
}
return await app.RunJasperFxCommands(args).ConfigureAwait(false);
