using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261218121700_StandingExpiresColumn : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.RenameColumn(
            name: "ExpiresAt",
            schema: "approvals",
            table: "standing",
            newName: "expires_at");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.RenameColumn(
            name: "expires_at",
            schema: "approvals",
            table: "standing",
            newName: "ExpiresAt");
    }
}
