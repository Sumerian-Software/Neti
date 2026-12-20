using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Connections.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261219041420_RefreshLease : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "refreshing_until",
            schema: "connections",
            table: "user_tokens",
            type: "timestamp with time zone",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "refreshing_until",
            schema: "connections",
            table: "user_tokens");
    }
}
