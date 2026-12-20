using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217185920_RequesterReason : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "notified_at",
            schema: "approvals",
            table: "requests",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "requester_reason",
            schema: "approvals",
            table: "requests",
            type: "character varying(500)",
            maxLength: 500,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "notified_at",
            schema: "approvals",
            table: "requests");

        migrationBuilder.DropColumn(
            name: "requester_reason",
            schema: "approvals",
            table: "requests");
    }
}
