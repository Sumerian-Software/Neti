using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Access.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216232953_ToolOverrides : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "description_override",
            schema: "access",
            table: "tools",
            type: "character varying(4000)",
            maxLength: 4000,
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "destructive_hint",
            schema: "access",
            table: "tools",
            type: "boolean",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "read_only_hint",
            schema: "access",
            table: "tools",
            type: "boolean",
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "retired_at",
            schema: "access",
            table: "tools",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "retired_hint",
            schema: "access",
            table: "tools",
            type: "character varying(500)",
            maxLength: 500,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "title_override",
            schema: "access",
            table: "tools",
            type: "character varying(100)",
            maxLength: 100,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "description_override",
            schema: "access",
            table: "tools");

        migrationBuilder.DropColumn(
            name: "destructive_hint",
            schema: "access",
            table: "tools");

        migrationBuilder.DropColumn(
            name: "read_only_hint",
            schema: "access",
            table: "tools");

        migrationBuilder.DropColumn(
            name: "retired_at",
            schema: "access",
            table: "tools");

        migrationBuilder.DropColumn(
            name: "retired_hint",
            schema: "access",
            table: "tools");

        migrationBuilder.DropColumn(
            name: "title_override",
            schema: "access",
            table: "tools");
    }
}
