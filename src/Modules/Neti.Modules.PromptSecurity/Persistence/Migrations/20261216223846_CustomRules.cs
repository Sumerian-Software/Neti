using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.PromptSecurity.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216223846_CustomRules : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "rule_name",
            schema: "prompt_security",
            table: "detections",
            type: "character varying(60)",
            maxLength: 60,
            nullable: true);

        migrationBuilder.CreateTable(
            name: "custom_rules",
            schema: "prompt_security",
            columns: table => new
            {
                id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                name = table.Column<string>(type: "character varying(60)", maxLength: 60, nullable: false),
                description = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                kind = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                pattern = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: false),
                check_arguments = table.Column<bool>(type: "boolean", nullable: false),
                check_results = table.Column<bool>(type: "boolean", nullable: false),
                check_descriptions = table.Column<bool>(type: "boolean", nullable: false),
                enabled = table.Column<bool>(type: "boolean", nullable: false),
                severity = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                action = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                secret = table.Column<bool>(type: "boolean", nullable: false),
                created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                created_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                xmin = table.Column<uint>(type: "xid", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_custom_rules", x => x.id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_custom_rules_name",
            schema: "prompt_security",
            table: "custom_rules",
            column: "name",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "custom_rules",
            schema: "prompt_security");

        migrationBuilder.DropColumn(
            name: "rule_name",
            schema: "prompt_security",
            table: "detections");
    }
}
