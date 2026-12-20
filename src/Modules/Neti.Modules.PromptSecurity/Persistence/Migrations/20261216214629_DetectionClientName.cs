using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.PromptSecurity.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216214629_DetectionClientName : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "client_name",
            schema: "prompt_security",
            table: "detections",
            type: "character varying(256)",
            maxLength: 256,
            nullable: true);

        migrationBuilder.CreateIndex(
            name: "IX_detections_server_id_at",
            schema: "prompt_security",
            table: "detections",
            columns: new[] { "server_id", "at" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_detections_server_id_at",
            schema: "prompt_security",
            table: "detections");

        migrationBuilder.DropColumn(
            name: "client_name",
            schema: "prompt_security",
            table: "detections");
    }
}
