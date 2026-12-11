using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CodeBeam.UltimateAuth.IdentityLab.Migrations.LabDb;

/// <inheritdoc />
public partial class _20261211104115_SandboxLifecycle : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropForeignKey(
            name: "FK_LabActivityLogs_LabSandboxes_SandboxId",
            table: "LabActivityLogs");

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "DeletedAt",
            table: "LabSandboxes",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "PurgeStartedAt",
            table: "LabSandboxes",
            type: "timestamp with time zone",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "DeletedAt",
            table: "LabSandboxes");

        migrationBuilder.DropColumn(
            name: "PurgeStartedAt",
            table: "LabSandboxes");

        migrationBuilder.AddForeignKey(
            name: "FK_LabActivityLogs_LabSandboxes_SandboxId",
            table: "LabActivityLogs",
            column: "SandboxId",
            principalTable: "LabSandboxes",
            principalColumn: "Id",
            onDelete: ReferentialAction.Cascade);
    }
}
