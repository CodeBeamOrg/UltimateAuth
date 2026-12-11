using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CodeBeam.UltimateAuth.Sample.BlazorServer.EFCore.Migrations;

/// <inheritdoc />
public partial class _20261207201150_006_SoftDeleteLifecycle : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<long>(
            name: "OwnerSecurityVersion",
            table: "UAuth_SessionRoots",
            type: "INTEGER",
            nullable: false,
            defaultValue: 0L);

        migrationBuilder.AddColumn<long>(
            name: "OwnerSecurityVersion",
            table: "UAuth_RefreshTokens",
            type: "INTEGER",
            nullable: false,
            defaultValue: 0L);

        migrationBuilder.CreateIndex(
            name: "UX_UAuth_UserIdentifiers_ActivePrimary",
            table: "UAuth_UserIdentifiers",
            columns: new[] { "Tenant", "UserKey", "Type" },
            unique: true,
            filter: "\"IsPrimary\" = TRUE AND \"DeletedAt\" IS NULL");

        migrationBuilder.CreateIndex(
            name: "UX_UAuth_PasswordCredentials_NonDeleted",
            table: "UAuth_PasswordCredentials",
            columns: new[] { "Tenant", "UserKey" },
            unique: true,
            filter: "\"DeletedAt\" IS NULL");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "UX_UAuth_UserIdentifiers_ActivePrimary",
            table: "UAuth_UserIdentifiers");

        migrationBuilder.DropIndex(
            name: "UX_UAuth_PasswordCredentials_NonDeleted",
            table: "UAuth_PasswordCredentials");

        migrationBuilder.DropColumn(
            name: "OwnerSecurityVersion",
            table: "UAuth_SessionRoots");

        migrationBuilder.DropColumn(
            name: "OwnerSecurityVersion",
            table: "UAuth_RefreshTokens");
    }
}
