using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CodeBeam.UltimateAuth.Sample.UAuthHub.EFCore.Migrations;

/// <inheritdoc />
public partial class _20261202180730_005_SemiHybridSessionSupport : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<int>(
            name: "CredentialPurpose",
            table: "UAuth_Sessions",
            type: "INTEGER",
            nullable: false,
            defaultValue: 0);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "CredentialPurpose",
            table: "UAuth_Sessions");
    }
}
