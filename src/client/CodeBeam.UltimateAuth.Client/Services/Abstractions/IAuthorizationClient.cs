using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Client.Services;

/// <summary>
/// Provides authorization and role management operations for the current application.
/// </summary>
/// <remarks>
/// <para>
/// This client is responsible for evaluating permissions, managing roles,
/// and assigning authorization policies to users.
/// </para>
///
/// <para>
/// Key capabilities:
/// <list type="bullet">
/// <item><description>Permission checks via <see cref="CheckAsync"/></description></item>
/// <item><description>User role management (assign/remove roles)</description></item>
/// <item><description>Role lifecycle management (create, rename, delete)</description></item>
/// <item><description>Permission assignment to roles</description></item>
/// </list>
/// </para>
///
/// <para>
/// Important:
/// <list type="bullet">
/// <item><description>Authorization decisions are evaluated on the server and may depend on current session context.</description></item>
/// <item><description>Role changes may not take effect immediately for active sessions depending on caching strategy.</description></item>
/// <item><description>Multi-tenant isolation is enforced; all operations are scoped to the current tenant.</description></item>
/// </list>
/// </para>
/// </remarks>
public interface IAuthorizationClient
{
    /// <summary>
    /// Evaluates whether the current authenticated user is authorized to perform a specific action.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Performs an on-demand, server-side authorization evaluation using the current authentication context and applicable policies.
    /// </para>
    /// <para>
    /// A successful request returns an <see cref="AuthorizationResult"/> even when authorization is denied or reauthentication is required.
    /// The authorization decision is separate from the API request result.
    /// </para>
    /// <para>
    /// This method does not execute the requested operation or grant authorization for subsequent requests.
    /// Protected operations must independently enforce authorization when executed.
    /// </para>
    /// </remarks>
    /// <param name="request">The authorization requirements and target context to evaluate.</param>
    /// <returns>The server's authorization decision or details of a failed check.</returns>
    Task<UAuthResult<AuthorizationResult>> CheckAsync(AuthorizationCheckRequest request);

    /// <summary>
    /// Retrieves roles assigned to the current user.
    /// </summary>
    /// <remarks>
    /// Results may be paginated. Use <paramref name="request"/> to control paging behavior.
    /// </remarks>
    /// <param name="request">Optional paging settings for the role assignments.</param>
    /// <returns>The current user's role assignments and paging information.</returns>
    Task<UAuthResult<UserRolesGetResult>> GetMyRolesAsync(PageRequest? request = null);

    /// <summary>
    /// Retrieves the current user's role-derived permissions.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Returns normalized permissions assigned through the user's roles.
    /// Wildcard permissions are preserved without expansion.
    /// </para>
    /// <para>
    /// This method does not evaluate authorization policies.
    /// Use <see cref="CheckAsync"/> to evaluate access to a specific action.
    /// </para>
    /// </remarks>
    /// <returns>The effective permissions returned for the current user.</returns>
    Task<UAuthResult<UserPermissionsResult>> GetMyPermissionsAsync();

    /// <summary>
    /// Retrieves roles assigned to a specific user.
    /// </summary>
    /// <remarks>
    /// Requires appropriate administrative permissions.
    /// </remarks>
    /// <param name="userKey">The key of the user whose assignments to retrieve.</param>
    /// <param name="request">Optional paging settings for the role assignments.</param>
    /// <returns>The specified user's role assignments and paging information.</returns>
    Task<UAuthResult<UserRolesGetResult>> GetUserRolesAsync(UserKey userKey, PageRequest? request = null);

    /// <summary>
    /// Assigns a role to a user.
    /// </summary>
    /// <remarks>
    /// The role must exist and the caller must have sufficient privileges.
    /// </remarks>
    /// <param name="request">The user and role to associate.</param>
    /// <returns>The outcome of assigning the role.</returns>
    Task<UAuthResult> AssignRoleToUserAsync(AssignRoleRequest request);

    /// <summary>
    /// Removes a role from a user.
    /// </summary>
    /// <param name="request">The user and role association to remove.</param>
    /// <returns>The outcome of removing the role assignment.</returns>
    Task<UAuthResult> RemoveRoleFromUserAsync(RemoveRoleRequest request);


    /// <summary>
    /// Creates a new role.
    /// </summary>
    /// <remarks>
    /// Role names must be unique (case-insensitive) within a tenant.
    /// </remarks>
    /// <param name="request">The new role's name and configuration.</param>
    /// <returns>The creation outcome and the role information on success.</returns>
    Task<UAuthResult<RoleInfo>> CreateRoleAsync(CreateRoleRequest request);

    /// <summary>
    /// Queries roles with filtering and pagination.
    /// </summary>
    /// <param name="request">The filter and paging options for the role query.</param>
    /// <returns>A page of roles matching the query on success.</returns>
    Task<UAuthResult<PagedResult<RoleInfo>>> QueryRolesAsync(RoleQuery request);

    /// <summary>
    /// Renames an existing role.
    /// </summary>
    /// <remarks>
    /// May fail if the target name already exists.
    /// </remarks>
    /// <param name="request">The role to rename and the requested name.</param>
    /// <returns>The outcome of renaming the role.</returns>
    Task<UAuthResult> RenameRoleAsync(RenameRoleRequest request);

    /// <summary>
    /// Sets the permissions associated with a role.
    /// </summary>
    /// <remarks>
    /// This operation replaces existing permissions.
    /// </remarks>
    /// <param name="request">The role and the replacement set of permissions.</param>
    /// <returns>The outcome of replacing the role's permissions.</returns>
    Task<UAuthResult> SetRolePermissionsAsync(SetRolePermissionsRequest request);

    /// <summary>
    /// Deletes a role.
    /// </summary>
    /// <remarks>
    /// Deleting a role removes it from all users.
    /// </remarks>
    /// <param name="request">The role to delete.</param>
    /// <returns>The deletion outcome, including the removed assignment count on success.</returns>
    Task<UAuthResult<RoleDeleteResult>> DeleteRoleAsync(DeleteRoleRequest request);

    /// <summary>
    /// Restores a previously deleted role.
    /// </summary>
    /// <param name="roleId">The identifier of the role to restore.</param>
    /// <returns>A task that represents the asynchronous operation. The result contains the outcome of the restore operation.</returns>
    Task<UAuthResult> RestoreRoleAsync(RoleId roleId);

    /// <summary>
    /// Permanently removes a role and its associated data.
    /// </summary>
    /// <param name="roleId">The identifier of the role to remove.</param>
    /// <returns>A task that represents the asynchronous operation. The task result contains the outcome of the purge operation.</returns>
    Task<UAuthResult> PurgeRoleAsync(RoleId roleId);
}
