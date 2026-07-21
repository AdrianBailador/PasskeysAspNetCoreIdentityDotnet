using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using PasskeysAspNetCoreIdentityDotnet.Models;

namespace PasskeysAspNetCoreIdentityDotnet.Data;

// The convenience IdentityDbContext<TUser> base doesn't include the new passkey
// entity type in .NET 10 - only the fully-generic overload with TUserPasskey does,
// which is what actually adds the AspNetUserPasskeys table via UserPasskeys.
public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
    : IdentityDbContext<
        ApplicationUser,
        IdentityRole,
        string,
        IdentityUserClaim<string>,
        IdentityUserRole<string>,
        IdentityUserLogin<string>,
        IdentityRoleClaim<string>,
        IdentityUserToken<string>,
        IdentityUserPasskey<string>>(options)
{
}
