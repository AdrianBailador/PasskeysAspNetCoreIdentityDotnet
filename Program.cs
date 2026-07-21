using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using PasskeysAspNetCoreIdentityDotnet.Data;
using PasskeysAspNetCoreIdentityDotnet.Models;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("DefaultConnection")
        ?? "Data Source=passkeys.db"));

builder.Services
    .AddIdentity<ApplicationUser, IdentityRole>(options =>
    {
        options.SignIn.RequireConfirmedAccount = false;
        // Relaxed for local demo purposes only - keep the real defaults in production.
        options.Password.RequireNonAlphanumeric = false;
        options.Password.RequiredLength = 8;

        // Identity's EF Core schema is versioned; passkey support (the
        // AspNetUserPasskeys table) is only mapped from schema version 3.0 onwards.
        // Without this, UserManager.AddOrUpdatePasskeyAsync throws at runtime because
        // the model silently ignores the passkey entity (Stores.SchemaVersion
        // defaults to 0.0 for backwards compatibility with pre-passkey databases).
        options.Stores.SchemaVersion = IdentitySchemaVersions.Version3;
    })
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders();

// Drives the WebAuthn ceremony. See the blog post for why ServerDomain should be
// set explicitly in production instead of relying on Host-header inference.
builder.Services.Configure<IdentityPasskeyOptions>(options =>
{
    options.ServerDomain = builder.Configuration["Passkeys:ServerDomain"];
    options.AuthenticatorTimeout = TimeSpan.FromMinutes(3);
    options.ChallengeSize = 64;
    options.UserVerificationRequirement = "required";
    options.ResidentKeyRequirement = "preferred";
});

builder.Services.AddAuthorization();

builder.Services.ConfigureApplicationCookie(options =>
{
    // JSON endpoints, not a login page redirect - return status codes instead of a 302.
    options.Events.OnRedirectToLogin = context =>
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Task.CompletedTask;
    };
    options.Events.OnRedirectToAccessDenied = context =>
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    };
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    db.Database.Migrate();
}

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

// ----- Password-based accounts -----
// Password sign-up/sign-in stay in the picture for the "add a passkey to an
// existing account" scenario, and as a fallback if a user loses their authenticator.

app.MapPost("/account/register", async (
    [FromBody] RegisterRequest request,
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager) =>
{
    var user = new ApplicationUser { UserName = request.Username, Email = request.Username };
    var result = await userManager.CreateAsync(user, request.Password);
    if (!result.Succeeded)
        return Results.BadRequest(result.Errors);

    await signInManager.SignInAsync(user, isPersistent: false);
    return Results.Ok();
});

app.MapPost("/account/login", async (
    [FromBody] LoginRequest request,
    SignInManager<ApplicationUser> signInManager) =>
{
    var result = await signInManager.PasswordSignInAsync(
        request.Username, request.Password, isPersistent: false, lockoutOnFailure: false);
    return result.Succeeded ? Results.Ok() : Results.Unauthorized();
});

app.MapPost("/account/logout", async (SignInManager<ApplicationUser> signInManager) =>
{
    await signInManager.SignOutAsync();
    return Results.Ok();
});

// Passwordless account creation: only a username, no password at all. We sign the
// user in right away so the passkey-options endpoint below has a principal to
// attach the new credential to - there's no password to fall back on otherwise.
app.MapPost("/account/register-passwordless", async (
    [FromBody] RegisterPasswordlessRequest request,
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager) =>
{
    var user = new ApplicationUser { UserName = request.Username, Email = request.Username };
    var result = await userManager.CreateAsync(user);
    if (!result.Succeeded)
        return Results.BadRequest(result.Errors);

    await signInManager.SignInAsync(user, isPersistent: false);
    return Results.Ok();
});

app.MapGet("/account/me", (HttpContext context) =>
{
    if (context.User.Identity?.IsAuthenticated != true)
        return Results.Unauthorized();

    return Results.Ok(new { username = context.User.Identity.Name });
}).RequireAuthorization();

// ----- Passkey registration (attestation) -----

app.MapPost("/account/passkey-options", async (
    HttpContext context,
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager) =>
{
    var user = await userManager.GetUserAsync(context.User);
    if (user is null)
        return Results.NotFound();

    var userId = await userManager.GetUserIdAsync(user);
    var userName = await userManager.GetUserNameAsync(user) ?? "User";

    var optionsJson = await signInManager.MakePasskeyCreationOptionsAsync(new PasskeyUserEntity
    {
        Id = userId,
        Name = userName,
        DisplayName = userName
    });

    return TypedResults.Content(optionsJson, contentType: "application/json");
}).RequireAuthorization();

app.MapPost("/account/passkey-register", async (
    HttpContext context,
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager,
    [FromBody] string credentialJson) =>
{
    var user = await userManager.GetUserAsync(context.User);
    if (user is null)
        return Results.NotFound();

    PasskeyAttestationResult attestationResult;
    try
    {
        attestationResult = await signInManager.PerformPasskeyAttestationAsync(credentialJson);
    }
    catch (InvalidOperationException ex)
    {
        // Thrown (not returned as a Failed result) when there's no matching ceremony
        // state cookie - e.g. passkey-options was never called, the cookie expired,
        // or this request didn't carry it. Treat it the same as any other failure
        // instead of letting it surface as an unhandled 500.
        return Results.BadRequest(ex.Message);
    }

    if (!attestationResult.Succeeded)
        return Results.BadRequest(attestationResult.Failure?.Message ?? "Attestation failed");

    var addResult = await userManager.AddOrUpdatePasskeyAsync(user, attestationResult.Passkey);
    return addResult.Succeeded ? Results.Ok() : Results.BadRequest("Failed to store passkey");
}).RequireAuthorization();

// ----- Passkey sign-in (assertion) -----

app.MapPost("/account/passkey-request-options", async (
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager,
    string? username) =>
{
    // A null user here is what makes username-less / conditional UI sign-in work -
    // the browser resolves which discoverable credential to use, not the server.
    var user = string.IsNullOrEmpty(username)
        ? null
        : await userManager.FindByNameAsync(username);

    var optionsJson = await signInManager.MakePasskeyRequestOptionsAsync(user);
    return TypedResults.Content(optionsJson, contentType: "application/json");
});

app.MapPost("/account/passkey-signin", async (
    SignInManager<ApplicationUser> signInManager,
    [FromBody] string credentialJson) =>
{
    try
    {
        var result = await signInManager.PasskeySignInAsync(credentialJson);
        return result.Succeeded ? Results.Ok() : Results.Unauthorized();
    }
    catch (InvalidOperationException)
    {
        // No matching ceremony state cookie - see the comment on /account/passkey-register.
        return Results.Unauthorized();
    }
});

app.Run();

record RegisterRequest(string Username, string Password);
record LoginRequest(string Username, string Password);
record RegisterPasswordlessRequest(string Username);
