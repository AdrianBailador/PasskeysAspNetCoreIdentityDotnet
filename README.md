# Passkeys with ASP.NET Core Identity

Companion sample for the blog post [Passkeys in ASP.NET Core 10: Passwordless
Authentication with Identity](https://adrianbailador.github.io/blog/65-passkeys-aspnetcore-identity/).

A minimal API project showing the three passkey scenarios ASP.NET Core Identity
supports natively in .NET 10, with no third-party WebAuthn package:

- Adding a passkey to an existing password-based account
- Passwordless account creation (passkey only, no password)
- Passwordless sign-in, including conditional UI (autofill) on the login page

## Requirements

- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- A browser with WebAuthn Level 3 support (Chrome, Edge, Safari — recent versions)
- HTTPS or `localhost` — the WebAuthn ceremony refuses to run over plain HTTP on a
  remote host

## Running it

```bash
dotnet dev-certs https --trust   # once, if you haven't already
dotnet run
```

The app applies EF Core migrations automatically on startup in `Development`
(see `Program.cs`), creating a local SQLite database (`passkeys.db`) with the
standard Identity tables plus `AspNetUserPasskeys`.

Open the printed `https://localhost:...` URL and try:

- `/register.html` — create an account with a password, then add a passkey to it,
  or create a passwordless account directly
- `/login.html` — sign in with a password or with a passkey (including the
  autofill suggestion via conditional UI)

## Project layout

```
Program.cs                  minimal API endpoints + Identity/passkey configuration
Models/ApplicationUser.cs   IdentityUser subclass
Data/ApplicationDbContext.cs IdentityDbContext<ApplicationUser>
wwwroot/                    static pages + passkeys.js (navigator.credentials ceremony)
```

## Notes

- `Passkeys:ServerDomain` is left `null` in `appsettings.json` for local dev, so
  Identity infers the Relying Party ID from the request's `Host` header. Set it
  explicitly before deploying anywhere real — see the blog post for why.
- There's no attestation statement validation configured (`VerifyAttestationStatement`
  is left at its default), matching the "no enterprise allowlist" scope described
  in the post. Add it if you need to restrict which authenticators are accepted.
- Account recovery isn't implemented here — the passwordless flow has no fallback
  if a user loses their device. Not a gap for a demo, but budget for it in a real app.
