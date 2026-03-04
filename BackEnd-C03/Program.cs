using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// Add console logging
builder.Logging.AddConsole();

// Configure API key value in appsettings.json)
var apiKey = builder.Configuration["ApiKey"];
builder.Services.AddSingleton(new ApiKeySettings { Key = apiKey });

// Register authentication/authorization
builder.Services.AddAuthentication("ApiKey")
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>("ApiKey", options => { });
builder.Services.AddAuthorization();

var app = builder.Build();

// Enable auth middlewares
app.UseAuthentication();
app.UseAuthorization();

var logger = app.Logger;

// In-memory user store
var users = new List<User>();
var nextId = 1;

// GET /users - list all users
app.MapGet("/users", () =>
{
    logger.LogInformation("Retrieving all users (count={Count})", users.Count);
    return Results.Ok(users);
}).RequireAuthorization();

// GET /users/{id} - get user by id
app.MapGet("/users/{id:int}", (int id) =>
{
    var user = users.FirstOrDefault(u => u.Id == id);
    if (user is null)
    {
        logger.LogInformation("User {Id} not found", id);
        return Results.NotFound();
    }
    logger.LogInformation("Retrieved user {Id}", id);
    return Results.Ok(user);
}).RequireAuthorization();

// POST /users - create a new user
app.MapPost("/users", (UserCreateDto dto) =>
{
    var user = new User(nextId++, dto.Name, dto.Email);
    users.Add(user);
    logger.LogInformation("Created user {Id}", user.Id);
    return Results.Created($"/users/{user.Id}", user);
}).RequireAuthorization();

// PUT /users/{id} - update an existing user
app.MapPut("/users/{id:int}", (int id, UserUpdateDto dto) =>
{
    var index = users.FindIndex(u => u.Id == id);
    if (index == -1)
    {
        logger.LogInformation("Attempted update for missing user {Id}", id);
        return Results.NotFound();
    }

    var updated = users[index] with { Name = dto.Name, Email = dto.Email };
    users[index] = updated;
    logger.LogInformation("Updated user {Id}", id);
    return Results.NoContent();
}).RequireAuthorization();

// DELETE /users/{id} - remove a user
app.MapDelete("/users/{id:int}", (int id) =>
{
    var index = users.FindIndex(u => u.Id == id);
    if (index == -1)
    {
        logger.LogInformation("Attempted delete for missing user {Id}", id);
        return Results.NotFound();
    }
    users.RemoveAt(index);
    logger.LogInformation("Deleted user {Id}", id);
    return Results.NoContent();
}).RequireAuthorization();

app.Run();

// Simple records for user data
record User(int Id, string Name, string Email);
record UserCreateDto(string Name, string Email);
record UserUpdateDto(string Name, string Email);

// Simple API key settings
class ApiKeySettings
{
    public string Key { get; set; } = string.Empty;
}

// Custom authentication handler that validates X-API-KEY header
class ApiKeyAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly ApiKeySettings _settings;

    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        ISystemClock clock,
        ApiKeySettings settings)
        : base(options, logger, encoder, clock)
    {
        _settings = settings;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-API-KEY", out var headerValues))
        {
            Logger.LogWarning("Missing API key in request");
            return Task.FromResult(AuthenticateResult.Fail("Missing API Key"));
        }

        var providedKey = headerValues.FirstOrDefault();
        if (providedKey is null)
        {
            Logger.LogWarning("Empty API key header");
            return Task.FromResult(AuthenticateResult.Fail("Invalid API Key"));
        }

        if (providedKey == _settings.Key)
        {
            var claims = new[] { new Claim(ClaimTypes.NameIdentifier, "api-key-user") };
            var identity = new ClaimsIdentity(claims, Scheme.Name);
            var principal = new ClaimsPrincipal(identity);
            var ticket = new AuthenticationTicket(principal, Scheme.Name);
            return Task.FromResult(AuthenticateResult.Success(ticket));
        }

        Logger.LogWarning("Invalid API key provided");
        return Task.FromResult(AuthenticateResult.Fail("Invalid API Key"));
    }
}

