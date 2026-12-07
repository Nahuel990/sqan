using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
var jwt = builder.Configuration.GetSection("Jwt");

var rsa = RSA.Create();
rsa.ImportFromPem(File.ReadAllText(jwt["PublicKeyPath"]!));

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = jwt["Issuer"],
            ValidAudience = jwt["Audience"],
            IssuerSigningKey = new RsaSecurityKey(rsa),
            ValidAlgorithms = new[] { jwt["Algorithm"]! },
        };
    });
builder.Services.AddAuthorization();
builder.Services.AddSingleton<Inventory.Services.WebhookSigner>();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/items", () => Results.Ok(Array.Empty<string>())).RequireAuthorization();
app.Run();
