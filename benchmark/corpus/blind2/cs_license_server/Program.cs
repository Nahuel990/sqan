using LicenseServer.Services;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton(_ => new LicenseSigner(Environment.GetEnvironmentVariable("LICENSE_KEY_PEM")));
var app = builder.Build();

app.MapPost("/licenses", (LicenseRequest req, LicenseSigner signer) =>
    Results.Text(signer.SignLicense(new { req.Customer, req.Seats, Expires = DateTime.UtcNow.AddYears(1) })));

app.Run();

record LicenseRequest(string Customer, int Seats);
