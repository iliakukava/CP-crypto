using CourseProject.Server;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://localhost:5000");

StorageService storage = new(builder.Environment.ContentRootPath);
WebApplication app = builder.Build();

app.MapPost("/api/register", async (RegisterRequest request) =>
{
    string? error = await storage.Register(request.Login, request.Password);
    return error is null ? Results.Ok() : Results.BadRequest(error);
});

app.MapPost("/api/login", async (LoginRequest request) =>
{
    string? token = await storage.Login(request.Login, request.Password);
    if (token is null)
        return Results.Json("Неверный логин или пароль.", statusCode: StatusCodes.Status401Unauthorized);
    return Results.Ok(new LoginResponse(token));
});

app.MapGet("/api/files", (HttpRequest request) =>
{
    string? login = CurrentLogin(request);
    if (login is null)
        return Results.Json("Нужна авторизация.", statusCode: StatusCodes.Status401Unauthorized);
    return Results.Ok(storage.ListFiles(login));
});

app.MapPost("/api/files", async (UploadRequest body, HttpRequest request) =>
{
    string? login = CurrentLogin(request);
    if (login is null)
        return Results.Json("Нужна авторизация.", statusCode: StatusCodes.Status401Unauthorized);

    byte[] data;
    try
    {
        data = Convert.FromBase64String(body.DataBase64 ?? "");
    }
    catch (FormatException)
    {
        return Results.BadRequest("Поле dataBase64 не является корректной строкой Base64.");
    }

    return await storage.SaveFileAsync(login, body.FileName, data) switch
    {
        SaveStatus.Saved => Results.Ok(),
        SaveStatus.AlreadyExists => Results.Conflict("Файл уже существует. Сначала удалите его."),
        _ => Results.BadRequest("Недопустимое имя файла."),
    };
});

app.MapGet("/api/files/{fileName}", async (string fileName, HttpRequest request) =>
{
    string? login = CurrentLogin(request);
    if (login is null)
        return Results.Json("Нужна авторизация.", statusCode: StatusCodes.Status401Unauthorized);

    if (!StorageService.IsSafeFileName(fileName))
        return Results.BadRequest("Недопустимое имя файла.");

    byte[]? data = await storage.ReadFileAsync(login, fileName);
    if (data is null)
        return Results.NotFound("Файл не найден.");
    return Results.Ok(new DownloadResponse(fileName, Convert.ToBase64String(data)));
});

app.MapDelete("/api/files/{fileName}", (string fileName, HttpRequest request) =>
{
    string? login = CurrentLogin(request);
    if (login is null)
        return Results.Json("Нужна авторизация.", statusCode: StatusCodes.Status401Unauthorized);

    if (!StorageService.IsSafeFileName(fileName))
        return Results.BadRequest("Недопустимое имя файла.");
    if (!storage.DeleteFile(login, fileName))
        return Results.NotFound("Файл не найден.");
    return Results.Ok();
});

app.Run();

string? CurrentLogin(HttpRequest request)
{
    string? header = request.Headers.Authorization.ToString();
    const string prefix = "Bearer ";
    if (!header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        return null;
    return storage.LoginByToken(header[prefix.Length..].Trim());
}

record RegisterRequest(string? Login, string? Password);
record LoginRequest(string? Login, string? Password);
record LoginResponse(string Token);
record UploadRequest(string? FileName, string? DataBase64);
record DownloadResponse(string FileName, string DataBase64);
