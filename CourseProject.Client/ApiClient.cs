using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace CourseProject.Client;

/// <summary>
/// Запросы к серверу. Шифрование здесь не выполняется: на сервер уходят уже готовые байты.
/// </summary>
public class ApiClient
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly HttpClient _http = new()
    {
        BaseAddress = new Uri("http://localhost:5000"),
        Timeout = TimeSpan.FromMinutes(2),
    };

    public void SetToken(string token)
    {
        _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
    }

    public async Task Register(string login, string password)
    {
        using HttpResponseMessage response = await _http.PostAsJsonAsync(
            "/api/register",
            new { login, password },
            JsonOptions);
        await EnsureSuccess(response);
    }

    public async Task<string> Login(string login, string password)
    {
        using HttpResponseMessage response = await _http.PostAsJsonAsync(
            "/api/login",
            new { login, password },
            JsonOptions);
        await EnsureSuccess(response);
        LoginResponse? body = await response.Content.ReadFromJsonAsync<LoginResponse>(JsonOptions);
        if (body is null || string.IsNullOrWhiteSpace(body.Token))
            throw new InvalidOperationException("Сервер не вернул токен.");
        SetToken(body.Token);
        return body.Token;
    }

    public async Task<List<RemoteFile>> ListFiles()
    {
        using HttpResponseMessage response = await _http.GetAsync("/api/files");
        await EnsureSuccess(response);
        return await response.Content.ReadFromJsonAsync<List<RemoteFile>>(JsonOptions) ?? [];
    }

    public async Task Upload(string fileName, byte[] data)
    {
        using HttpResponseMessage response = await _http.PostAsJsonAsync(
            "/api/files",
            new { fileName, dataBase64 = Convert.ToBase64String(data) },
            JsonOptions);
        await EnsureSuccess(response);
    }

    public async Task<byte[]> Download(string fileName)
    {
        using HttpResponseMessage response = await _http.GetAsync("/api/files/" + Uri.EscapeDataString(fileName));
        await EnsureSuccess(response);
        DownloadResponse? body = await response.Content.ReadFromJsonAsync<DownloadResponse>(JsonOptions);
        if (body is null)
            throw new InvalidOperationException("Сервер вернул пустой ответ.");
        return Convert.FromBase64String(body.DataBase64);
    }

    public async Task Delete(string fileName)
    {
        using HttpResponseMessage response = await _http.DeleteAsync("/api/files/" + Uri.EscapeDataString(fileName));
        await EnsureSuccess(response);
    }

    private static async Task EnsureSuccess(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode)
            return;

        string text = (await response.Content.ReadAsStringAsync()).Trim();
        if (text.Length >= 2 && text.StartsWith('"') && text.EndsWith('"'))
            text = text[1..^1];
        throw new InvalidOperationException($"Сервер вернул {(int)response.StatusCode}: {text}");
    }

    private sealed record LoginResponse(string Token);
    private sealed record DownloadResponse(string FileName, string DataBase64);
}

public record RemoteFile(string FileName, string AbsolutePath, long SizeBytes);
