using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;

namespace CourseProject.Server;

/// <summary>
/// Пользователи в ServerData/users.json, файлы в ServerData/Files/логин.
/// Сервер хранит уже зашифрованные байты и не знает алгоритм.
/// </summary>
public class StorageService
{
    public const int PasswordIterations = 100_000;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly string[] ReservedNames = ["CON", "PRN", "AUX", "NUL"];

    private readonly string _usersPath;
    private readonly string _filesRoot;
    private readonly SemaphoreSlim _usersLock = new(1, 1);
    private readonly ConcurrentDictionary<string, string> _tokens = new();

    public StorageService(string contentRoot)
    {
        string dataRoot = Path.Combine(contentRoot, "ServerData");
        _usersPath = Path.Combine(dataRoot, "users.json");
        _filesRoot = Path.Combine(dataRoot, "Files");
        Directory.CreateDirectory(_filesRoot);
    }

    public async Task<string?> Register(string? login, string? password)
    {
        if (!IsSafeLogin(login))
            return "Логин: 3–32 символа, только буквы, цифры и _.";
        if (string.IsNullOrEmpty(password))
            return "Пароль не может быть пустым.";

        await _usersLock.WaitAsync();
        try
        {
            List<UserRecord> users = await LoadUsers();
            if (users.Any(user => string.Equals(user.Login, login, StringComparison.OrdinalIgnoreCase)))
                return "Логин уже занят.";

            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] hash = HashPassword(password, salt);
            users.Add(new UserRecord(login!, Convert.ToHexString(salt), Convert.ToHexString(hash)));
            await SaveUsers(users);
            Directory.CreateDirectory(UserDirectory(login!));
            return null;
        }
        finally
        {
            _usersLock.Release();
        }
    }

    public async Task<string?> Login(string? login, string? password)
    {
        if (string.IsNullOrEmpty(login) || string.IsNullOrEmpty(password))
            return null;

        UserRecord? user;
        await _usersLock.WaitAsync();
        try
        {
            user = (await LoadUsers()).FirstOrDefault(
                item => string.Equals(item.Login, login, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            _usersLock.Release();
        }

        if (user is null)
            return null;

        byte[] actual = HashPassword(password, Convert.FromHexString(user.SaltHex));
        byte[] expected = Convert.FromHexString(user.HashHex);
        if (!CryptographicOperations.FixedTimeEquals(actual, expected))
            return null;

        string token = Guid.NewGuid().ToString("N");
        _tokens[token] = user.Login;
        return token;
    }

    public string? LoginByToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
            return null;
        return _tokens.TryGetValue(token, out string? login) ? login : null;
    }

    public IReadOnlyList<StoredFileInfo> ListFiles(string login)
    {
        string directory = UserDirectory(login);
        if (!Directory.Exists(directory))
            return [];

        return Directory.GetFiles(directory)
            .Select(path => new StoredFileInfo(
                Path.GetFileName(path),
                Path.GetFullPath(path),
                new FileInfo(path).Length))
            .OrderBy(file => file.FileName, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public async Task<SaveStatus> SaveFileAsync(string login, string? fileName, byte[] data)
    {
        string? path = FilePath(login, fileName);
        if (path is null)
            return SaveStatus.BadName;
        if (File.Exists(path))
            return SaveStatus.AlreadyExists;

        await File.WriteAllBytesAsync(path, data);
        return SaveStatus.Saved;
    }

    public async Task<byte[]?> ReadFileAsync(string login, string? fileName)
    {
        string? path = FilePath(login, fileName);
        if (path is null || !File.Exists(path))
            return null;
        return await File.ReadAllBytesAsync(path);
    }

    public bool DeleteFile(string login, string? fileName)
    {
        string? path = FilePath(login, fileName);
        if (path is null || !File.Exists(path))
            return false;
        File.Delete(path);
        return true;
    }

    public static bool IsSafeLogin(string? login)
    {
        if (login is null || login.Length < 3 || login.Length > 32)
            return false;

        foreach (char symbol in login)
        {
            if (!char.IsAsciiLetterOrDigit(symbol) && symbol != '_')
                return false;
        }

        return true;
    }

    /// <summary>
    /// Имя не переписывается. Допускаются буквы (в том числе кириллица), цифры, пробелы, точка, _ и -.
    /// Отвергаются пустые имена, ведущие/конечные пробелы и точки, .., слэши, : и служебные имена Windows.
    /// </summary>
    public static bool IsSafeFileName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 80)
            return false;
        if (name != name.Trim() || name.EndsWith('.'))
            return false;
        if (name != Path.GetFileName(name))
            return false;
        if (name.Contains("..") || name.Contains(':') || name.Contains('/') || name.Contains('\\'))
            return false;

        foreach (char symbol in name)
        {
            if (!char.IsLetterOrDigit(symbol) && symbol is not ('.' or '_' or '-' or ' '))
                return false;
        }

        string stem = Path.GetFileNameWithoutExtension(name);
        if (string.IsNullOrWhiteSpace(stem))
            return false;
        if (ReservedNames.Contains(stem, StringComparer.OrdinalIgnoreCase))
            return false;
        if (stem.Length == 4
            && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase)
                || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase))
            && char.IsDigit(stem[3]))
            return false;

        return true;
    }

    private string? FilePath(string login, string? fileName)
    {
        if (!IsSafeFileName(fileName))
            return null;

        string directory = Path.GetFullPath(UserDirectory(login));
        string path = Path.GetFullPath(Path.Combine(directory, fileName!));
        string prefix = directory.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return null;
        return path;
    }

    private string UserDirectory(string login)
    {
        return Path.Combine(_filesRoot, login);
    }

    private static byte[] HashPassword(string password, byte[] salt)
    {
        return Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            PasswordIterations,
            HashAlgorithmName.SHA256,
            32);
    }

    private async Task<List<UserRecord>> LoadUsers()
    {
        if (!File.Exists(_usersPath))
            return [];

        await using FileStream stream = File.OpenRead(_usersPath);
        return await JsonSerializer.DeserializeAsync<List<UserRecord>>(stream, JsonOptions) ?? [];
    }

    private async Task SaveUsers(List<UserRecord> users)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_usersPath)!);
        await using FileStream stream = File.Create(_usersPath);
        await JsonSerializer.SerializeAsync(stream, users, JsonOptions);
    }
}

public enum SaveStatus
{
    Saved,
    BadName,
    AlreadyExists,
}

public record UserRecord(string Login, string SaltHex, string HashHex);

public record StoredFileInfo(string FileName, string AbsolutePath, long SizeBytes);
