using System.Security.Cryptography;
using CourseProject.Client;
using CourseProject.Crypto;

ApiClient api = new();
bool authorized = false;

Console.WriteLine("Курсовой проект: LOKI97 и RC6");
Console.WriteLine("Сервер должен быть запущен: http://localhost:5000");

while (true)
{
    Console.WriteLine();
    Console.WriteLine("1. Самопроверка алгоритмов");
    Console.WriteLine("2. Регистрация");
    Console.WriteLine("3. Вход");
    Console.WriteLine("4. Список файлов");
    Console.WriteLine("5. Загрузить файл");
    Console.WriteLine("6. Скачать файл");
    Console.WriteLine("7. Удалить файл");
    Console.WriteLine("0. Выход");
    Console.Write("Выбор: ");

    string? choice = Console.ReadLine();
    if (choice is null || choice.Trim() == "0")
        return 0;

    try
    {
        switch (choice.Trim())
        {
            case "1":
                SelfTest.RunAll();
                break;
            case "2":
                await api.Register(ReadLine("Логин: "), ReadLine("Пароль: "));
                Console.WriteLine("Пользователь зарегистрирован.");
                break;
            case "3":
                string token = await api.Login(ReadLine("Логин: "), ReadLine("Пароль: "));
                authorized = true;
                Console.WriteLine("Вход выполнен. Токен: " + token);
                break;
            case "4":
                RequireAuth(authorized);
                await PrintFiles(api);
                break;
            case "5":
                RequireAuth(authorized);
                await Upload(api);
                break;
            case "6":
                RequireAuth(authorized);
                await Download(api);
                break;
            case "7":
                RequireAuth(authorized);
                await api.Delete(ReadLine("Имя файла на сервере: ").Trim());
                Console.WriteLine("Файл удалён.");
                break;
            default:
                Console.WriteLine("Нет такого пункта.");
                break;
        }
    }
    catch (Exception exception)
    {
        Console.WriteLine("Ошибка: " + exception.Message);
    }
}

static void RequireAuth(bool authorized)
{
    if (!authorized)
        throw new InvalidOperationException("Сначала выполните вход.");
}

static async Task PrintFiles(ApiClient api)
{
    List<RemoteFile> files = await api.ListFiles();
    if (files.Count == 0)
    {
        Console.WriteLine("Файлов нет.");
        return;
    }

    foreach (RemoteFile file in files)
        Console.WriteLine($"{file.FileName}  {file.SizeBytes} байт  {file.AbsolutePath}");
}

static async Task Upload(ApiClient api)
{
    ISymmetricCipher cipher = ReadCipher();
    byte[] key = ReadKey(allowRandom: true);
    string localPath = ReadLine("Путь к локальному файлу: ").Trim().Trim('"');
    if (localPath.Length == 0)
        throw new InvalidOperationException("Путь к файлу не указан.");

    byte[] plain = await File.ReadAllBytesAsync(localPath);
    PrintHash("SHA-256 исходного файла", plain);

    byte[] encrypted = FileCipherHelper.EncryptData(cipher, key, plain);
    string suggested = Path.GetFileName(localPath);
    string serverName = ReadLine($"Имя на сервере [{suggested}]: ").Trim();
    if (serverName.Length == 0)
        serverName = suggested;

    await api.Upload(serverName, encrypted);
    Console.WriteLine("Файл зашифрован и отправлен.");
}

static async Task Download(ApiClient api)
{
    string serverName = ReadLine("Имя файла на сервере: ").Trim();
    string localPath = ReadLine("Куда сохранить: ").Trim().Trim('"');
    if (localPath.Length == 0)
        throw new InvalidOperationException("Путь для сохранения не указан.");

    ISymmetricCipher cipher = ReadCipher();
    byte[] key = ReadKey(allowRandom: false);

    byte[] encrypted = await api.Download(serverName);
    byte[] plain = FileCipherHelper.DecryptData(cipher, key, encrypted);
    string? directory = Path.GetDirectoryName(localPath);
    if (!string.IsNullOrEmpty(directory))
        Directory.CreateDirectory(directory);
    await File.WriteAllBytesAsync(localPath, plain);
    PrintHash("SHA-256 расшифрованного файла", plain);
    Console.WriteLine("Файл сохранён: " + Path.GetFullPath(localPath));
}

static ISymmetricCipher ReadCipher()
{
    Console.WriteLine("Алгоритм: 1 — RC6, 2 — LOKI97");
    string choice = ReadLine("Выбор: ").Trim();
    return choice switch
    {
        "1" => new Rc6Cipher(),
        "2" => new Loki97Cipher(),
        _ => throw new InvalidOperationException("Нужно выбрать 1 или 2."),
    };
}

static byte[] ReadKey(bool allowRandom)
{
    Console.WriteLine("Длина ключа: 1 — 128 бит, 2 — 192 бит, 3 — 256 бит");
    int size = ReadLine("Выбор: ").Trim() switch
    {
        "1" => 16,
        "2" => 24,
        "3" => 32,
        _ => throw new InvalidOperationException("Нужно выбрать 1, 2 или 3."),
    };

    string prompt = allowRandom
        ? "Ключ в hex (пустая строка — случайный): "
        : "Ключ в hex: ";
    string hex = ReadLine(prompt).Trim();
    if (hex.Length == 0)
    {
        if (!allowRandom)
            throw new InvalidOperationException("Для расшифрования нужно ввести ключ в hex.");

        byte[] generated = RandomNumberGenerator.GetBytes(size);
        Console.WriteLine("Сгенерирован ключ: " + Convert.ToHexString(generated));
        return generated;
    }

    byte[] key = Convert.FromHexString(hex);
    if (key.Length != size)
        throw new InvalidOperationException($"Ожидалось {size} байт ({size * 2} hex-символов), получено {key.Length}.");
    return key;
}

static void PrintHash(string title, byte[] data)
{
    Console.WriteLine(title + ": " + Convert.ToHexString(SHA256.HashData(data)));
}

static string ReadLine(string prompt)
{
    Console.Write(prompt);
    return Console.ReadLine() ?? "";
}
