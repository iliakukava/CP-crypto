namespace CourseProject.Crypto;

/// <summary>
/// Проверка реализации по контрольным векторам статей и по обратному проходу CBC.
/// </summary>
public static class SelfTest
{
    public static void RunAll()
    {
        RunRc6();
        RunLoki97();
        RunCbc();
    }

    public static void RunCbc()
    {
        byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        ISymmetricCipher[] ciphers = [new Rc6Cipher(), new Loki97Cipher()];
        int[] lengths = [0, 1, 15, 16, 17];

        foreach (ISymmetricCipher cipher in ciphers)
        {
            foreach (int length in lengths)
            {
                byte[] plain = new byte[length];
                for (int index = 0; index < length; index++)
                    plain[index] = (byte)(index + 1);

                byte[] encrypted = FileCipherHelper.EncryptData(cipher, key, plain);
                byte[] decrypted = FileCipherHelper.DecryptData(cipher, key, encrypted);
                if (!decrypted.AsSpan().SequenceEqual(plain))
                {
                    throw new InvalidOperationException(
                        $"CBC {cipher.GetType().Name}: не восстановлены данные длиной {length} байт.");
                }

                Console.WriteLine($"OK  CBC {cipher.GetType().Name}, {length} байт");
            }
        }
    }

    public static void RunLoki97()
    {
        // Сертификационная тройка из LOKI97.pdf, раздел 2.5. Ключ 256 бит.
        const string key = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
        const string plain = "000102030405060708090A0B0C0D0E0F";
        const string expected = "75080E359F10FE640144B35C57128DAD";

        Loki97Cipher cipher = new Loki97Cipher();
        cipher.SetKey(Convert.FromHexString(key));
        byte[] encrypted = cipher.EncryptBlock(Convert.FromHexString(plain));
        if (!encrypted.AsSpan().SequenceEqual(Convert.FromHexString(expected)))
        {
            throw new InvalidOperationException(
                $"LOKI97: шифрование не совпало со статьёй. Получено {Convert.ToHexString(encrypted)}.");
        }

        byte[] decrypted = cipher.DecryptBlock(Convert.FromHexString(expected));
        if (!decrypted.AsSpan().SequenceEqual(Convert.FromHexString(plain)))
        {
            throw new InvalidOperationException(
                $"LOKI97: дешифрование не вернуло открытый текст. Получено {Convert.ToHexString(decrypted)}.");
        }

        Console.WriteLine("OK  LOKI97, сертификационная тройка 256 бит");

        // Для 128 и 192 бит в статье нет отдельного вектора. Проверяем, что расшифрование
        // возвращает тот же блок: формулы ключа и раундов согласованы между собой.
        byte[] sample = Convert.FromHexString(plain);
        foreach (int keyLength in new[] { 16, 24 })
        {
            cipher.SetKey(Convert.FromHexString(key)[..keyLength]);
            byte[] roundTrip = cipher.DecryptBlock(cipher.EncryptBlock(sample));
            if (!roundTrip.AsSpan().SequenceEqual(sample))
                throw new InvalidOperationException($"LOKI97: обратный проход не сошёлся для ключа {keyLength} байт.");
            Console.WriteLine($"OK  LOKI97, обратный проход, ключ {keyLength * 8} бит");
        }
    }

    public static void RunRc6()
    {
        // Все шесть векторов из приложения RC6.pdf, страница 20.
        // Первая пара в каждой длине ключа — нули, вторая — ненулевой пример статьи.
        (string Name, string Key, string Plain, string Cipher)[] vectors =
        [
            (
                "RC6, ключ 128 бит, нули",
                "00000000000000000000000000000000",
                "00000000000000000000000000000000",
                "8FC3A53656B1F778C129DF4E9848A41E"),
            (
                "RC6, ключ 128 бит",
                "0123456789ABCDEF0112233445566778",
                "02132435465768798A9BACBDCEDFE0F1",
                "524E192F4715C6231F51F6367EA43F18"),
            (
                "RC6, ключ 192 бит, нули",
                "000000000000000000000000000000000000000000000000",
                "00000000000000000000000000000000",
                "6CD61BCB190B30384E8A3F168690AE82"),
            (
                "RC6, ключ 192 бит",
                "0123456789ABCDEF0112233445566778899AABBCCDDEEFF0",
                "02132435465768798A9BACBDCEDFE0F1",
                "688329D019E505041E52E92AF95291D4"),
            (
                "RC6, ключ 256 бит, нули",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "00000000000000000000000000000000",
                "8F5FBD0510D15FA893FA3FDA6E857EC2"),
            (
                "RC6, ключ 256 бит",
                "0123456789ABCDEF0112233445566778899AABBCCDDEEFF01032547698BADCFE",
                "02132435465768798A9BACBDCEDFE0F1",
                "C8241816F0D7E48920AD16A1674E5D48"),
        ];

        Rc6Cipher cipher = new Rc6Cipher();
        foreach ((string name, string keyHex, string plainHex, string cipherHex) in vectors)
        {
            byte[] key = Convert.FromHexString(keyHex);
            byte[] plain = Convert.FromHexString(plainHex);
            byte[] expected = Convert.FromHexString(cipherHex);

            cipher.SetKey(key);
            byte[] encrypted = cipher.EncryptBlock(plain);
            if (!encrypted.AsSpan().SequenceEqual(expected))
            {
                throw new InvalidOperationException(
                    $"{name}: шифрование не совпало с RC6.pdf. Получено {Convert.ToHexString(encrypted)}.");
            }

            byte[] decrypted = cipher.DecryptBlock(expected);
            if (!decrypted.AsSpan().SequenceEqual(plain))
            {
                throw new InvalidOperationException(
                    $"{name}: дешифрование не вернуло открытый текст. Получено {Convert.ToHexString(decrypted)}.");
            }

            Console.WriteLine($"OK  {name}");
        }

        try
        {
            cipher.SetKey(new byte[15]);
            throw new InvalidOperationException("Ключ длиной 15 байт должен быть отклонён.");
        }
        catch (ArgumentException)
        {
            Console.WriteLine("OK  ключ неверной длины отклонён");
        }
    }
}
