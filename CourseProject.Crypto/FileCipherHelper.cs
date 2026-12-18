using System.Security.Cryptography;

namespace CourseProject.Crypto;

/// <summary>
/// Шифрование массива байтов произвольной длины: режим CBC и набивка PKCS7.
/// В начало результата записывается случайный вектор инициализации.
/// </summary>
public static class FileCipherHelper
{
    public static byte[] EncryptData(ISymmetricCipher cipher, byte[] key, byte[] plainData)
    {
        if (plainData is null)
            throw new ArgumentNullException(nameof(plainData));

        cipher.SetKey(key);
        int blockSize = cipher.BlockSize;
        byte[] padded = AddPkcs7(plainData, blockSize);
        byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
        byte[] output = new byte[blockSize + padded.Length];
        iv.CopyTo(output, 0);

        byte[] previous = iv;
        for (int offset = 0; offset < padded.Length; offset += blockSize)
        {
            byte[] mixed = Xor(padded, offset, previous);
            byte[] encrypted = cipher.EncryptBlock(mixed);
            encrypted.CopyTo(output, blockSize + offset);
            previous = encrypted;
        }

        return output;
    }

    public static byte[] DecryptData(ISymmetricCipher cipher, byte[] key, byte[] cipherDataWithIv)
    {
        if (cipherDataWithIv is null)
            throw new ArgumentNullException(nameof(cipherDataWithIv));

        cipher.SetKey(key);
        int blockSize = cipher.BlockSize;
        if (cipherDataWithIv.Length < blockSize * 2 || cipherDataWithIv.Length % blockSize != 0)
            throw new InvalidOperationException("Данные слишком короткие или их длина не кратна блоку.");

        byte[] previous = cipherDataWithIv[..blockSize];
        byte[] padded = new byte[cipherDataWithIv.Length - blockSize];
        for (int offset = 0; offset < padded.Length; offset += blockSize)
        {
            byte[] encrypted = cipherDataWithIv[(blockSize + offset)..(blockSize + offset + blockSize)];
            byte[] decrypted = cipher.DecryptBlock(encrypted);
            byte[] plainBlock = Xor(decrypted, 0, previous);
            plainBlock.CopyTo(padded, offset);
            previous = encrypted;
        }

        return RemovePkcs7(padded, blockSize);
    }

    /// <summary>
    /// Добавляет от 1 до blockSize байт. Значение каждого такого байта равно их количеству.
    /// Пустые данные получают целый блок из байтов 0x10 при блоке в 16 байт.
    /// </summary>
    private static byte[] AddPkcs7(byte[] data, int blockSize)
    {
        int padding = blockSize - (data.Length % blockSize);

        byte[] result = new byte[data.Length + padding];
        data.CopyTo(result, 0);
        for (int index = data.Length; index < result.Length; index++)
            result[index] = (byte)padding;
        return result;
    }

    private static byte[] RemovePkcs7(byte[] data, int blockSize)
    {
        if (data.Length == 0 || data.Length % blockSize != 0)
            throw new InvalidOperationException("После расшифрования длина не кратна блоку.");

        int padding = data[^1];
        if (padding < 1 || padding > blockSize)
            throw new InvalidOperationException("Набивка PKCS7 повреждена. Ключ, алгоритм или данные не подходят.");

        for (int index = data.Length - padding; index < data.Length; index++)
        {
            if (data[index] != padding)
                throw new InvalidOperationException("Набивка PKCS7 повреждена. Ключ, алгоритм или данные не подходят.");
        }

        return data[..^padding];
    }

    private static byte[] Xor(byte[] data, int offset, byte[] other)
    {
        byte[] result = new byte[other.Length];
        for (int index = 0; index < other.Length; index++)
            result[index] = (byte)(data[offset + index] ^ other[index]);
        return result;
    }
}
