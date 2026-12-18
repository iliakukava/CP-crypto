namespace CourseProject.Crypto;

/// <summary>
/// Общий контракт блочного шифра на один блок.
/// И RC6, и LOKI97 работают с блоком 16 байт, поэтому клиенту достаточно этого интерфейса.
/// </summary>
public interface ISymmetricCipher
{
    /// <summary>Размер блока в байтах. Для обоих алгоритмов варианта это 16.</summary>
    int BlockSize { get; }

    /// <summary>
    /// Строит раундовые ключи. Допустимая длина ключа: 16, 24 или 32 байта.
    /// </summary>
    void SetKey(byte[] key);

    /// <summary>Шифрует ровно один блок длины <see cref="BlockSize"/>.</summary>
    byte[] EncryptBlock(byte[] block);

    /// <summary>Расшифровывает ровно один блок длины <see cref="BlockSize"/>.</summary>
    byte[] DecryptBlock(byte[] block);
}
