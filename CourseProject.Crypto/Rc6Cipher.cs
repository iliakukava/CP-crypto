using System.Buffers.Binary;
using System.Numerics;

namespace CourseProject.Crypto;

/// <summary>
/// RC6-32/20/b по статье Rivest, Robshaw, Sidney, Yin (RC6.pdf).
/// Слово w = 32 бита, раундов r = 20, ключ 16, 24 или 32 байта.
/// Вся арифметика слов идёт по модулю 2^32: тип uint в unchecked-контексте.
/// </summary>
public class Rc6Cipher : ISymmetricCipher
{
    public const int Rounds = 20;

    // log2(w). На столько бит сдвигается квадратичная функция t и u.
    private const int LgWord = 5;

    // Раундовых ключей 2*r + 4 = 44. Индексы S[0]..S[43].
    private const int RoundKeyCount = 2 * Rounds + 4;

    // Odd((e - 2) * 2^32) и Odd((phi - 1) * 2^32), RC6.pdf, приложение.
    private const uint P32 = 0xB7E15163;
    private const uint Q32 = 0x9E3779B9;

    private uint[]? _roundKeys;

    public int BlockSize => 16;

    public void SetKey(byte[] key)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ RC6 должен содержать 16, 24 или 32 байта.", nameof(key));

        // Первый байт ключа — младший байт L[0]. Так задано в приложении RC6.pdf.
        int wordCount = key.Length / 4;
        uint[] words = new uint[wordCount];
        for (int index = 0; index < wordCount; index++)
            words[index] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(index * 4, 4));

        uint[] roundKeys = new uint[RoundKeyCount];
        unchecked
        {
            roundKeys[0] = P32;
            for (int index = 1; index < RoundKeyCount; index++)
                roundKeys[index] = roundKeys[index - 1] + Q32;

            uint a = 0;
            uint b = 0;
            int i = 0;
            int j = 0;
            int mixCount = 3 * Math.Max(wordCount, RoundKeyCount);
            for (int step = 0; step < mixCount; step++)
            {
                // Сначала обновляется A. В формуле для B справа ещё старое B, а A уже новое:
                // выражение справа вычисляется до присваивания в b.
                a = RotateLeft(roundKeys[i] + a + b, 3);
                roundKeys[i] = a;
                b = RotateLeft(words[j] + a + b, (int)(a + b));
                words[j] = b;

                i = (i + 1) % RoundKeyCount;
                j = (j + 1) % wordCount;
            }
        }

        _roundKeys = roundKeys;
    }

    public byte[] EncryptBlock(byte[] block)
    {
        uint[] roundKeys = RequireRoundKeys();
        (uint a, uint b, uint c, uint d) = ReadBlock(block);

        unchecked
        {
            b += roundKeys[0];
            d += roundKeys[1];

            for (int round = 1; round <= Rounds; round++)
            {
                uint t = Quadratic(b);
                uint u = Quadratic(d);
                a = RotateLeft(a ^ t, (int)u) + roundKeys[2 * round];
                c = RotateLeft(c ^ u, (int)t) + roundKeys[2 * round + 1];
                (a, b, c, d) = (b, c, d, a);
            }

            a += roundKeys[2 * Rounds + 2];
            c += roundKeys[2 * Rounds + 3];
        }

        return WriteBlock(a, b, c, d);
    }

    public byte[] DecryptBlock(byte[] block)
    {
        uint[] roundKeys = RequireRoundKeys();
        (uint a, uint b, uint c, uint d) = ReadBlock(block);

        unchecked
        {
            c -= roundKeys[2 * Rounds + 3];
            a -= roundKeys[2 * Rounds + 2];

            for (int round = Rounds; round >= 1; round--)
            {
                (a, b, c, d) = (d, a, b, c);
                uint u = Quadratic(d);
                uint t = Quadratic(b);
                c = RotateRight(c - roundKeys[2 * round + 1], (int)t) ^ u;
                a = RotateRight(a - roundKeys[2 * round], (int)u) ^ t;
            }

            d -= roundKeys[1];
            b -= roundKeys[0];
        }

        return WriteBlock(a, b, c, d);
    }

    /// <summary>
    /// f(x) = (x * (2x + 1)) <<< lg(w). Умножение по модулю 2^32, сдвиг на 5 бит.
    /// </summary>
    private static uint Quadratic(uint value)
    {
        unchecked
        {
            return RotateLeft(value * (2 * value + 1), LgWord);
        }
    }

    /// <summary>
    /// В циклическом сдвиге 32-битного слова участвуют только младшие 5 бит счётчика.
    /// </summary>
    private static uint RotateLeft(uint value, int offset)
    {
        return BitOperations.RotateLeft(value, offset & 31);
    }

    private static uint RotateRight(uint value, int offset)
    {
        return BitOperations.RotateRight(value, offset & 31);
    }

    private uint[] RequireRoundKeys()
    {
        if (_roundKeys is null)
            throw new InvalidOperationException("Сначала вызовите SetKey.");
        return _roundKeys;
    }

    private (uint A, uint B, uint C, uint D) ReadBlock(byte[] block)
    {
        if (block is null)
            throw new ArgumentNullException(nameof(block));
        if (block.Length != BlockSize)
            throw new ArgumentException("Блок RC6 должен содержать 16 байт.", nameof(block));

        return (
            BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(0, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(8, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(12, 4)));
    }

    private byte[] WriteBlock(uint a, uint b, uint c, uint d)
    {
        byte[] output = new byte[BlockSize];
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(0, 4), a);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(4, 4), b);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(8, 4), c);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(12, 4), d);
        return output;
    }
}
