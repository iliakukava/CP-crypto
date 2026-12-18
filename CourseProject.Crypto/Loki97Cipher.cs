using System.Buffers.Binary;

namespace CourseProject.Crypto;

/// <summary>
/// LOKI97 по статье Brown, Pieprzyk, Seberry (LOKI97.pdf).
/// Блок 128 бит, ключ 16, 24 или 32 байта, 16 раундов, 48 подключей.
/// Сложение и вычитание 64-битных слов идут по модулю 2^64.
/// Байты блока и ключа читаются big-endian: первый байт — старший.
/// </summary>
public class Loki97Cipher : ISymmetricCipher
{
    private const int Rounds = 16;
    private const int SubkeyCount = 48;

    // Целая часть (sqrt(5) - 1) * 2^63. LOKI97.pdf, раздел 2.2.
    private const ulong Delta = 0x9E3779B97F4A7C15;

    // Неприводимые многочлены полей S-блоков. Старший бит — это x^n.
    private const uint Poly13 = 0x2911;
    private const uint Poly11 = 0xAA7;

    // Куда переходит входной бит 63, затем 62, ..., затем бит 0. LOKI97.pdf, с. 5.
    private static readonly int[] PermutationFromBit63 =
    [
        56, 48, 40, 32, 24, 16, 8, 0, 57, 49, 41, 33, 25, 17, 9, 1,
        58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
        60, 52, 44, 36, 28, 20, 12, 4, 61, 53, 45, 37, 29, 21, 13, 5,
        62, 54, 46, 38, 30, 22, 14, 6, 63, 55, 47, 39, 31, 23, 15, 7,
    ];

    private static readonly byte[] S1 = BuildSBox(13, 0x1FFF, Poly13);
    private static readonly byte[] S2 = BuildSBox(11, 0x7FF, Poly11);

    // Столбец Sb = [S2, S2, S1, S1, S2, S2, S1, S1] и диапазоны старших бит ключа.
    private static readonly bool[] SecondLayerUsesS1 =
        [false, false, true, true, false, false, true, true];
    private static readonly int[] SecondLayerKeyHigh = [63, 60, 57, 52, 47, 44, 41, 36];
    private static readonly int[] SecondLayerKeyLow = [61, 58, 53, 48, 45, 42, 37, 32];

    private ulong[]? _subkeys;

    public int BlockSize => 16;

    public void SetKey(byte[] key)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ LOKI97 должен содержать 16, 24 или 32 байта.", nameof(key));

        // Четыре 64-битных слова [K4 | K3 | K2 | K1]. Недостающие слова достраивает функция f.
        ulong ka = ReadWord(key, 0);
        ulong kb = ReadWord(key, 8);
        ulong k4 = ka;
        ulong k3 = kb;
        ulong k2;
        ulong k1;
        if (key.Length == 32)
        {
            k2 = ReadWord(key, 16);
            k1 = ReadWord(key, 24);
        }
        else if (key.Length == 24)
        {
            k2 = ReadWord(key, 16);
            k1 = F(ka, kb);
        }
        else
        {
            k2 = F(kb, ka);
            k1 = F(ka, kb);
        }

        ulong[] subkeys = new ulong[SubkeyCount];
        for (int round = 1; round <= SubkeyCount; round++)
        {
            // g_i = f(K1 + K3 + Delta * i, K2). Справа ещё старые слова, до сдвига четвёрки.
            ulong mixed = unchecked(k1 + k3 + Delta * (ulong)round);
            ulong subkey = k4 ^ F(mixed, k2);
            subkeys[round - 1] = subkey;
            (k4, k3, k2, k1) = (k3, k2, k1, subkey);
        }

        _subkeys = subkeys;
    }

    public byte[] EncryptBlock(byte[] block)
    {
        ulong[] subkeys = RequireSubkeys();
        (ulong left, ulong right) = ReadBlock(block);

        for (int round = 1; round <= Rounds; round++)
        {
            ulong skLow = subkeys[3 * round - 3];
            ulong skMid = subkeys[3 * round - 2];
            ulong skHigh = subkeys[3 * round - 1];

            // R_i = L_{i-1} xor f(R_{i-1} + SK_{3i-2}, SK_{3i-1})
            // L_i = R_{i-1} + SK_{3i-2} + SK_{3i}
            ulong nextRight = left ^ F(unchecked(right + skLow), skMid);
            ulong nextLeft = unchecked(right + skLow + skHigh);
            left = nextLeft;
            right = nextRight;
        }

        // На выходе нет обычного обмена половинок: шифротекст — это [R16 | L16].
        return WriteBlock(right, left);
    }

    public byte[] DecryptBlock(byte[] block)
    {
        ulong[] subkeys = RequireSubkeys();
        (ulong right, ulong left) = ReadBlock(block);

        for (int round = Rounds; round >= 1; round--)
        {
            ulong skLow = subkeys[3 * round - 3];
            ulong skMid = subkeys[3 * round - 2];
            ulong skHigh = subkeys[3 * round - 1];

            // L_{i-1} = R_i xor f(L_i - SK_{3i}, SK_{3i-1})
            // R_{i-1} = L_i - SK_{3i} - SK_{3i-2}
            ulong previousLeft = right ^ F(unchecked(left - skHigh), skMid);
            ulong previousRight = unchecked(left - skHigh - skLow);
            left = previousLeft;
            right = previousRight;
        }

        return WriteBlock(left, right);
    }

    /// <summary>
    /// f(A, B) = Sb(P(Sa(E(KP(A, B)))), B). LOKI97.pdf, раздел 2.3.
    /// </summary>
    private static ulong F(ulong a, ulong b)
    {
        ulong expanded = FirstLayer(KeyedPermutation(a, b));
        return SecondLayer(Permute(expanded), b);
    }

    /// <summary>
    /// KP меняет местами пары бит левой и правой половин A там, где в младших 32 битах B стоит 1.
    /// </summary>
    private static ulong KeyedPermutation(ulong a, ulong b)
    {
        // Маска — младшие 32 бита B. Единица в бите маски меняет местами соответствующую пару бит A.
        uint mask = (uint)b;
        uint left = (uint)(a >> 32);
        uint right = (uint)a;
        uint newLeft = (left & ~mask) | (right & mask);
        uint newRight = (right & ~mask) | (left & mask);
        return ((ulong)newLeft << 32) | newRight;
    }

    /// <summary>
    /// Расширение E и столбец Sa = [S1, S2, S1, S2, S2, S1, S2, S1].
    /// Группы бит записаны так же, как на схеме: бит 0 — младший, правый.
    /// </summary>
    private static ulong FirstLayer(ulong data)
    {
        int[] outputs =
        [
            S1[JoinedBits(data, 4, 0, 63, 56)],
            S2[Bits(data, 58, 48)],
            S1[Bits(data, 52, 40)],
            S2[Bits(data, 42, 32)],
            S2[Bits(data, 34, 24)],
            S1[Bits(data, 28, 16)],
            S2[Bits(data, 18, 8)],
            S1[Bits(data, 12, 0)],
        ];

        ulong layer = 0;
        foreach (int output in outputs)
            layer = (layer << 8) | (byte)output;
        return layer;
    }

    /// <summary>
    /// Входной бит 63 переходит в выходной бит 56, бит 62 — в бит 48 и так далее по таблице P.
    /// </summary>
    private static ulong Permute(ulong input)
    {
        ulong output = 0;
        for (int index = 0; index < 64; index++)
        {
            int inputBit = 63 - index;
            if (((input >> inputBit) & 1UL) != 0)
                output |= 1UL << PermutationFromBit63[index];
        }

        return output;
    }

    /// <summary>
    /// Столбец Sb = [S2, S2, S1, S1, S2, S2, S1, S1].
    /// Младшие 8 бит входа S-блока берутся из байта e, старшие — из старших 32 бит B.
    /// В тексте статьи для этого места написано «lower bits», но схема на с. 4 и сертификационный вектор
    /// сходятся только со старшими битами [63-32].
    /// </summary>
    private static ulong SecondLayer(ulong expanded, ulong b)
    {
        ulong result = 0;
        for (int index = 0; index < 8; index++)
        {
            int dataByte = (int)((expanded >> (56 - index * 8)) & 0xFF);
            int keyBits = Bits(b, SecondLayerKeyHigh[index], SecondLayerKeyLow[index]);
            int sboxInput = dataByte | (keyBits << 8);
            int output = SecondLayerUsesS1[index] ? S1[sboxInput] : S2[sboxInput];
            result = (result << 8) | (byte)output;
        }

        return result;
    }

    /// <summary>
    /// S(x) = ((x xor маска)^3 mod многочлен) &amp; FF в поле Галуа.
    /// Куб — это два умножения многочленов (квадрат, затем умножение на исходное значение), а не целочисленный оператор %.
    /// </summary>
    private static byte[] BuildSBox(int degree, uint mask, uint polynomial)
    {
        int size = 1 << degree;
        byte[] table = new byte[size];
        for (int index = 0; index < size; index++)
        {
            uint value = (uint)index ^ mask;
            uint cubed = Multiply(Multiply(value, value, degree, polynomial), value, degree, polynomial);
            table[index] = (byte)(cubed & 0xFF);
        }

        return table;
    }

    private static uint Multiply(uint left, uint right, int degree, uint polynomial)
    {
        uint result = 0;
        uint highBit = 1u << degree;
        for (int bit = 0; bit < degree; bit++)
        {
            if ((right & 1u) != 0)
                result ^= left;

            right >>= 1;
            left <<= 1;
            if ((left & highBit) != 0)
                left ^= polynomial;
        }

        return result & (highBit - 1);
    }

    private static int Bits(ulong value, int high, int low)
    {
        int width = high - low + 1;
        return (int)((value >> low) & ((1UL << width) - 1));
    }

    /// <summary>Старшая группа бит становится старшей частью входа S-блока.</summary>
    private static int JoinedBits(ulong value, int highA, int lowA, int highB, int lowB)
    {
        int bottomWidth = highB - lowB + 1;
        return (Bits(value, highA, lowA) << bottomWidth) | Bits(value, highB, lowB);
    }

    private ulong[] RequireSubkeys()
    {
        if (_subkeys is null)
            throw new InvalidOperationException("Сначала вызовите SetKey.");
        return _subkeys;
    }

    private static ulong ReadWord(byte[] source, int offset)
    {
        return BinaryPrimitives.ReadUInt64BigEndian(source.AsSpan(offset, 8));
    }

    private static (ulong First, ulong Second) ReadBlock(byte[] block)
    {
        if (block is null)
            throw new ArgumentNullException(nameof(block));
        if (block.Length != 16)
            throw new ArgumentException("Блок LOKI97 должен содержать 16 байт.", nameof(block));

        return (ReadWord(block, 0), ReadWord(block, 8));
    }

    private static byte[] WriteBlock(ulong first, ulong second)
    {
        byte[] output = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(0, 8), first);
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(8, 8), second);
        return output;
    }
}
