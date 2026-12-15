using System.Buffers.Binary;
using System.Security.Cryptography;
using Crypton.RemoteAccess.Core.Crypto;
using Crypton.RemoteAccess.Core.Model;

namespace Crypton.RemoteAccess.Core.Tools;

/// <summary>
/// Taşınabilir bağlantı+klasör paketi (*.cracon). Kasadan bağımsız; dışa aktarımda kullanıcı parolası ile şifrelenir.
///
/// Biçim sürüm 1 (little-endian):
///   0   magic "CRYPCON1"                 8
///   8   biçim sürümü (u16) = 1           2
///   10  KDF kimliği (u16) = 1 Argon2id   2
///   12  bellek KiB (u32)                 4
///   16  geçiş sayısı (u32)               4
///   20  paralellik (u32)                 4
///   24  salt                             16
///   40  içerik nonce'u                   12
///   52  şifreli metin uzunluğu (u32)     4
///   56  şifreli metin + 16 bayt etiket        (AES-256-GCM, AAD = bayt 0..56)
/// </summary>
public static class ConnectionsPack
{
    public static ReadOnlySpan<byte> Magic => "CRYPCON1"u8;
    public const ushort FormatVersion = 1;
    public const ushort KdfArgon2id = 1;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int HeaderLength = 56;
    public const int MaxCiphertextLength = 64 * 1024 * 1024;
    public const string FileExtension = ".cracon";
    public const string FileFilter = "Crypton bağlantı paketi (*.cracon)|*.cracon";

    public enum ImportMode
    {
        /// <summary>Yeni kök klasör altına yerleştir (önerilen).</summary>
        NewRootFolder = 0,
        /// <summary>Mevcut kök seviyesine ekle; mevcut öğeler korunur.</summary>
        Merge = 1,
        /// <summary>Tüm klasör ve bağlantıları silip paketi yazar.</summary>
        Replace = 2,
    }

    public sealed class PackResult
    {
        public required RaData Data { get; init; }
        public int FolderCount => Data.Folders.Count;
        public int ConnectionCount => Data.Connections.Count;
    }

    public static byte[] Export(RaData source, ReadOnlySpan<byte> passwordUtf8, KdfParameters? kdf = null)
    {
        if (passwordUtf8.IsEmpty) throw new CryptonException("Dışa aktarım parolası zorunludur.");
        var params_ = kdf ?? Argon2.Calibrate();
        if (!params_.IsWithinBounds) throw new VaultFormatException("Anahtar türetme parametreleri güvenli sınırların dışında.");

        // Yalnızca ağaç; kasa revision/şema alanları pakette yeniden başlar.
        var pack = new RaData
        {
            SchemaVersion = source.SchemaVersion,
            Revision = 0,
            Folders = source.Folders.Select(CloneFolder).ToList(),
            Connections = source.Connections.Select(CloneConnection).ToList(),
        };
        var plain = RaJson.Serialize(pack);
        try
        {
            var salt = new byte[Argon2.SaltSize];
            RandomNumberGenerator.Fill(salt);
            using var key = new SecretBuffer(Argon2.KeySize);
            Argon2.DeriveKey(passwordUtf8, salt, params_, key.Span);

            if (plain.Length > MaxCiphertextLength) throw new CryptonException("Bağlantı paketi çok büyük.");
            var file = new byte[HeaderLength + plain.Length + TagSize];
            Magic.CopyTo(file);
            BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(8), FormatVersion);
            BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(10), KdfArgon2id);
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(12), params_.MemoryKiB);
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(16), params_.Iterations);
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(20), params_.Parallelism);
            salt.CopyTo(file.AsSpan(24));
            var nonce = file.AsSpan(40, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(52), (uint)plain.Length);

            using var gcm = new AesGcm(key.Span, TagSize);
            gcm.Encrypt(nonce, plain,
                file.AsSpan(HeaderLength, plain.Length),
                file.AsSpan(HeaderLength + plain.Length, TagSize),
                file.AsSpan(0, HeaderLength));
            return file;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static void ExportToFile(string path, RaData source, ReadOnlySpan<byte> passwordUtf8, KdfParameters? kdf = null)
    {
        var bytes = Export(source, passwordUtf8, kdf);
        try
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllBytes(path, bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static PackResult Import(ReadOnlySpan<byte> file, ReadOnlySpan<byte> passwordUtf8)
    {
        if (file.Length < HeaderLength + TagSize || !file[..8].SequenceEqual(Magic))
            throw new VaultFormatException("Bu dosya bir Crypton bağlantı paketi değil veya bozuk.");
        var version = BinaryPrimitives.ReadUInt16LittleEndian(file[8..]);
        if (version != FormatVersion)
            throw new VaultFormatException($"Desteklenmeyen bağlantı paketi sürümü ({version}).");
        if (BinaryPrimitives.ReadUInt16LittleEndian(file[10..]) != KdfArgon2id)
            throw new VaultFormatException("Desteklenmeyen anahtar türetme yöntemi.");
        var kdf = new KdfParameters(
            BinaryPrimitives.ReadUInt32LittleEndian(file[12..]),
            BinaryPrimitives.ReadUInt32LittleEndian(file[16..]),
            BinaryPrimitives.ReadUInt32LittleEndian(file[20..]));
        if (!kdf.IsWithinBounds)
            throw new VaultFormatException("Paket başlığındaki Argon2id parametreleri güvenli sınırların dışında.");
        var ciphertextLength = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(file[52..]), int.MaxValue);
        if (ciphertextLength > MaxCiphertextLength || file.Length != HeaderLength + ciphertextLength + TagSize)
            throw new VaultFormatException("Bağlantı paketi eksik veya bozuk (uzunluk tutarsız).");

        using var key = new SecretBuffer(Argon2.KeySize);
        Argon2.DeriveKey(passwordUtf8, file.Slice(24, Argon2.SaltSize), kdf, key.Span);
        using var plain = new SecretBuffer(ciphertextLength);
        try
        {
            using var gcm = new AesGcm(key.Span, TagSize);
            gcm.Decrypt(file.Slice(40, NonceSize), file.Slice(HeaderLength, ciphertextLength),
                file.Slice(HeaderLength + ciphertextLength, TagSize), plain.Span, file[..HeaderLength]);
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new WrongPasswordException();
        }

        try
        {
            var data = RaJson.Deserialize(plain.Span);
            return new PackResult { Data = data };
        }
        catch (System.Text.Json.JsonException)
        {
            throw new VaultFormatException("Paket çözüldü ancak içerik okunamadı.");
        }
    }

    public static PackResult ImportFile(string path, ReadOnlySpan<byte> passwordUtf8)
    {
        if (!File.Exists(path)) throw new CryptonException("Bağlantı paketi bulunamadı.");
        return Import(File.ReadAllBytes(path), passwordUtf8);
    }

    /// <summary>Çakışmayı önlemek için tüm kimlikleri yeniden üretir; ebeveyn ilişkilerini korur.</summary>
    public static void RemapIds(RaData pack)
    {
        var map = new Dictionary<Guid, Guid>(pack.Folders.Count);
        foreach (var f in pack.Folders)
        {
            var neu = Guid.NewGuid();
            map[f.Id] = neu;
            f.Id = neu;
        }
        foreach (var f in pack.Folders)
        {
            if (f.ParentId is Guid p)
                f.ParentId = map.TryGetValue(p, out var np) ? np : null;
        }
        foreach (var c in pack.Connections)
        {
            c.Id = Guid.NewGuid();
            if (c.FolderId is Guid fid)
                c.FolderId = map.TryGetValue(fid, out var nf) ? nf : null;
        }
    }

    /// <summary>Paketi hedef kasaya uygular. <paramref name="pack"/> içindeki kimlikler yeniden yazılır.</summary>
    public static void ApplyImport(RaData target, RaData pack, ImportMode mode, string? newRootFolderName = null)
    {
        RemapIds(pack);

        switch (mode)
        {
            case ImportMode.Replace:
                target.Folders.Clear();
                target.Connections.Clear();
                target.Folders.AddRange(pack.Folders);
                target.Connections.AddRange(pack.Connections);
                break;

            case ImportMode.Merge:
                RenumberRootOrders(target, pack);
                target.Folders.AddRange(pack.Folders);
                target.Connections.AddRange(pack.Connections);
                break;

            case ImportMode.NewRootFolder:
            default:
            {
                var name = string.IsNullOrWhiteSpace(newRootFolderName)
                    ? $"İçe aktarım ({DateTime.Now:dd.MM.yyyy HH:mm})"
                    : newRootFolderName.Trim().Replace('/', '-');
                var root = new RaFolder
                {
                    Name = name,
                    SortOrder = TreeOps.NextFolderOrder(target, null),
                };
                foreach (var f in pack.Folders)
                {
                    if (f.ParentId == null) f.ParentId = root.Id;
                }
                foreach (var c in pack.Connections)
                {
                    if (c.FolderId == null) c.FolderId = root.Id;
                }
                target.Folders.Add(root);
                target.Folders.AddRange(pack.Folders);
                target.Connections.AddRange(pack.Connections);
                break;
            }
        }
    }

    private static void RenumberRootOrders(RaData target, RaData pack)
    {
        var nextFolder = TreeOps.NextFolderOrder(target, null);
        foreach (var f in pack.Folders.Where(x => x.ParentId == null).OrderBy(x => x.SortOrder))
            f.SortOrder = nextFolder++;
        var nextConn = TreeOps.NextConnectionOrder(target, null);
        foreach (var c in pack.Connections.Where(x => x.FolderId == null).OrderBy(x => x.SortOrder))
            c.SortOrder = nextConn++;
    }

    private static RaFolder CloneFolder(RaFolder f) => new()
    {
        Id = f.Id,
        ParentId = f.ParentId,
        Name = f.Name,
        SortOrder = f.SortOrder,
        Username = f.Username,
        Password = f.Password,
        Domain = f.Domain,
        ApplyCredentialsToChildren = f.ApplyCredentialsToChildren,
        UseOwnCredentials = f.UseOwnCredentials,
    };

    private static RaConnection CloneConnection(RaConnection c) => new()
    {
        Id = c.Id,
        FolderId = c.FolderId,
        Name = c.Name,
        Protocol = c.Protocol,
        Host = c.Host,
        Port = c.Port,
        Username = c.Username,
        Password = c.Password,
        Domain = c.Domain,
        SshKeyPath = c.SshKeyPath,
        Notes = c.Notes,
        SortOrder = c.SortOrder,
        UseOwnCredentials = c.UseOwnCredentials,
        RdpRedirectClipboard = c.RdpRedirectClipboard,
        RdpRedirectDrives = c.RdpRedirectDrives,
        RdpRedirectPrinters = c.RdpRedirectPrinters,
        RdpAdminSession = c.RdpAdminSession,
        RdpColorDepth = c.RdpColorDepth,
        Created = c.Created,
        Modified = c.Modified,
        LastConnected = c.LastConnected,
    };
}
