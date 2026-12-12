using System.Security.Cryptography;
using Crypton.RemoteAccess.Core.Crypto;
using Crypton.RemoteAccess.Core.Model;

namespace Crypton.RemoteAccess.Core.Store;

/// <summary>
/// Açık (kilidi çözülmüş) bağlantı kasası. Bellekte yalnızca veri anahtarını tutar; ana parola
/// ve paroladan türetilen anahtar işlem bittikten hemen sonra temizlenir.
/// Tüm değişiklikler bir kopya üzerinde yapılır, atomik kaydedilir, sonra yayınlanır.
/// </summary>
public sealed class RaStore : IDisposable
{
    private SecretBuffer? _dataKey;
    private StoreFile.Header _header;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _lock = new();

    public string FilePath { get; }
    public RaData Data { get; private set; }
    public KdfParameters Kdf => _header.Kdf;
    public event EventHandler? Changed;

    private RaStore(string path, StoreFile.Header header, SecretBuffer key, RaData data)
    {
        FilePath = path;
        _header = header;
        _dataKey = key;
        Data = data;
    }

    public static RaStore Create(string path, ReadOnlySpan<byte> passwordUtf8, KdfParameters kdf)
    {
        if (File.Exists(path)) throw new CryptonException("Bu konumda zaten bir kasa var; üzerine yazılmadı.");
        var key = SecretBuffer.Random(Argon2.KeySize);
        try
        {
            var header = StoreFile.WrapDataKey(passwordUtf8, kdf, key.Span);
            var s = new RaStore(path, header, key, new RaData());
            s.WriteToDisk(s.Data);
            return s;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public static RaStore Open(string path, ReadOnlySpan<byte> passwordUtf8)
    {
        if (!File.Exists(path)) throw new CryptonException("Kasa dosyası bulunamadı.");
        return OpenBytes(path, File.ReadAllBytes(path), passwordUtf8);
    }

    public static RaStore OpenBytes(string path, byte[] file, ReadOnlySpan<byte> passwordUtf8)
    {
        var header = StoreFile.ParseHeader(file, out _);
        var key = StoreFile.UnwrapDataKey(header, passwordUtf8);
        try
        {
            using var plain = StoreFile.Decrypt(file, key.Span);
            return new RaStore(path, header, key, RaJson.Deserialize(plain.Span));
        }
        catch (System.Text.Json.JsonException)
        {
            key.Dispose();
            throw new VaultFormatException("Kasa içeriği çözüldü ancak okunamadı.");
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private SecretBuffer Key => _dataKey ?? throw new CryptonException("Kasa kilitli.");

    private void WriteToDisk(RaData candidate)
    {
        var key = Key;
        var plain = RaJson.Serialize(candidate);
        try
        {
            var file = StoreFile.Encrypt(_header, key.Span, plain);
            StoreFile.WriteAtomic(FilePath, file, written =>
            {
                using var check = StoreFile.Decrypt(written, key.Span);
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Tek kayıt yolu: değişiklik kopyaya uygulanır, diske atomik yazılır, başarılıysa yayınlanır.</summary>
    public async Task MutateAsync(Action<RaData> change)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            RaData candidate;
            lock (_lock) candidate = Data.Clone();
            change(candidate);
            candidate.Revision++;
            await Task.Run(() => WriteToDisk(candidate)).ConfigureAwait(false);
            lock (_lock) Data = candidate;
        }
        finally
        {
            _gate.Release();
        }
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public RaData Snapshot()
    {
        lock (_lock) return Data.Clone();
    }

    /// <summary>Ana parola değişikliği: yeni salt ve yeni veri anahtarı. Eski yedekler eski parolayla açılmaya devam eder.</summary>
    public async Task ChangePasswordAsync(byte[] currentUtf8, byte[] newUtf8, KdfParameters newKdf)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            await Task.Run(() =>
            {
                var current = File.ReadAllBytes(FilePath);
                var h = StoreFile.ParseHeader(current, out _);
                using (StoreFile.UnwrapDataKey(h, currentUtf8)) { }
                var newKey = SecretBuffer.Random(Argon2.KeySize);
                var newHeader = StoreFile.WrapDataKey(newUtf8, newKdf, newKey.Span);
                byte[] plain;
                lock (_lock) plain = RaJson.Serialize(Data);
                try
                {
                    var file = StoreFile.Encrypt(newHeader, newKey.Span, plain);
                    StoreFile.WriteAtomic(FilePath, file, written => { using var c = StoreFile.Decrypt(written, newKey.Span); });
                    try { File.Delete(FilePath + ".prev"); } catch { }
                }
                catch
                {
                    newKey.Dispose();
                    throw;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
                _dataKey?.Dispose();
                _dataKey = newKey;
                _header = newHeader;
            }).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _dataKey?.Dispose();
        _dataKey = null;
        lock (_lock) Data = new RaData();
    }
}
