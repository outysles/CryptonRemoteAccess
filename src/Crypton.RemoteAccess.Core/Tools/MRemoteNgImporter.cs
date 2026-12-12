using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Crypton.RemoteAccess.Core.Model;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto;

namespace Crypton.RemoteAccess.Core.Tools;

/// <summary>mRemoteNG ana parolası yanlış: kullanıcıdan parola istenmeli.</summary>
public sealed class MRemoteNgPasswordException : CryptonException
{
    public MRemoteNgPasswordException() : base("mRemoteNG dosyasının parolaları çözülemedi. mRemoteNG'de bir ana parola belirlediyseniz onu girin.") { }
}

public sealed class MRemoteNgImportResult
{
    public List<RaFolder> Folders { get; } = new();
    public List<RaConnection> Connections { get; } = new();
    public List<string> Warnings { get; } = new();
    public int Skipped { get; set; }
}

/// <summary>
/// mRemoteNG bağlantı dosyası (confCons.xml) içe aktarıcı.
/// Parolalar: ConfVersion 2.6+ için AES-GCM (PBKDF2-HMAC-SHA1 anahtar, 128 bit salt ve nonce; salt ek doğrulanmış veri),
/// daha eski sürümler için AES-CBC (MD5 anahtar). Varsayılan mRemoteNG ana parolası "mR3m" denenir.
/// XML'de DTD ve harici varlık çözümleme kapalıdır.
/// </summary>
public static class MRemoteNgImporter
{
    public const string DefaultPassword = "mR3m";
    public const long MaxFileBytes = 20 * 1024 * 1024;

    private sealed class Decryptor
    {
        private readonly bool _gcm;
        private readonly int _iterations;
        private readonly string _password;

        public Decryptor(bool gcm, int iterations, string password)
        {
            _gcm = gcm;
            _iterations = iterations;
            _password = password;
        }

        public string Decrypt(string? cipherText)
        {
            if (string.IsNullOrEmpty(cipherText)) return "";
            byte[] data;
            try { data = Convert.FromBase64String(cipherText); }
            catch (FormatException) { throw new MRemoteNgPasswordException(); }
            return _gcm ? DecryptGcm(data) : DecryptLegacy(data);
        }

        private string DecryptGcm(byte[] data)
        {
            const int saltLen = 16, nonceLen = 16;
            if (data.Length < saltLen + nonceLen + 16) throw new MRemoteNgPasswordException();
            var salt = data.AsSpan(0, saltLen).ToArray();
            var nonce = data.AsSpan(saltLen, nonceLen).ToArray();
            var gen = new Pkcs5S2ParametersGenerator(); // PBKDF2-HMAC-SHA1
            gen.Init(PbeParametersGenerator.Pkcs5PasswordToBytes(_password.ToCharArray()), salt, _iterations);
            var key = (KeyParameter)gen.GenerateDerivedMacParameters(256);
            var cipher = new GcmBlockCipher(new AesEngine());
            cipher.Init(false, new AeadParameters(key, 128, nonce, salt));
            var input = data.AsSpan(saltLen + nonceLen).ToArray();
            var output = new byte[cipher.GetOutputSize(input.Length)];
            try
            {
                var len = cipher.ProcessBytes(input, 0, input.Length, output, 0);
                len += cipher.DoFinal(output, len);
                return Encoding.UTF8.GetString(output, 0, len);
            }
            catch (InvalidCipherTextException)
            {
                throw new MRemoteNgPasswordException();
            }
        }

        private string DecryptLegacy(byte[] data)
        {
            if (data.Length < 32) throw new MRemoteNgPasswordException();
            using var aes = Aes.Create();
            aes.Key = MD5.HashData(Encoding.UTF8.GetBytes(_password));
            try
            {
                var plain = aes.DecryptCbc(data.AsSpan(16), data.AsSpan(0, 16), PaddingMode.PKCS7);
                return Encoding.UTF8.GetString(plain);
            }
            catch (CryptographicException)
            {
                throw new MRemoteNgPasswordException();
            }
        }
    }

    private static XDocument LoadSafe(string text)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersFromEntities = 0,
            MaxCharactersInDocument = MaxFileBytes * 2,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
        };
        try
        {
            using var reader = XmlReader.Create(new StringReader(text), settings);
            return XDocument.Load(reader);
        }
        catch (XmlException ex)
        {
            throw new CryptonException($"mRemoteNG dosyası okunamadı veya güvenlik nedeniyle reddedildi (satır {ex.LineNumber}).");
        }
    }

    public static MRemoteNgImportResult ImportFile(string path, string? password)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists) throw new CryptonException("Dosya bulunamadı.");
        if (fi.Length > MaxFileBytes) throw new CryptonException("Dosya çok büyük.");
        return Parse(File.ReadAllText(path, Encoding.UTF8), password);
    }

    /// <param name="password">null ise mRemoteNG'nin varsayılan ana parolası denenir.</param>
    public static MRemoteNgImportResult Parse(string xml, string? password)
    {
        var doc = LoadSafe(xml);
        var root = doc.Root;
        if (root == null || root.Name.LocalName != "Connections")
            throw new CryptonException("Bu bir mRemoteNG bağlantı dosyası değil (kök öğe 'Connections' olmalı). mRemoteNG'de Dosya → Dışa aktar veya %APPDATA%\\mRemoteNG\\confCons.xml dosyasını seçin.");

        var engine = (string?)root.Attribute("EncryptionEngine");
        var mode = (string?)root.Attribute("BlockCipherMode");
        var result = new MRemoteNgImportResult();
        bool gcm;
        if (engine == null) gcm = false; // eski sürüm (AES-CBC)
        else
        {
            if (!engine.Equals("AES", StringComparison.OrdinalIgnoreCase) || !string.Equals(mode, "GCM", StringComparison.OrdinalIgnoreCase))
                throw new CryptonException($"Desteklenmeyen mRemoteNG şifreleme ayarı ({engine}/{mode}). mRemoteNG'de Ayarlar → Güvenlik bölümünde AES / GCM seçip dosyayı yeniden kaydedin.");
            gcm = true;
        }
        var iterations = int.TryParse((string?)root.Attribute("KdfIterations"), out var it) && it is > 0 and <= 10_000_000 ? it : 1000;
        var dec = new Decryptor(gcm, iterations, password ?? DefaultPassword);

        // Ana parola doğrulaması
        var protectedValue = (string?)root.Attribute("Protected");
        if (!string.IsNullOrEmpty(protectedValue))
        {
            var check = dec.Decrypt(protectedValue);
            if (check != "ThisIsNotProtected" && check != "ThisIsProtected") throw new MRemoteNgPasswordException();
        }

        IEnumerable<XElement> topNodes = root.Elements("Node");
        if (string.Equals((string?)root.Attribute("FullFileEncryption"), "true", StringComparison.OrdinalIgnoreCase))
        {
            var inner = dec.Decrypt(root.Value.Trim());
            topNodes = LoadSafe("<Root>" + inner + "</Root>").Root!.Elements("Node");
            result.Warnings.Add("Dosya tamamen şifreliydi ve çözüldü.");
        }

        var unsupported = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var order = 0;
        foreach (var n in topNodes) Walk(n, null, dec, result, unsupported, ref order, 0);
        foreach (var (proto, count) in unsupported)
        {
            result.Skipped += count;
            result.Warnings.Add($"{count} adet {proto} bağlantısı desteklenmediği için aktarılmadı (şimdilik yalnızca RDP ve SSH).");
        }
        return result;
    }

    private static bool Bool(XElement e, string name) =>
        string.Equals((string?)e.Attribute(name), "true", StringComparison.OrdinalIgnoreCase);

    private static string Str(XElement e, string name) => ((string?)e.Attribute(name) ?? "").Trim();

    private static void Walk(XElement node, Guid? parent, Decryptor dec, MRemoteNgImportResult r, Dictionary<string, int> unsupported, ref int order, int depth)
    {
        if (depth > 32) throw new CryptonException("mRemoteNG klasör derinliği çok fazla.");
        var type = Str(node, "Type");
        var name = Str(node, "Name");
        if (name.Length == 0) name = "(adsız)";
        var inheritsCreds = Bool(node, "InheritUsername") && Bool(node, "InheritPassword");
        var user = Str(node, "Username");
        var domain = Str(node, "Domain");
        var password = dec.Decrypt((string?)node.Attribute("Password"));

        if (type.Equals("Container", StringComparison.OrdinalIgnoreCase))
        {
            var f = new RaFolder { Name = name.Replace('/', '-'), ParentId = parent, SortOrder = order++ };
            if (!inheritsCreds && (user.Length > 0 || password.Length > 0))
            {
                f.Username = user;
                f.Password = password;
                f.Domain = domain;
                f.ApplyCredentialsToChildren = true;
            }
            r.Folders.Add(f);
            var childOrder = 0;
            foreach (var c in node.Elements("Node")) Walk(c, f.Id, dec, r, unsupported, ref childOrder, depth + 1);
            return;
        }

        var protocol = Str(node, "Protocol").ToUpperInvariant();
        RemoteProtocol p;
        if (protocol == "RDP") p = RemoteProtocol.Rdp;
        else if (protocol is "SSH2" or "SSH1") p = RemoteProtocol.Ssh;
        else
        {
            unsupported[protocol.Length == 0 ? "bilinmeyen" : protocol] = unsupported.GetValueOrDefault(protocol.Length == 0 ? "bilinmeyen" : protocol) + 1;
            return;
        }
        var host = Str(node, "Hostname");
        if (!ConnectionValidation.IsValidHost(host))
        {
            r.Warnings.Add($"\"{name}\": sunucu adresi geçersiz veya boş ({(host.Length == 0 ? "boş" : "geçersiz karakter")}); aktarıldı ama düzeltilmesi gerekiyor.");
        }
        int? port = int.TryParse(Str(node, "Port"), out var pt) && pt is > 0 and <= 65535 ? pt : null;
        if (port == RaConnection.DefaultPort(p)) port = null;
        var conn = new RaConnection
        {
            Name = name,
            FolderId = parent,
            Protocol = p,
            Host = host,
            Port = port,
            Notes = Str(node, "Descr"),
            SortOrder = order++,
            RdpRedirectDrives = Bool(node, "RedirectDiskDrives"),
            RdpRedirectPrinters = Bool(node, "RedirectPrinters"),
            RdpRedirectClipboard = node.Attribute("RedirectClipboard") == null || Bool(node, "RedirectClipboard"),
            RdpAdminSession = Bool(node, "UseConsoleSession"),
            RdpColorDepth = Str(node, "Colors") switch
            {
                "Colors15Bit" or "Colors16Bit" => 16,
                "Colors24Bit" => 24,
                _ => 32,
            },
        };
        if (inheritsCreds)
        {
            conn.UseOwnCredentials = false;
        }
        else
        {
            conn.UseOwnCredentials = true;
            conn.Username = user;
            conn.Password = password;
            conn.Domain = domain;
        }
        if (!ConnectionValidation.IsValidUser(conn.Username))
        {
            r.Warnings.Add($"\"{name}\": kullanıcı adında desteklenmeyen karakter var; kullanıcı adı boş bırakıldı.");
            conn.Username = "";
        }
        r.Connections.Add(conn);
    }
}
