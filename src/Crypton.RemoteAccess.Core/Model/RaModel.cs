using System.Text.Json;
using System.Text.Json.Serialization;

namespace Crypton.RemoteAccess.Core.Model;

public enum RemoteProtocol { Rdp = 0, Ssh = 1 }

public sealed class RaFolder
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid? ParentId { get; set; }
    public string Name { get; set; } = "";
    public int SortOrder { get; set; }

    // Klasör kimlik bilgileri
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string Domain { get; set; } = "";
    /// <summary>Bu klasörün kimlik bilgileri tüm alt klasör ve bağlantılara uygulanır.</summary>
    public bool ApplyCredentialsToChildren { get; set; }
    /// <summary>Üst klasörlerden kimlik bilgisi devralınmaz; bu klasör ve içindekiler kendi bilgilerini kullanır.</summary>
    public bool UseOwnCredentials { get; set; }
}

public sealed class RaConnection
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid? FolderId { get; set; }
    public string Name { get; set; } = "";
    public RemoteProtocol Protocol { get; set; } = RemoteProtocol.Rdp;
    public string Host { get; set; } = "";
    /// <summary>Boşsa protokolün varsayılan portu (RDP 3389, SSH 22).</summary>
    public int? Port { get; set; }
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string Domain { get; set; } = "";
    public string SshKeyPath { get; set; } = "";
    public string Notes { get; set; } = "";
    public int SortOrder { get; set; }
    /// <summary>Klasörden devralınan kimlik bilgileri yok sayılır; bağlantının kendi bilgileri kullanılır.</summary>
    public bool UseOwnCredentials { get; set; }

    // RDP seçenekleri
    public bool RdpRedirectClipboard { get; set; } = true;
    public bool RdpRedirectDrives { get; set; }
    public bool RdpRedirectPrinters { get; set; }
    public bool RdpAdminSession { get; set; }
    public int RdpColorDepth { get; set; } = 32;

    public DateTimeOffset Created { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset Modified { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastConnected { get; set; }

    [JsonIgnore] public int EffectivePort => Port ?? DefaultPort(Protocol);

    public static int DefaultPort(RemoteProtocol p) => p == RemoteProtocol.Ssh ? 22 : 3389;
}

public sealed class RaData
{
    public int SchemaVersion { get; set; } = 1;
    public long Revision { get; set; }
    public List<RaFolder> Folders { get; set; } = new();
    public List<RaConnection> Connections { get; set; } = new();

    public RaData Clone() => RaJson.Deserialize(RaJson.Serialize(this));

    public HashSet<Guid> GetSubtree(Guid folderId)
    {
        var result = new HashSet<Guid> { folderId };
        bool added;
        do
        {
            added = false;
            foreach (var f in Folders)
                if (f.ParentId is Guid p && result.Contains(p) && result.Add(f.Id)) added = true;
        } while (added);
        return result;
    }

    public string GetFolderPath(Guid? folderId)
    {
        var parts = new List<string>();
        var guard = 0;
        while (folderId is Guid id && guard++ < 64)
        {
            var f = Folders.FirstOrDefault(x => x.Id == id);
            if (f == null) break;
            parts.Insert(0, f.Name);
            folderId = f.ParentId;
        }
        return string.Join(" / ", parts);
    }
}

public static class RaJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        MaxDepth = 64,
    };

    public static byte[] Serialize(RaData d) => JsonSerializer.SerializeToUtf8Bytes(d, Options);

    public static RaData Deserialize(ReadOnlySpan<byte> utf8)
    {
        var d = JsonSerializer.Deserialize<RaData>(utf8, Options) ?? throw new VaultFormatException("Kasa içeriği boş.");
        d.Folders ??= new();
        d.Connections ??= new();
        foreach (var f in d.Folders)
        {
            f.Name ??= ""; f.Username ??= ""; f.Password ??= ""; f.Domain ??= "";
        }
        foreach (var c in d.Connections)
        {
            c.Name ??= ""; c.Host ??= ""; c.Username ??= ""; c.Password ??= "";
            c.Domain ??= ""; c.SshKeyPath ??= ""; c.Notes ??= "";
        }
        return d;
    }
}
