using Crypton.RemoteAccess.Core.Model;

namespace Crypton.RemoteAccess.Core.Tools;

public sealed record EffectiveCredentials(string Username, string Password, string Domain, RaFolder? Source)
{
    /// <summary>Kimlik bilgisi bir klasörden devralındıysa o klasör; bağlantının kendi bilgileriyse null.</summary>
    public bool Inherited => Source != null;
}

/// <summary>
/// Kimlik bilgisi devralma kuralları:
/// 1) Bağlantıda "kendi kimlik bilgilerimi kullan" seçiliyse bağlantının kendi bilgileri kullanılır.
/// 2) Aksi hâlde bağlantının klasöründen yukarı doğru çıkılır:
///    - "Tüm alt öğelere uygula" işaretli ilk klasörün bilgileri kullanılır;
///    - "Üst klasörün bilgilerini kullanma" işaretli bir klasöre gelinirse (o klasör kendisi uygulamıyorsa) arama durur
///      ve bağlantının kendi bilgileri kullanılır.
/// 3) Hiçbir klasör uygulamıyorsa bağlantının kendi bilgileri kullanılır.
/// </summary>
public static class CredentialResolver
{
    public static EffectiveCredentials Resolve(RaData d, RaConnection c)
    {
        var own = new EffectiveCredentials(c.Username, c.Password, c.Domain, null);
        if (c.UseOwnCredentials) return own;
        var source = FindSource(d, c.FolderId);
        return source == null ? own : new EffectiveCredentials(source.Username, source.Password, source.Domain, source);
    }

    /// <summary>Verilen klasörden başlayarak kimlik bilgisini sağlayan klasörü bulur (yoksa null).</summary>
    public static RaFolder? FindSource(RaData d, Guid? folderId)
    {
        var guard = 0;
        while (folderId is Guid id && guard++ < 64)
        {
            var f = d.Folders.FirstOrDefault(x => x.Id == id);
            if (f == null) return null;
            if (f.ApplyCredentialsToChildren) return f;
            if (f.UseOwnCredentials) return null;
            folderId = f.ParentId;
        }
        return null;
    }
}

public enum DropPosition { Before, Inside, After }

/// <summary>Sürükle-bırak ile ağaçta taşıma/sıralama. Sıra bilgisi SortOrder ile kalıcıdır.</summary>
public static class TreeOps
{
    private static IEnumerable<RaFolder> SiblingFolders(RaData d, Guid? parent) =>
        d.Folders.Where(f => f.ParentId == parent).OrderBy(f => f.SortOrder).ThenBy(f => f.Name, StringComparer.CurrentCultureIgnoreCase);

    private static IEnumerable<RaConnection> SiblingConnections(RaData d, Guid? folder) =>
        d.Connections.Where(c => c.FolderId == folder).OrderBy(c => c.SortOrder).ThenBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase);

    public static int NextFolderOrder(RaData d, Guid? parent) =>
        d.Folders.Where(f => f.ParentId == parent).Select(f => f.SortOrder).DefaultIfEmpty(-1).Max() + 1;

    public static int NextConnectionOrder(RaData d, Guid? folder) =>
        d.Connections.Where(c => c.FolderId == folder).Select(c => c.SortOrder).DefaultIfEmpty(-1).Max() + 1;

    /// <summary>
    /// Klasörü taşır. target null ise en üst düzeyin sonuna. Inside: hedefin içine (sona);
    /// Before/After: hedefle aynı üst klasörde, hedefin önüne/arkasına.
    /// </summary>
    public static void MoveFolder(RaData d, Guid folderId, Guid? targetFolderId, DropPosition pos)
    {
        var folder = d.Folders.FirstOrDefault(f => f.Id == folderId) ?? throw new CryptonException("Klasör bulunamadı.");
        if (targetFolderId == folderId) return;
        Guid? newParent;
        RaFolder? target = null;
        if (targetFolderId is Guid tid)
        {
            target = d.Folders.FirstOrDefault(f => f.Id == tid) ?? throw new CryptonException("Hedef klasör bulunamadı.");
            newParent = pos == DropPosition.Inside ? target.Id : target.ParentId;
        }
        else newParent = null;

        if (newParent is Guid np && d.GetSubtree(folderId).Contains(np))
            throw new CryptonException("Klasör kendi alt klasörüne taşınamaz.");

        var siblings = SiblingFolders(d, newParent).Where(f => f.Id != folderId).ToList();
        var index = siblings.Count;
        if (target != null && pos != DropPosition.Inside)
        {
            index = siblings.FindIndex(f => f.Id == target.Id);
            if (index < 0) index = siblings.Count;
            else if (pos == DropPosition.After) index++;
        }
        siblings.Insert(index, folder);
        folder.ParentId = newParent;
        for (var i = 0; i < siblings.Count; i++) siblings[i].SortOrder = i;
    }

    /// <summary>
    /// Bağlantıyı taşır. targetFolderId: bırakılan klasör (null = en üst düzey).
    /// anchorConnectionId verilirse bağlantı o bağlantının önüne/arkasına (onun klasöründe) yerleşir.
    /// </summary>
    public static void MoveConnection(RaData d, Guid connectionId, Guid? targetFolderId, Guid? anchorConnectionId = null, DropPosition pos = DropPosition.Inside)
    {
        var conn = d.Connections.FirstOrDefault(c => c.Id == connectionId) ?? throw new CryptonException("Bağlantı bulunamadı.");
        if (anchorConnectionId == connectionId) return;
        RaConnection? anchor = null;
        if (anchorConnectionId is Guid aid)
        {
            anchor = d.Connections.FirstOrDefault(c => c.Id == aid) ?? throw new CryptonException("Hedef bağlantı bulunamadı.");
            targetFolderId = anchor.FolderId;
        }
        if (targetFolderId is Guid tf && d.Folders.All(f => f.Id != tf)) throw new CryptonException("Hedef klasör bulunamadı.");

        var siblings = SiblingConnections(d, targetFolderId).Where(c => c.Id != connectionId).ToList();
        var index = siblings.Count;
        if (anchor != null)
        {
            index = siblings.FindIndex(c => c.Id == anchor.Id);
            if (index < 0) index = siblings.Count;
            else if (pos == DropPosition.After) index++;
        }
        siblings.Insert(index, conn);
        conn.FolderId = targetFolderId;
        for (var i = 0; i < siblings.Count; i++) siblings[i].SortOrder = i;
    }
}
