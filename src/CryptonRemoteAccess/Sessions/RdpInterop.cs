using System.Runtime.InteropServices;
using Microsoft.Win32;
using WinForms = System.Windows.Forms;

namespace Crypton.RemoteAccess.App.Sessions;

/// <summary>
/// Microsoft Uzak Masaüstü ActiveX denetimini (mstscax.dll) barındırır. Windows'un kendi RDP istemcisidir;
/// ek bir kütüphane gerekmez. Özellikler IDispatch (dynamic) üzerinden ayarlanır.
/// </summary>
public sealed class RdpAxHost : WinForms.AxHost
{
    private static readonly string[] ProgIds = { "MsTscAx.MsTscAx.10", "MsTscAx.MsTscAx.9", "MsTscAx.MsTscAx.8", "MsTscAx.MsTscAx.7" };

    public RdpAxHost() : base(ResolveClsid()) { }

    public object? Ocx => GetOcx();

    public static bool IsAvailable(out string clsid)
    {
        clsid = "";
        foreach (var p in ProgIds)
        {
            using var k = Registry.ClassesRoot.OpenSubKey(p + "\\CLSID");
            if (k?.GetValue(null) is string s && Guid.TryParse(s, out var g))
            {
                clsid = g.ToString();
                return true;
            }
        }
        return false;
    }

    private static string ResolveClsid() =>
        IsAvailable(out var c) ? c : throw new InvalidOperationException("Windows Uzak Masaüstü istemci bileşeni (mstscax.dll) bulunamadı.");
}

/// <summary>Betiklenemeyen arayüz: parola yalnızca bu yolla (bellekte) verilir.</summary>
[ComImport, Guid("C1E6743A-41C1-4A74-832A-0DD06C1C7A0E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMsTscNonScriptable
{
    void set_ClearTextPassword([MarshalAs(UnmanagedType.BStr)] string value);
}

/// <summary>
/// IMsRdpClientNonScriptable3 (mstsax.idl). Yöntem sırası vtable sırasıdır; değiştirilmemelidir.
/// Testlerde EnableCredSspSupport yaz/oku turu ile sıranın doğruluğu sınanır.
/// </summary>
[ComImport, Guid("B3378D90-0728-45C7-8ED7-B6159FB92219"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMsRdpClientNonScriptable3
{
    // IMsTscNonScriptable
    void set_ClearTextPassword([MarshalAs(UnmanagedType.BStr)] string value);
    void set_PortablePassword([MarshalAs(UnmanagedType.BStr)] string value);
    [return: MarshalAs(UnmanagedType.BStr)] string get_PortablePassword();
    void set_PortableSalt([MarshalAs(UnmanagedType.BStr)] string value);
    [return: MarshalAs(UnmanagedType.BStr)] string get_PortableSalt();
    void set_BinaryPassword([MarshalAs(UnmanagedType.BStr)] string value);
    [return: MarshalAs(UnmanagedType.BStr)] string get_BinaryPassword();
    void set_BinarySalt([MarshalAs(UnmanagedType.BStr)] string value);
    [return: MarshalAs(UnmanagedType.BStr)] string get_BinarySalt();
    void ResetPassword();
    // IMsRdpClientNonScriptable
    void NotifyRedirectDeviceChange(IntPtr wParam, IntPtr lParam);
    void SendKeys(int numKeys, IntPtr pbArrayKeyUp, IntPtr plKeyData);
    // IMsRdpClientNonScriptable2
    void set_UIParentWindowHandle(IntPtr value);
    IntPtr get_UIParentWindowHandle();
    // IMsRdpClientNonScriptable3
    void set_ShowRedirectionWarningDialog([MarshalAs(UnmanagedType.VariantBool)] bool value);
    [return: MarshalAs(UnmanagedType.VariantBool)] bool get_ShowRedirectionWarningDialog();
    void set_PromptForCredentials([MarshalAs(UnmanagedType.VariantBool)] bool value);
    [return: MarshalAs(UnmanagedType.VariantBool)] bool get_PromptForCredentials();
    void set_NegotiateSecurityLayer([MarshalAs(UnmanagedType.VariantBool)] bool value);
    [return: MarshalAs(UnmanagedType.VariantBool)] bool get_NegotiateSecurityLayer();
    void set_EnableCredSspSupport([MarshalAs(UnmanagedType.VariantBool)] bool value);
    [return: MarshalAs(UnmanagedType.VariantBool)] bool get_EnableCredSspSupport();
}

internal static class RdpEvents
{
    /// <summary>IMsTscAxEvents dispinterface.</summary>
    public static readonly Guid Iid = new("336D5562-EFA8-482E-8CB3-C5C0FC7A7DB6");
    public const int OnConnecting = 1;
    public const int OnConnected = 2;
    public const int OnLoginComplete = 3;
    public const int OnDisconnected = 4;
    public const int OnFatalError = 10;
}
