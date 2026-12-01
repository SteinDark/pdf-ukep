using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

public static class PdfUkepLocalTrust
{
    // Microsoft wincrypt.h: keep both chain objects and revocation data cache-only.
    const uint CacheOnlyUrls = 0x00000004, NoRootAutoUpdate = 0x00000100,
        NoAia = 0x00002000, RevocationExcludeRoot = 0x40000000,
        CacheOnlyRevocation = 0x80000000;
    const uint MaybeMissing = 0x00000020 /* untrusted root */ |
        0x00000040 /* unknown revocation */ | 0x00010000 /* partial chain */ |
        0x00020000 /* expired CTL */ | 0x01000000 /* offline revocation */;

    [StructLayout(LayoutKind.Sequential)]
    struct Usage { public uint count; public IntPtr oids; }
    [StructLayout(LayoutKind.Sequential)]
    struct Match { public uint type; public Usage usage; }
    [StructLayout(LayoutKind.Sequential)]
    struct ChainPara { public uint size; public Match requested; }
    [StructLayout(LayoutKind.Sequential)]
    struct ChainHead { public uint size, error, info; }
    [StructLayout(LayoutKind.Sequential)]
    struct PolicyPara { public uint size, flags; public IntPtr extra; }
    [StructLayout(LayoutKind.Sequential)]
    struct PolicyStatus { public uint size, error; public int chain, element; public IntPtr extra; }

    [DllImport("crypt32.dll", SetLastError=true)]
    static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr legacy, uint flags, IntPtr arg);
    [DllImport("crypt32.dll", SetLastError=true)]
    static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr cert, uint disposition, IntPtr output);
    [DllImport("crypt32.dll")]
    static extern bool CertCloseStore(IntPtr store, uint flags);
    [DllImport("crypt32.dll", SetLastError=true)]
    static extern bool CertGetCertificateChain(IntPtr engine, IntPtr cert, IntPtr time, IntPtr store,
        ref ChainPara para, uint flags, IntPtr reserved, out IntPtr chain);
    [DllImport("crypt32.dll", SetLastError=true)]
    static extern bool CertVerifyCertificateChainPolicy(IntPtr policy, IntPtr chain, ref PolicyPara para, ref PolicyStatus status);
    [DllImport("crypt32.dll")]
    static extern void CertFreeCertificateChain(IntPtr chain);

    public static string Classify(uint errors, uint policyError)
    {
        if (errors==0 && policyError==0) return "local";
        if (errors!=0 && (errors & ~MaybeMissing)==0 &&
            (policyError==0 || policyError==0x800B0109 || policyError==0x800B010A ||
             policyError==0x80092012 || policyError==0x80092013 || policyError==0x800B010E ||
             policyError==0x800B0101)) return "fallback";
        return (policyError==0 ? 0x800B010A : policyError).ToString("X8");
    }

    // Same signing-purpose rule documented for SignedCms.CheckSignature(false).
    public static string Evaluate(X509Certificate2 signer, X509Certificate2Collection embedded)
    {
        foreach (X509Extension ext in signer.Extensions)
        {
            if (ext.Oid.Value!="2.5.29.15") continue;
            var usage=new X509KeyUsageExtension(ext, ext.Critical).KeyUsages;
            if ((usage & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation))==0)
                return "800B0110";
        }
        IntPtr store=CertOpenStore(new IntPtr(2),0,IntPtr.Zero,0,IntPtr.Zero);
        if (store==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr chain=IntPtr.Zero;
        try
        {
            foreach (X509Certificate2 cert in embedded)
                if (!CertAddCertificateContextToStore(store,cert.Handle,4,IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());

            var para = new ChainPara { size=(uint)Marshal.SizeOf(typeof(ChainPara)) };
            uint flags=CacheOnlyUrls | NoRootAutoUpdate | NoAia | RevocationExcludeRoot | CacheOnlyRevocation;
            if (!CertGetCertificateChain(IntPtr.Zero,signer.Handle,IntPtr.Zero,store,
                ref para,flags,IntPtr.Zero,out chain))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var head=(ChainHead)Marshal.PtrToStructure(chain,typeof(ChainHead));
            var check=new PolicyPara { size=(uint)Marshal.SizeOf(typeof(PolicyPara)) };
            var status=new PolicyStatus { size=(uint)Marshal.SizeOf(typeof(PolicyStatus)) };
            if (!CertVerifyCertificateChainPolicy(new IntPtr(1),chain,ref check,ref status))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return Classify(head.error,status.error);
        }
        finally
        {
            if (chain!=IntPtr.Zero) CertFreeCertificateChain(chain);
            CertCloseStore(store,0);
            GC.KeepAlive(signer);
            GC.KeepAlive(embedded);
        }
    }
}
