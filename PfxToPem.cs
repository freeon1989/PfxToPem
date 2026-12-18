using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("PfxToPem")]
[assembly: AssemblyDescription("Portable PKCS#12 (PFX/P12) to PEM converter")]
[assembly: AssemblyCompany("freeon1989")]
[assembly: AssemblyProduct("PfxToPem")]
[assembly: AssemblyCopyright("Copyright © 2026 freeon1989")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]
[assembly: AssemblyInformationalVersion("1.2.0")]
[assembly: ComVisible(false)]

namespace PfxPem
{
  static class Converter
  {
    internal static readonly string[] Modes = {
      "Сертификат (PEM)",
      "Сертификат + цепочка (PEM)",
      "Приватный ключ (PKCS#8 PEM)",
      "Сертификат + цепочка + ключ (PEM)",
      "Только цепочка CA (PEM)",
      "TLS: сертификат + RSA-ключ (PKCS#1, 2048+ бит)",
      "TLS: сертификат + цепочка + RSA-ключ (PKCS#1)",
      "TLS: сертификат + RSA-ключ (PKCS#8, 2048+ бит)"
    };
    public static bool IncludesKey(int mode) { return mode == 2 || mode == 3 || IsTls(mode); }
    public static bool IsTls(int mode) { return mode >= 5 && mode <= 7; }
    static bool IsCA(X509Certificate2 c) {
      foreach (X509Extension ext in c.Extensions) {
        if (ext.Oid.Value == "2.5.29.19") {
          try {
            var bc = new X509BasicConstraintsExtension(ext, ext.Critical);
            return bc.CertificateAuthority;
          } catch (CryptographicException) { return false; }
        }
      }
      return false;
    }
    static string Pem(string label, byte[] bytes) {
      var sb = new StringBuilder();
      sb.Append("-----BEGIN ").Append(label).Append("-----\n");
      string b64 = Convert.ToBase64String(bytes);
      for (int i=0; i<b64.Length; i+=64) sb.Append(b64.Substring(i, Math.Min(64,b64.Length-i))).Append("\n");
      sb.Append("-----END ").Append(label).Append("-----\n");
      return sb.ToString();
    }
    static byte[] Join(params byte[][] arrays) {
      int length=arrays.Sum(a=>a.Length);
      byte[] r = new byte[length];
      int p=0; foreach (var a in arrays) { Buffer.BlockCopy(a,0,r,p,a.Length); p+=a.Length; }
      return r;
    }
    static byte[] Tlv(byte tag, byte[] val) {
      var h = new List<byte>(); h.Add(tag);
      if (val.Length < 128) h.Add((byte)val.Length);
      else {
        var l = new List<byte>(); int n=val.Length;
        while(n>0) { l.Insert(0,(byte)(n&255)); n>>=8; }
        h.Add((byte)(0x80|l.Count)); h.AddRange(l);
      }
      return Join(h.ToArray(),val);
    }
    static byte[] Seq(params byte[][] v) { return Tlv(0x30,Join(v)); }
    static byte[] Int(byte[] b) {
      if (b==null || b.Length==0) throw new CryptographicException("Ключ имеет неполные параметры.");
      int i=0; while(i<b.Length-1 && b[i]==0) i++;
      byte[] v=b.Skip(i).ToArray();
      if((v[0]&0x80)!=0) v=Join(new byte[]{0},v);
      return Tlv(0x02,v);
    }
    static byte[] Octet(byte[] b) { return Tlv(4,b); }
    static byte[] Oid(string oid) {
      var vals=oid.Split('.').Select(x=>UInt64.Parse(x)).ToArray();
      if (vals.Length<2) throw new CryptographicException("Неверный OID.");
      var parts=new List<byte>(); var nums=new List<ulong>{vals[0]*40+vals[1]}; nums.AddRange(vals.Skip(2));
      foreach(ulong value in nums) {
        ulong n=value; var tmp=new List<byte>{(byte)(n&127)};
        while((n>>=7)>0) tmp.Insert(0,(byte)((n&127)|128));
        parts.AddRange(tmp);
      }
      return Tlv(6,parts.ToArray());
    }
    // TLS-specific: validate RSA size and prove that the private key signs with the certificate public key.
    static byte[] ExportTlsPrivate(X509Certificate2 cert, bool pkcs8) {
      using (RSA priv = RSACertificateExtensions.GetRSAPrivateKey(cert))
      using (RSA pub = RSACertificateExtensions.GetRSAPublicKey(cert)) {
        if (priv == null || pub == null) throw new CryptographicException("Для этого режима требуется сертификат с приватным ключом RSA.");
        if (priv.KeySize < 2048) throw new CryptographicException("Недостаточная длина ключа RSA: " + priv.KeySize + " бит. Требуется не менее 2048 бит.");
        byte[] challenge = Encoding.UTF8.GetBytes("PFX-PEM TLS key verification");
        byte[] signature = priv.SignData(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (!pub.VerifyData(challenge,signature,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1))
          throw new CryptographicException("Закрытый ключ не соответствует открытому ключу сертификата.");
        var rcng = priv as RSACng;
        if (rcng != null) {
          // The PFX is imported as an explicitly exportable ephemeral key.
          try { rcng.Key.SetProperty(new CngProperty("Export Policy",BitConverter.GetBytes(3),CngPropertyOptions.None)); }
          catch (CryptographicException) { }
        }
        RSAParameters p=priv.ExportParameters(true);
        try {
          byte[] pkcs1=Seq(Int(new byte[]{0}),Int(p.Modulus),Int(p.Exponent),Int(p.D),Int(p.P),Int(p.Q),Int(p.DP),Int(p.DQ),Int(p.InverseQ));
          if(!pkcs8) return pkcs1;
          try { return Seq(Int(new byte[]{0}),Seq(Oid("1.2.840.113549.1.1.1"),new byte[]{5,0}),Octet(pkcs1)); }
          finally { Array.Clear(pkcs1,0,pkcs1.Length); }
        } finally {
          foreach(var v in new[]{p.D,p.P,p.Q,p.DP,p.DQ,p.InverseQ}) if(v!=null) Array.Clear(v,0,v.Length);
        }
      }
    }
    static byte[] ExportPrivate(X509Certificate2 cert) {
      using (RSA rsa = RSACertificateExtensions.GetRSAPrivateKey(cert)) {
        if (rsa != null) {
          var rcng = rsa as RSACng;
          if (rcng != null) {
            try { rcng.Key.SetProperty(new CngProperty("Export Policy",BitConverter.GetBytes(3),CngPropertyOptions.None)); return rcng.Key.Export(CngKeyBlobFormat.Pkcs8PrivateBlob); }
            catch (CryptographicException) { }
          }
          var p = rsa.ExportParameters(true);
          try {
            byte[] pkcs1=Seq(Int(new byte[]{0}),Int(p.Modulus),Int(p.Exponent),Int(p.D),Int(p.P),Int(p.Q),Int(p.DP),Int(p.DQ),Int(p.InverseQ));
            try {
              return Seq(Int(new byte[]{0}),Seq(Oid("1.2.840.113549.1.1.1"),new byte[]{5,0}),Octet(pkcs1));
            } finally { Array.Clear(pkcs1,0,pkcs1.Length); }
          } finally {
            foreach(var v in new[]{p.D,p.P,p.Q,p.DP,p.DQ,p.InverseQ}) if(v!=null) Array.Clear(v,0,v.Length);
          }
        }
      }
      using (ECDsa ec = ECDsaCertificateExtensions.GetECDsaPrivateKey(cert)) {
        if (ec != null) {
          var cng = ec as ECDsaCng;
          if (cng != null) {
            try { cng.Key.SetProperty(new CngProperty("Export Policy",BitConverter.GetBytes(3),CngPropertyOptions.None)); return cng.Key.Export(CngKeyBlobFormat.Pkcs8PrivateBlob); }
            catch (CryptographicException) { }
          }
          // Fallback for ordinary named-curve ECDSA keys.
          ECParameters p = ec.ExportParameters(true);
          try {
            if (String.IsNullOrEmpty(p.Curve.Oid.Value)) throw new CryptographicException("Ключ EC имеет неподдерживаемые параметры кривой.");
            byte[] point=Join(new byte[]{0,4},p.Q.X,p.Q.Y);
            byte[] sec1=Seq(Int(new byte[]{1}),Octet(p.D),Tlv(0xA1,Tlv(3,point)));
            try { return Seq(Int(new byte[]{0}),Seq(Oid("1.2.840.10045.2.1"),Oid(p.Curve.Oid.Value)),Octet(sec1)); }
            finally { Array.Clear(sec1,0,sec1.Length); }
          } finally { if(p.D!=null) Array.Clear(p.D,0,p.D.Length); }
        }
      }
      throw new CryptographicException("Тип приватного ключа не поддерживается (поддерживаются RSA и ECDSA).");
    }
    public static string ConvertFile(string path,string password,int mode) {
      if(mode<0 || mode>=Modes.Length) throw new ArgumentOutOfRangeException("mode");
      var col = new X509Certificate2Collection();
      try {
        // EphemeralKeySet (32) prevents persisting imported private keys to a Windows store.
        col.Import(path,password,X509KeyStorageFlags.Exportable | (X509KeyStorageFlags)32);
        var all=col.Cast<X509Certificate2>().GroupBy(c=>c.Thumbprint).Select(g=>g.OrderByDescending(c=>c.HasPrivateKey).First()).ToList();
        if(all.Count==0) throw new InvalidDataException("В PFX не найдено сертификатов.");
        var ca=all.Where(IsCA).ToList();
        var withKey=all.Where(c=>c.HasPrivateKey).ToList();
        X509Certificate2 leaf=null;
        if(mode!=4){
          if (withKey.Count>1) throw new InvalidDataException("В контейнере несколько разных приватных ключей. Используйте PFX с одним ключом.");
          if(withKey.Count==1) leaf=withKey[0];
          else {
            var leaves=all.Where(c=>!IsCA(c)).ToList();
            if(leaves.Count==1) leaf=leaves[0];
            else if(all.Count==1) leaf=all[0];
            else throw new InvalidDataException("Невозможно однозначно определить основной сертификат.");
          }
        }
        var result=new StringBuilder();
        if(mode==0 || mode==1 || mode==3 || IsTls(mode)) result.Append(Pem("CERTIFICATE",leaf.RawData));
        if(mode==1 || mode==3 || mode==4 || mode==6) {
          var remaining = ca.Where(c=>leaf==null || c.Thumbprint!=leaf.Thumbprint).ToList();
          // Prefer the issuer order when leaf and its chain are included.
          if(leaf!=null) {
            var current=leaf;
            while(remaining.Count>0) {
              var issuer=remaining.FirstOrDefault(c=>c.SubjectName.RawData.SequenceEqual(current.IssuerName.RawData));
              if(issuer==null) break;
              if(mode!=6 || !issuer.SubjectName.RawData.SequenceEqual(issuer.IssuerName.RawData)) result.Append(Pem("CERTIFICATE",issuer.RawData));
              remaining.Remove(issuer); current=issuer;
            }
          }
          if(mode!=6) foreach(var c in remaining) result.Append(Pem("CERTIFICATE",c.RawData));
          if(mode==4 && result.Length==0) throw new InvalidDataException("В PFX не найдены сертификаты CA.");
        }
        if(IncludesKey(mode)) {
          if(leaf==null || !leaf.HasPrivateKey) throw new InvalidDataException("В PFX не найден приватный ключ.");
          byte[] key=IsTls(mode) ? ExportTlsPrivate(leaf,mode==7) : ExportPrivate(leaf);
          try { result.Append(Pem(mode==5 || mode==6 ? "RSA PRIVATE KEY" : "PRIVATE KEY",key)); }
          finally { Array.Clear(key,0,key.Length); }
        }
        return result.ToString();
      } finally { foreach(X509Certificate2 c in col) c.Dispose(); }
    }
  }

  static class Theme
  {
    public static readonly Color Obsidian = Color.FromArgb(11, 14, 20);
    public static readonly Color Panel = Color.FromArgb(17, 22, 34);
    public static readonly Color Input = Color.FromArgb(17, 22, 34);
    public static readonly Color Amber = Color.FromArgb(245, 158, 11);
    public static readonly Color AmberBright = Color.FromArgb(255, 176, 32);
    public static readonly Color AmberDeep = Color.FromArgb(180, 98, 8);
    public static readonly Color Cyan = Color.FromArgb(34, 211, 238);
    public static readonly Color Text = Color.FromArgb(236, 241, 247);
    public static readonly Color Muted = Color.FromArgb(154, 168, 188);
    public static readonly Color Border = Color.FromArgb(42, 58, 82);
    public static readonly Color Danger = Color.FromArgb(251, 113, 133);
    public static readonly Color LogText = Color.FromArgb(186, 230, 236);
    public static readonly Color Ink = Color.FromArgb(22, 14, 4);
  }

  static class Native
  {
    public const int WM_PAINT = 0x000F;
    public const int WM_ERASEBKGND = 0x0014;
    public const int WM_CTLCOLORLISTBOX = 0x0134;
    // DWMWA_USE_IMMERSIVE_DARK_MODE. 20 is the documented value; 19 is the pre-20H1 value.
    public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    public const int DWMWA_USE_IMMERSIVE_DARK_MODE_OLD = 19;
    public const int DWMWA_BORDER_COLOR = 34;
    public const int DWMWA_CAPTION_COLOR = 35;
    public const int DWMWA_TEXT_COLOR = 36;

    [DllImport("dwmapi.dll")]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    public static extern int SetWindowTheme(IntPtr hwnd, string subAppName, string subIdList);

    [DllImport("user32.dll")]
    public static extern IntPtr BeginPaint(IntPtr hwnd, IntPtr paint);

    [DllImport("user32.dll")]
    public static extern bool EndPaint(IntPtr hwnd, IntPtr paint);

    [DllImport("gdi32.dll")]
    public static extern IntPtr CreateSolidBrush(int color);

    [DllImport("gdi32.dll")]
    public static extern bool DeleteObject(IntPtr handle);

    public static int ColorRef(Color color)
    {
      return color.R | (color.G << 8) | (color.B << 16);
    }
  }

  static class Chrome
  {
    public static GraphicsPath RoundRect(Rectangle bounds, int radius)
    {
      GraphicsPath path = new GraphicsPath();
      int d = radius * 2;
      if (d > bounds.Width) d = bounds.Width;
      if (d < 2) d = 2;
      if (d > bounds.Height) d = bounds.Height;
      path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
      path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
      path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
      path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
      path.CloseFigure();
      return path;
    }
  }

  sealed class BufferedPanel : Panel
  {
    public BufferedPanel()
    {
      DoubleBuffered = true;
      BackColor = Theme.Obsidian;
    }
  }

  sealed class NeonButton : Button
  {
    bool hot;
    bool pressed;
    public bool Primary;

    public NeonButton()
    {
      SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
      UpdateStyles();
      FlatStyle = FlatStyle.Flat;
      FlatAppearance.BorderSize = 0;
      FlatAppearance.MouseOverBackColor = Theme.Obsidian;
      FlatAppearance.MouseDownBackColor = Theme.Obsidian;
      UseVisualStyleBackColor = false;
      BackColor = Theme.Obsidian;
      ForeColor = Theme.Text;
      Cursor = Cursors.Hand;
      TabStop = true;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
      e.Graphics.Clear(Theme.Obsidian);
    }

    protected override void OnEnabledChanged(EventArgs e)
    {
      base.OnEnabledChanged(e);
      Invalidate();
    }

    protected override void OnMouseEnter(EventArgs e)
    {
      hot = true;
      Invalidate();
      base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
      hot = false;
      pressed = false;
      Invalidate();
      base.OnMouseLeave(e);
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
      pressed = true;
      Invalidate();
      base.OnMouseDown(e);
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
      pressed = false;
      Invalidate();
      base.OnMouseUp(e);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
      Graphics g = e.Graphics;
      g.Clear(Theme.Obsidian);
      if (Width < 4 || Height < 4) return;
      g.SmoothingMode = SmoothingMode.AntiAlias;
      Rectangle bounds = new Rectangle(0, 0, Width - 1, Height - 1);
      Color fill;
      Color border;
      Color text;
      if (!Enabled)
      {
        fill = Color.FromArgb(28, 32, 42);
        border = Color.FromArgb(46, 54, 68);
        text = Color.FromArgb(120, 128, 142);
      }
      else if (Primary)
      {
        fill = pressed ? Theme.AmberDeep : (hot ? Theme.AmberBright : Theme.Amber);
        border = Theme.AmberBright;
        text = Theme.Ink;
      }
      else
      {
        fill = pressed ? Color.FromArgb(12, 16, 26) : (hot ? Color.FromArgb(24, 34, 50) : Theme.Panel);
        border = hot ? Theme.Cyan : Theme.Border;
        text = hot ? Theme.Cyan : Theme.Text;
      }
      using (GraphicsPath path = Chrome.RoundRect(bounds, 7))
      using (SolidBrush brush = new SolidBrush(fill))
      using (Pen pen = new Pen(border))
      {
        g.FillPath(brush, path);
        g.DrawPath(pen, path);
      }
      TextRenderer.DrawText(g, Text, Font, bounds, text, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
      if (Focused && Enabled)
      {
        Rectangle inner = new Rectangle(4, 4, Width - 9, Height - 9);
        using (Pen focus = new Pen(Primary ? Theme.Ink : Theme.Cyan))
        using (GraphicsPath path = Chrome.RoundRect(inner, 5))
          g.DrawPath(focus, path);
      }
    }
  }

  sealed class NeonField : Panel
  {
    public readonly TextBox Box;
    bool hot;

    public NeonField()
    {
      SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
      UpdateStyles();
      BackColor = Theme.Input;
      Box = new TextBox();
      Box.BorderStyle = BorderStyle.None;
      Box.BackColor = Theme.Input;
      Box.ForeColor = Theme.Text;
      Box.Font = new Font("Segoe UI", 11f);
      Controls.Add(Box);
      Box.GotFocus += delegate { hot = true; Invalidate(); };
      Box.LostFocus += delegate { hot = false; Invalidate(); };
      MouseDown += delegate { Box.Focus(); };
    }

    public bool Password
    {
      get { return Box.UseSystemPasswordChar; }
      set { Box.UseSystemPasswordChar = value; }
    }

    protected override void OnSizeChanged(EventArgs e)
    {
      base.OnSizeChanged(e);
      PlaceBox();
    }

    void PlaceBox()
    {
      int preferred = Box.PreferredHeight;
      Box.Height = preferred;
      Box.Location = new Point(12, Math.Max(0, (Height - preferred) / 2));
      Box.Width = Math.Max(8, Width - 24);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
      e.Graphics.Clear(Theme.Input);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
      e.Graphics.Clear(Theme.Input);
      if (Width < 2 || Height < 2) return;
      Color border = (hot || Box.Focused) ? Theme.Cyan : Theme.Border;
      using (Pen pen = new Pen(border))
        e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
      if (hot || Box.Focused)
      {
        using (SolidBrush accent = new SolidBrush(Theme.Cyan))
          e.Graphics.FillRectangle(accent, 0, 0, 2, Height);
      }
    }
  }

  sealed class NeonCheck : CheckBox
  {
    public NeonCheck()
    {
      SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
      UpdateStyles();
      AutoSize = false;
      BackColor = Theme.Obsidian;
      ForeColor = Theme.Text;
      Cursor = Cursors.Hand;
      Font = new Font("Segoe UI", 9.5f);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
      e.Graphics.Clear(Theme.Obsidian);
    }

    protected override void OnCheckedChanged(EventArgs e)
    {
      base.OnCheckedChanged(e);
      Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
      Graphics g = e.Graphics;
      g.Clear(Theme.Obsidian);
      g.SmoothingMode = SmoothingMode.AntiAlias;
      int box = 16;
      Rectangle mark = new Rectangle(1, (Height - box) / 2, box, box);
      Color fill = Checked ? Theme.Amber : Theme.Input;
      Color border = Checked ? Theme.AmberBright : (Focused ? Theme.Cyan : Theme.Border);
      using (SolidBrush brush = new SolidBrush(fill))
        g.FillRectangle(brush, mark);
      using (Pen pen = new Pen(border))
        g.DrawRectangle(pen, mark);
      if (Checked)
      {
        using (Pen pen = new Pen(Theme.Ink, 2f))
        {
          g.DrawLines(pen, new Point[] {
            new Point(mark.X + 3, mark.Y + 8),
            new Point(mark.X + 6, mark.Y + 12),
            new Point(mark.X + 13, mark.Y + 4)
          });
        }
      }
      Rectangle text = new Rectangle(mark.Right + 8, 0, Math.Max(0, Width - mark.Right - 8), Height);
      TextRenderer.DrawText(g, Text, Font, text, ForeColor, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }
  }

  sealed class NeonCombo : ComboBox
  {
    IntPtr paintBuffer;
    IntPtr listBrush;
    bool hot;

    public NeonCombo()
    {
      DrawMode = DrawMode.OwnerDrawFixed;
      DropDownStyle = ComboBoxStyle.DropDownList;
      FlatStyle = FlatStyle.Flat;
      BackColor = Theme.Input;
      ForeColor = Theme.Text;
      Font = new Font("Segoe UI", 10f);
      ItemHeight = 28;
      IntegralHeight = false;
      paintBuffer = Marshal.AllocHGlobal(128);
    }

    protected override void Dispose(bool disposing)
    {
      if (paintBuffer != IntPtr.Zero)
      {
        Marshal.FreeHGlobal(paintBuffer);
        paintBuffer = IntPtr.Zero;
      }
      if (listBrush != IntPtr.Zero)
      {
        Native.DeleteObject(listBrush);
        listBrush = IntPtr.Zero;
      }
      base.Dispose(disposing);
    }

    protected override void OnHandleCreated(EventArgs e)
    {
      base.OnHandleCreated(e);
      try { Native.SetWindowTheme(Handle, "", ""); }
      catch (Exception) { }
    }

    protected override void OnMouseEnter(EventArgs e)
    {
      hot = true;
      Invalidate();
      base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
      hot = false;
      Invalidate();
      base.OnMouseLeave(e);
    }

    protected override void OnGotFocus(EventArgs e)
    {
      base.OnGotFocus(e);
      Invalidate();
    }

    protected override void OnLostFocus(EventArgs e)
    {
      base.OnLostFocus(e);
      Invalidate();
    }

    protected override void OnSelectedIndexChanged(EventArgs e)
    {
      base.OnSelectedIndexChanged(e);
      Invalidate();
    }

    public void FitDropDown()
    {
      int width = Width;
      foreach (object item in Items)
      {
        int itemWidth = TextRenderer.MeasureText(item.ToString(), Font).Width + 32;
        if (itemWidth > width) width = itemWidth;
      }
      DropDownWidth = width;
      int count = Items.Count < 1 ? 1 : (Items.Count > 8 ? 8 : Items.Count);
      DropDownHeight = ItemHeight * count + 2;
    }

    protected override void OnDrawItem(DrawItemEventArgs e)
    {
      if (e.Index < 0 || e.Index >= Items.Count) return;
      bool selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
      Color background = selected ? Color.FromArgb(42, 32, 14) : Theme.Input;
      Color foreground = selected ? Theme.AmberBright : Theme.Text;
      using (SolidBrush brush = new SolidBrush(background))
        e.Graphics.FillRectangle(brush, e.Bounds);
      if (selected)
      {
        using (SolidBrush bar = new SolidBrush(Theme.Amber))
          e.Graphics.FillRectangle(bar, e.Bounds.X, e.Bounds.Y, 3, e.Bounds.Height);
      }
      Rectangle text = new Rectangle(e.Bounds.X + 12, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 16), e.Bounds.Height);
      TextRenderer.DrawText(e.Graphics, GetItemText(Items[e.Index]), e.Font, text, foreground, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }

    protected override void WndProc(ref Message m)
    {
      if (m.Msg == Native.WM_CTLCOLORLISTBOX)
      {
        if (listBrush == IntPtr.Zero) listBrush = Native.CreateSolidBrush(Native.ColorRef(Theme.Input));
        if (listBrush != IntPtr.Zero)
        {
          m.Result = listBrush;
          return;
        }
      }
      if (m.Msg == Native.WM_ERASEBKGND)
      {
        m.Result = (IntPtr)1;
        return;
      }
      if (m.Msg == Native.WM_PAINT)
      {
        PaintClosed();
        return;
      }
      base.WndProc(ref m);
    }

    void PaintClosed()
    {
      if (paintBuffer == IntPtr.Zero) return;
      IntPtr hdc = Native.BeginPaint(Handle, paintBuffer);
      try
      {
        if (hdc == IntPtr.Zero) return;
        using (Graphics g = Graphics.FromHdc(hdc))
        {
          g.Clear(Theme.Input);
          if (Width < 2 || Height < 2) return;
          string caption = SelectedIndex >= 0 ? GetItemText(Items[SelectedIndex]) : "";
          Rectangle text = new Rectangle(12, 0, Math.Max(8, Width - 36), Height);
          TextRenderer.DrawText(g, caption, Font, text, Theme.Text, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
          Color border = (Focused || hot) ? Theme.Cyan : Theme.Border;
          using (Pen pen = new Pen(border))
            g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
          if (Focused || hot)
          {
            using (SolidBrush accent = new SolidBrush(Theme.Cyan))
              g.FillRectangle(accent, 0, 0, 2, Height);
          }
          int mid = Height / 2;
          int tip = Width - 18;
          g.SmoothingMode = SmoothingMode.AntiAlias;
          using (Pen chevron = new Pen((Focused || hot) ? Theme.Cyan : Theme.Muted, 1.7f))
          {
            g.DrawLines(chevron, new Point[] {
              new Point(tip - 5, mid - 2),
              new Point(tip, mid + 3),
              new Point(tip + 5, mid - 2)
            });
          }
        }
      }
      finally
      {
        if (hdc != IntPtr.Zero) Native.EndPaint(Handle, paintBuffer);
      }
    }
  }

  sealed class FramePanel : Panel
  {
    public FramePanel()
    {
      SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
      UpdateStyles();
      BackColor = Theme.Input;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
      e.Graphics.Clear(BackColor);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
      e.Graphics.Clear(BackColor);
      if (Width < 2 || Height < 2) return;
      using (Pen pen = new Pen(Theme.Border))
        e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
    }
  }

  sealed class NeonLog : TextBox
  {
    public NeonLog()
    {
      Multiline = true;
      ReadOnly = true;
      BorderStyle = BorderStyle.None;
      ScrollBars = ScrollBars.Vertical;
      WordWrap = true;
      TabStop = false;
      Font = new Font("Consolas", 9.5f);
      ApplyColors();
    }

    void ApplyColors()
    {
      BackColor = Theme.Input;
      ForeColor = Theme.LogText;
    }

    protected override void OnHandleCreated(EventArgs e)
    {
      base.OnHandleCreated(e);
      ApplyColors();
      try { Native.SetWindowTheme(Handle, "DarkMode_Explorer", null); }
      catch (Exception) { }
    }

    protected override void OnReadOnlyChanged(EventArgs e)
    {
      base.OnReadOnlyChanged(e);
      ApplyColors();
    }
  }

  sealed class MainForm : Form
  {
    const string HeroineResource = "PfxPem.heroine_bg.jpg";
    BufferedPanel shell;
    TextBox input;
    TextBox password;
    NeonCombo mode;
    Label info;
    Label status;
    NeonButton run;
    NeonLog log;
    Bitmap heroine;
    Bitmap backdrop;
    int backdropW;
    int backdropH;
    int backdropShell;

    public MainForm()
    {
      SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
      UpdateStyles();
      AutoScaleMode = AutoScaleMode.None;
      Font = new Font("Segoe UI", 10f);
      BackColor = Theme.Obsidian;
      ForeColor = Theme.Text;
      Text = "PFX → PEM  ·  TLS v1.2";
      StartPosition = FormStartPosition.CenterScreen;
      ShowIcon = true;
      shell = new BufferedPanel();
      Controls.Add(shell);
      BuildUi();
      LoadHeroine();
      ClientSize = new Size(1160, 760);
      MinimumSize = new Size(1000, 720);
      LayoutShell();
      AllowDrop = true;
      EnableDrop(this);
    }

    void BuildUi()
    {
      shell.SuspendLayout();
      TableLayoutPanel root = Grid(1);
      root.Padding = new Padding(28, 16, 32, 16);
      root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
      root.RowCount = 11;
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 90));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 20));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 20));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 20));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 18));
      root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute, 58));
      shell.Controls.Add(root);

      root.Controls.Add(BuildHeader(), 0, 0);
      root.Controls.Add(Caption("Исходный контейнер"), 0, 1);

      NeonField fileField = new NeonField();
      input = fileField.Box;
      NeonButton browse = new NeonButton();
      browse.Text = "Обзор…";
      browse.Font = new Font("Segoe UI Semibold", 9.5f);
      browse.Click += OnBrowse;
      root.Controls.Add(Pair(fileField, browse), 0, 2);

      root.Controls.Add(Caption("Пароль контейнера"), 0, 3);
      NeonField passField = new NeonField();
      passField.Password = true;
      password = passField.Box;
      NeonCheck show = new NeonCheck();
      show.Text = "Показать";
      show.CheckedChanged += delegate { password.UseSystemPasswordChar = !show.Checked; };
      root.Controls.Add(Pair(passField, show), 0, 4);

      root.Controls.Add(Caption("Режим экспорта"), 0, 5);
      mode = new NeonCombo();
      mode.Margin = new Padding(0, 4, 0, 4);
      mode.Dock = DockStyle.Fill;
      mode.Items.AddRange(Converter.Modes);
      mode.SelectedIndexChanged += delegate { UpdateInfo(); };
      mode.SelectedIndex = 5;
      mode.FitDropDown();
      root.Controls.Add(mode, 0, 6);

      info = new Label();
      info.Dock = DockStyle.Fill;
      info.AutoSize = false;
      info.BackColor = Theme.Obsidian;
      info.Font = new Font("Segoe UI", 9f);
      info.TextAlign = ContentAlignment.MiddleLeft;
      info.Margin = new Padding(0);
      root.Controls.Add(info, 0, 7);
      UpdateInfo();

      root.Controls.Add(Caption("Журнал"), 0, 8);
      FramePanel logHost = new FramePanel();
      logHost.Dock = DockStyle.Fill;
      logHost.Padding = new Padding(10, 8, 6, 8);
      logHost.Margin = new Padding(0, 0, 0, 4);
      log = new NeonLog();
      log.Dock = DockStyle.Fill;
      log.Text = "Готов к конвертации";
      logHost.Controls.Add(log);
      root.Controls.Add(logHost, 0, 9);

      TableLayoutPanel bottom = Grid(2);
      bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
      bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 196f));
      bottom.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
      status = new Label();
      status.Text = "Готов к конвертации";
      status.Dock = DockStyle.Fill;
      status.AutoSize = false;
      status.AutoEllipsis = true;
      status.TextAlign = ContentAlignment.MiddleLeft;
      status.ForeColor = Theme.Muted;
      status.BackColor = Theme.Obsidian;
      status.Font = new Font("Segoe UI", 9.5f);
      status.Margin = new Padding(0, 0, 12, 0);
      run = new NeonButton();
      run.Text = "Конвертировать";
      run.Primary = true;
      run.Dock = DockStyle.Fill;
      run.Margin = new Padding(0, 8, 0, 4);
      run.Font = new Font("Segoe UI Semibold", 10.5f);
      run.Click += OnConvert;
      bottom.Controls.Add(status, 0, 0);
      bottom.Controls.Add(run, 1, 0);
      root.Controls.Add(bottom, 0, 10);
      AcceptButton = run;
      shell.ResumeLayout(true);
    }

    Panel BuildHeader()
    {
      Panel header = new Panel();
      header.Dock = DockStyle.Fill;
      header.BackColor = Theme.Obsidian;
      header.Margin = new Padding(0);
      Label kicker = new Label();
      kicker.Text = "TLS CONVERTER";
      kicker.AutoSize = true;
      kicker.ForeColor = Theme.Cyan;
      kicker.BackColor = Theme.Obsidian;
      kicker.Font = new Font("Segoe UI Semibold", 8.5f);
      kicker.Location = new Point(0, 4);
      Label title = new Label();
      title.Text = "PFX  →  PEM";
      title.AutoSize = true;
      title.ForeColor = Theme.Text;
      title.BackColor = Theme.Obsidian;
      title.Font = new Font("Segoe UI Semibold", 22f);
      title.Location = new Point(0, 22);
      Label sub = new Label();
      sub.Text = "Локально  ·  без хранилища Windows  ·  v1.2";
      sub.AutoSize = true;
      sub.ForeColor = Theme.Muted;
      sub.BackColor = Theme.Obsidian;
      sub.Font = new Font("Segoe UI", 9f);
      sub.Location = new Point(1, 64);
      header.Controls.Add(kicker);
      header.Controls.Add(title);
      header.Controls.Add(sub);
      return header;
    }

    static Label Caption(string text)
    {
      Label label = new Label();
      label.Text = text;
      label.Dock = DockStyle.Fill;
      label.AutoSize = false;
      label.ForeColor = Theme.Muted;
      label.BackColor = Theme.Obsidian;
      label.Font = new Font("Segoe UI Semibold", 8.5f);
      label.TextAlign = ContentAlignment.BottomLeft;
      label.Margin = new Padding(0);
      return label;
    }

    static TableLayoutPanel Grid(int columns)
    {
      TableLayoutPanel grid = new TableLayoutPanel();
      grid.Dock = DockStyle.Fill;
      grid.AutoSize = false;
      grid.Margin = new Padding(0);
      grid.Padding = new Padding(0);
      grid.BackColor = Theme.Obsidian;
      grid.ColumnCount = columns;
      grid.RowCount = 1;
      grid.GrowStyle = TableLayoutPanelGrowStyle.FixedSize;
      return grid;
    }

    static TableLayoutPanel Pair(Control left, Control right)
    {
      TableLayoutPanel row = Grid(2);
      row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
      row.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 132f));
      row.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
      left.Margin = new Padding(0, 0, 10, 0);
      left.Dock = DockStyle.Fill;
      right.Margin = new Padding(0);
      right.Dock = DockStyle.Fill;
      row.Controls.Add(left, 0, 0);
      row.Controls.Add(right, 1, 0);
      return row;
    }

    void UpdateInfo()
    {
      if (info == null || mode == null || mode.SelectedIndex < 0) return;
      if (Converter.IsTls(mode.SelectedIndex))
      {
        info.Text = "TLS: один PEM, RSA не менее 2048 бит, проверка соответствия ключа. Ключ сохраняется без шифрования.";
        info.ForeColor = Theme.AmberBright;
      }
      else if (Converter.IncludesKey(mode.SelectedIndex))
      {
        info.Text = "Приватный ключ будет сохранён без шифрования. Храните PEM в защищённом месте.";
        info.ForeColor = Theme.AmberBright;
      }
      else
      {
        info.Text = "Файлы обрабатываются локально. Интернет и OpenSSL не требуются.";
        info.ForeColor = Theme.Muted;
      }
    }

    void SetStatus(string text, Color color)
    {
      status.Text = text;
      status.ForeColor = color;
      string current = log.Text ?? "";
      bool same = current == text || current.EndsWith("\n" + text);
      if (same) return;
      if (current.Length == 0) log.Text = text;
      else log.AppendText("\r\n" + text);
      if (log.TextLength > 12000)
      {
        string trimmed = log.Text;
        if (trimmed.Length > 8000) log.Text = trimmed.Substring(trimmed.Length - 8000);
      }
      log.SelectionStart = log.TextLength;
      log.ScrollToCaret();
    }

    void EnableDrop(Control control)
    {
      control.AllowDrop = true;
      control.DragEnter += OnFileDragEnter;
      control.DragDrop += OnFileDragDrop;
      foreach (Control child in control.Controls) EnableDrop(child);
    }

    void OnFileDragEnter(object sender, DragEventArgs e)
    {
      e.Effect = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
    }

    void OnFileDragDrop(object sender, DragEventArgs e)
    {
      if (!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
      string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
      if (files == null || files.Length == 0) return;
      input.Text = files[0];
      SetStatus("Файл: " + Path.GetFileName(files[0]), Theme.Text);
    }

    void OnBrowse(object sender, EventArgs e)
    {
      using (OpenFileDialog dialog = new OpenFileDialog())
      {
        dialog.Filter = "PKCS#12 (*.pfx;*.p12)|*.pfx;*.p12|Все файлы (*.*)|*.*";
        dialog.CheckFileExists = true;
        if (dialog.ShowDialog(this) == DialogResult.OK) input.Text = dialog.FileName;
      }
    }

    void OnConvert(object sender, EventArgs e)
    {
      string source = input.Text.Trim().Trim('"');
      int m = mode.SelectedIndex;
      if (!File.Exists(source))
      {
        MessageBox.Show(this, "Выберите существующий PFX или P12.", "Файл не найден", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        return;
      }
      if (Converter.IncludesKey(m) && MessageBox.Show(this, "Сохранить незашифрованный приватный ключ? Любой, кто получит этот файл, сможет использовать ключ.", "Подтверждение экспорта ключа", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
      using (SaveFileDialog save = new SaveFileDialog())
      {
        save.Filter = "PEM (*.pem)|*.pem|Все файлы (*.*)|*.*";
        save.DefaultExt = "pem";
        save.AddExtension = true;
        save.OverwritePrompt = true;
        save.InitialDirectory = Path.GetDirectoryName(Path.GetFullPath(source));
        save.FileName = Path.GetFileNameWithoutExtension(source) + (Converter.IsTls(m) ? "_tls" : m == 2 ? "_key" : m == 4 ? "_ca" : m == 1 ? "_chain" : m == 3 ? "_full" : "") + ".pem";
        if (save.ShowDialog(this) != DialogResult.OK) return;
        if (String.Equals(Path.GetFullPath(source), Path.GetFullPath(save.FileName), StringComparison.OrdinalIgnoreCase))
        {
          MessageBox.Show(this, "Нельзя перезаписать исходный PFX.");
          return;
        }
        run.Enabled = false;
        SetStatus("Конвертация…", Theme.AmberBright);
        Cursor = Cursors.WaitCursor;
        try
        {
          string pem = Converter.ConvertFile(source, password.Text, m);
          File.WriteAllText(save.FileName, pem, new UTF8Encoding(false));
          password.Clear();
          SetStatus("Готово: " + Path.GetFileName(save.FileName), Theme.Cyan);
          MessageBox.Show(this, (Converter.IsTls(m) ? "TLS PEM готов. RSA ≥ 2048 бит; соответствие ключа подтверждено.\n\n" : "PEM сохранён:\n") + save.FileName, "Конвертация завершена", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
          SetStatus("Ошибка конвертации", Theme.Danger);
          MessageBox.Show(this, "Не удалось конвертировать PFX. Причина:\n\n" + ex.Message, "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
          run.Enabled = true;
          Cursor = Cursors.Default;
        }
      }
    }

    void LoadHeroine()
    {
      try
      {
        Assembly assembly = Assembly.GetExecutingAssembly();
        Stream stream = assembly.GetManifestResourceStream(HeroineResource);
        if (stream == null)
        {
          string[] names = assembly.GetManifestResourceNames();
          for (int i = 0; i < names.Length; i++)
          {
            if (names[i].EndsWith("heroine_bg.jpg", StringComparison.OrdinalIgnoreCase))
            {
              stream = assembly.GetManifestResourceStream(names[i]);
              break;
            }
          }
        }
        if (stream == null) return;
        using (stream)
        using (Image image = Image.FromStream(stream))
          heroine = new Bitmap(image);
      }
      catch (Exception)
      {
        heroine = null;
      }
    }

    void TryApplyIcon()
    {
      try
      {
        string path = Application.ExecutablePath;
        if (path == null || path.Length == 0 || !File.Exists(path)) return;
        Icon extracted = Icon.ExtractAssociatedIcon(path);
        if (extracted != null) Icon = extracted;
      }
      catch (Exception) { }
    }

    void TryDarkTitleBar()
    {
      try
      {
        int enabled = 1;
        Native.DwmSetWindowAttribute(Handle, Native.DWMWA_USE_IMMERSIVE_DARK_MODE, ref enabled, 4);
        Native.DwmSetWindowAttribute(Handle, Native.DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, ref enabled, 4);
        int caption = Native.ColorRef(Theme.Obsidian);
        int text = Native.ColorRef(Color.FromArgb(244, 247, 251));
        Native.DwmSetWindowAttribute(Handle, Native.DWMWA_CAPTION_COLOR, ref caption, 4);
        Native.DwmSetWindowAttribute(Handle, Native.DWMWA_BORDER_COLOR, ref caption, 4);
        Native.DwmSetWindowAttribute(Handle, Native.DWMWA_TEXT_COLOR, ref text, 4);
      }
      catch (Exception)
      {
        // dwmapi is absent before Windows 10, or the attribute is unsupported. The client area stays dark either way.
      }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
      base.OnHandleCreated(e);
      TryApplyIcon();
      TryDarkTitleBar();
    }

    protected override void OnShown(EventArgs e)
    {
      base.OnShown(e);
      TryDarkTitleBar();
      if (mode != null) mode.FitDropDown();
    }

    protected override void OnResize(EventArgs e)
    {
      if (backdrop != null)
      {
        backdrop.Dispose();
        backdrop = null;
      }
      LayoutShell();
      base.OnResize(e);
    }

    void LayoutShell()
    {
      if (shell == null) return;
      int w = ClientSize.Width;
      int h = ClientSize.Height;
      if (w < 2 || h < 4) return;
      int left = (w * 54) / 100;
      if (left < 560) left = 560;
      if (left > 680) left = 680;
      if (w - left < 300) left = Math.Max(480, w - 300);
      shell.SetBounds(0, 2, left, h - 2);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
      EnsureBackdrop();
      if (backdrop != null) e.Graphics.DrawImageUnscaled(backdrop, 0, 0);
      else e.Graphics.Clear(Theme.Obsidian);
    }

    void EnsureBackdrop()
    {
      int w = ClientSize.Width;
      int h = ClientSize.Height;
      if (w < 2 || h < 2) return;
      int shellW = (shell != null && shell.Width > 0) ? shell.Width : Math.Min(640, (w * 54) / 100);
      if (backdrop != null && backdropW == w && backdropH == h && backdropShell == shellW) return;
      if (backdrop != null) backdrop.Dispose();
      Bitmap next = new Bitmap(w, h, PixelFormat.Format24bppRgb);
      using (Graphics g = Graphics.FromImage(next))
      {
        g.Clear(Theme.Obsidian);
        if (heroine != null)
        {
          int paneW = Math.Max(1, w - shellW);
          int dh = h;
          int dw = (int)Math.Round(heroine.Width * (dh / (double)heroine.Height));
          int x = dw <= paneW ? shellW + (paneW - dw) / 2 : w - dw;
          g.InterpolationMode = InterpolationMode.HighQualityBicubic;
          g.PixelOffsetMode = PixelOffsetMode.HighQuality;
          g.CompositingQuality = CompositingQuality.HighQuality;
          g.SmoothingMode = SmoothingMode.HighQuality;
          g.DrawImage(heroine, new Rectangle(x, 0, dw, dh));
          int fadeW = Math.Max(160, Math.Min(240, (paneW * 48) / 100));
          if (fadeW > paneW) fadeW = paneW;
          using (Bitmap fade = new Bitmap(fadeW, 1, PixelFormat.Format32bppArgb))
          {
            for (int i = 0; i < fadeW; i++)
            {
              float t = fadeW == 1 ? 1f : i / (float)(fadeW - 1);
              t = t * t * (3f - 2f * t);
              int alpha = (int)(255f * (1f - t));
              fade.SetPixel(i, 0, Color.FromArgb(alpha, Theme.Obsidian));
            }
            g.InterpolationMode = InterpolationMode.NearestNeighbor;
            g.PixelOffsetMode = PixelOffsetMode.Half;
            g.DrawImage(fade, new Rectangle(shellW, 0, fadeW, h), 0, 0, fadeW, 1, GraphicsUnit.Pixel);
          }
        }
        if (w > 1)
        {
          using (LinearGradientBrush accent = new LinearGradientBrush(new Rectangle(0, 0, w, 4), Theme.Cyan, Theme.Amber, LinearGradientMode.Horizontal))
            g.FillRectangle(accent, 0, 0, w, 2);
        }
      }
      backdrop = next;
      backdropW = w;
      backdropH = h;
      backdropShell = shellW;
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
      if (heroine != null) heroine.Dispose();
      if (backdrop != null) backdrop.Dispose();
      base.OnFormClosed(e);
    }
  }

  static class Program
  {
    [STAThread]
    static int Main()
    {
      Application.EnableVisualStyles();
      Application.SetCompatibleTextRenderingDefault(false);
      Application.Run(new MainForm());
      return 0;
    }
  }
}
