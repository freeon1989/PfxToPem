using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Collections.Generic;
using System.Drawing;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Windows.Forms;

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

  sealed class MainForm : Form
  {
    TextBox input, password;
    ComboBox mode;
    Label info, status;
    Button run;
    public MainForm() {
      Text="PFX → PEM • TLS v1.1";
      StartPosition=FormStartPosition.CenterScreen;
      Font=new Font("Segoe UI",10f);
      BackColor=Color.FromArgb(245,248,251);
      ForeColor=Color.FromArgb(26,38,53);
      ClientSize=new Size(760,470);
      MinimumSize=new Size(700,500);
      Padding=new Padding(24);
      var root=new TableLayoutPanel{ Dock=DockStyle.Fill,ColumnCount=1,RowCount=9,Padding=new Padding(0), AutoSize=false };
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,51));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,30));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,44));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,30));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,43));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,30));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,44));
      root.RowStyles.Add(new RowStyle(SizeType.Percent,100));
      root.RowStyles.Add(new RowStyle(SizeType.Absolute,52));
      Controls.Add(root);
      root.Controls.Add(new Label{Text="Конвертер TLS-сертификатов",Font=new Font("Segoe UI Semibold",21f),AutoSize=true,Margin=new Padding(0)},0,0);
      root.Controls.Add(LabelFor("Исходный контейнер"),0,1);
      var fileRow=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(0)};
      fileRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100)); fileRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,105));
      input=new TextBox{Dock=DockStyle.Fill,Margin=new Padding(0,0,9,0),AllowDrop=true};
      input.DragEnter+=(s,e)=>{if(e.Data.GetDataPresent(DataFormats.FileDrop))e.Effect=DragDropEffects.Copy;};
      input.DragDrop+=(s,e)=>{var f=(string[])e.Data.GetData(DataFormats.FileDrop); if(f.Length>0) input.Text=f[0];};
      var browse=new Button{Text="Обзор…",Dock=DockStyle.Top,Height=30,Margin=new Padding(0)};
      browse.Click+=(s,e)=>{using(var d=new OpenFileDialog{Filter="PKCS#12 (*.pfx;*.p12)|*.pfx;*.p12|Все файлы (*.*)|*.*",CheckFileExists=true}) if(d.ShowDialog(this)==DialogResult.OK) input.Text=d.FileName;};
      fileRow.Controls.Add(input,0,0);fileRow.Controls.Add(browse,1,0);root.Controls.Add(fileRow,0,2);
      root.Controls.Add(LabelFor("Пароль контейнера"),0,3);
      var pr=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(0)};
      pr.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));pr.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,105));
      password=new TextBox{Dock=DockStyle.Fill,UseSystemPasswordChar=true,Margin=new Padding(0,0,9,0)};
      var show=new CheckBox{Text="Показать",AutoSize=true,Margin=new Padding(0,4,0,0)};
      show.CheckedChanged+=(s,e)=>password.UseSystemPasswordChar=!show.Checked;
      pr.Controls.Add(password,0,0);pr.Controls.Add(show,1,0);root.Controls.Add(pr,0,4);
      root.Controls.Add(LabelFor("Режим экспорта"),0,5);
      mode=new ComboBox{Dock=DockStyle.Top,DropDownStyle=ComboBoxStyle.DropDownList,Margin=new Padding(0)};
      mode.Items.AddRange(Converter.Modes);mode.SelectedIndex=5;
      root.Controls.Add(mode,0,6);
      info=new Label{Dock=DockStyle.Fill,Text="TLS: один PEM, RSA не менее 2048 бит, проверка соответствия ключа. Ключ сохраняется без шифрования.",ForeColor=Color.FromArgb(144,70,6),Margin=new Padding(0,6,0,0)};
      root.Controls.Add(info,0,7);
      mode.SelectedIndexChanged+=(s,e)=>{info.Text=Converter.IsTls(mode.SelectedIndex)?"TLS: один PEM, RSA не менее 2048 бит, проверка соответствия ключа. Ключ сохраняется без шифрования.":Converter.IncludesKey(mode.SelectedIndex)?"Приватный ключ будет сохранён без шифрования. Храните PEM в защищённом месте.":"Файлы обрабатываются локально. Интернет и OpenSSL не требуются.";info.ForeColor=Converter.IncludesKey(mode.SelectedIndex)?Color.FromArgb(144,70,6):Color.FromArgb(73,93,115);};
      var bottom=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,RowCount=1,Margin=new Padding(0)};
      bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute,177));
      status=new Label{Text="Готов к конвертации",Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,AutoEllipsis=true,Margin=new Padding(0,0,8,0)};
      run=new Button{Text="Конвертировать",Dock=DockStyle.Fill,BackColor=Color.FromArgb(21,101,192),ForeColor=Color.White,FlatStyle=FlatStyle.Flat,Font=new Font("Segoe UI Semibold",10f),Margin=new Padding(0,3,0,3)};
      run.FlatAppearance.BorderSize=0;run.Click+=OnConvert;
      bottom.Controls.Add(status,0,0);bottom.Controls.Add(run,1,0);root.Controls.Add(bottom,0,8);
      AcceptButton=run;
    }
    Label LabelFor(string text) {return new Label{Text=text,AutoSize=true,Font=new Font("Segoe UI Semibold",10f),Margin=new Padding(0,4,0,0)};}
    void OnConvert(object sender,EventArgs e) {
      string source=input.Text.Trim().Trim('"');
      int m=mode.SelectedIndex;
      if(!File.Exists(source)) { MessageBox.Show(this,"Выберите существующий PFX или P12.","Файл не найден",MessageBoxButtons.OK,MessageBoxIcon.Warning);return; }
      if(Converter.IncludesKey(m) && MessageBox.Show(this,"Сохранить незашифрованный приватный ключ? Любой, кто получит этот файл, сможет использовать ключ.","Подтверждение экспорта ключа",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
      using(var save=new SaveFileDialog{Filter="PEM (*.pem)|*.pem|Все файлы (*.*)|*.*",DefaultExt="pem",AddExtension=true,OverwritePrompt=true,InitialDirectory=Path.GetDirectoryName(Path.GetFullPath(source)),FileName=Path.GetFileNameWithoutExtension(source)+(Converter.IsTls(m)?"_tls":m==2?"_key":m==4?"_ca":m==1?"_chain":m==3?"_full":"")+".pem"}) {
        if(save.ShowDialog(this)!=DialogResult.OK)return;
        if(String.Equals(Path.GetFullPath(source),Path.GetFullPath(save.FileName),StringComparison.OrdinalIgnoreCase)) {MessageBox.Show(this,"Нельзя перезаписать исходный PFX.");return;}
        run.Enabled=false;status.Text="Конвертация…";Cursor=Cursors.WaitCursor;
        try {
          string pem=Converter.ConvertFile(source,password.Text,m);
          File.WriteAllText(save.FileName,pem,new UTF8Encoding(false));
          password.Clear();
          status.Text="Готово: "+Path.GetFileName(save.FileName);
          MessageBox.Show(this,(Converter.IsTls(m)?"TLS PEM готов. RSA ≥ 2048 бит; соответствие ключа подтверждено.\n\n":"PEM сохранён:\n")+save.FileName,"Конвертация завершена",MessageBoxButtons.OK,MessageBoxIcon.Information);
        } catch(Exception ex) {
          status.Text="Ошибка конвертации";
          MessageBox.Show(this,"Не удалось конвертировать PFX. Причина:\n\n"+ex.Message,"Ошибка",MessageBoxButtons.OK,MessageBoxIcon.Error);
        } finally { run.Enabled=true;Cursor=Cursors.Default; }
      }
    }
  }
  static class Program
  {
    [STAThread] static int Main() {
      Application.EnableVisualStyles();
      Application.SetCompatibleTextRenderingDefault(false);
      Application.Run(new MainForm());
      return 0;
    }
  }
}