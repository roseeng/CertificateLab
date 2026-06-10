namespace CertificateLab
{    
    using System.Diagnostics;
    using System.Security.Cryptography;
    using System.Security.Cryptography.X509Certificates;

    internal class Program
    {
        static string pfxCertificateFilePassword = "SECRET";
        static string pfxFilename = "C:\\Users\\goran.roseen\\Downloads\\www.nobelprize.org\\www.nobelprize.org.pfx";
        static Chilkat.Pfx pfx;

        //
        // Toying with different libraries and managing certificate files
        // Goal 1: Be able to verify if out certificatee meets the needs of a custom domain name in Power Pages
        //

        // Try 2: Chilcat (https://www.chilkatsoft.com/refdoc/csPfxRef.html). Nice professional library. A bit C++y, though.
        static void Main(string[] args)
        {
            pfx = new Chilkat.Pfx();

            var success = pfx.LoadPfxFile(pfxFilename, pfxCertificateFilePassword);
            Handle(success);

            Console.WriteLine($"Number of certificates:    {pfx.NumCerts}");
            Console.WriteLine($"Number of private keys:    {pfx.NumPrivateKeys}");
            Console.WriteLine($"Algorithm-Id:              {pfx.AlgorithmId}");
            if (pfx.AlgorithmId == "pbes2") 
            {
                Console.WriteLine($"PBES2 Crypt Alg:           {pfx.Pbes2CryptAlg}"); 
                Console.WriteLine($"PBES2 Hmac Alg:            {pfx.Pbes2HmacAlg}"); 
            }

            Console.WriteLine($"Certificates:");
            for (int i = 0; i < pfx.NumCerts; i++)
            {
                var cert = pfx.GetCert(i);
                Console.WriteLine($"  {i} Subject:               {cert.SubjectCN}");
                Console.WriteLine($"      Issuer:              {cert.IssuerDN}");
                Console.WriteLine($"      Server auth:         {cert.ForServerAuthentication}");

                Chilkat.PublicKey pubk = new Chilkat.PublicKey();
                success = cert.GetPublicKey(pubk);
                Handle(success);
                Console.WriteLine($"      Public Key Type:     {pubk.KeyType}");

                if (cert.HasPrivateKey())
                {
                    Chilkat.PrivateKey privk = new Chilkat.PrivateKey();
                    success = cert.GetPrivateKey(privk);
                    Handle(success);
                    Console.WriteLine($"      Priv key bit length: {privk.BitLength}");
                    Console.WriteLine($"      Priv key PKCS8 Alg:  {privk.Pkcs8EncryptAlg}");
                }
            }
        }

        private static void Handle(bool success)
        {
            if (success != true)
            {
                Debug.WriteLine(pfx.LastErrorText);
                throw new ApplicationException(pfx.LastErrorText);
            }
        }

        // Try 1: System.Security.Cryptography. Works, but confusing.
        static void Main2(string[] args)
        {
            Console.WriteLine("Hello, World!");
            
            var certificate = new X509Certificate2(pfxFilename, pfxCertificateFilePassword, X509KeyStorageFlags.EphemeralKeySet);

            Console.WriteLine($"Subject:         {certificate.Subject}");
            Console.WriteLine($"Friendly Name:   {certificate.FriendlyName}");
            Console.WriteLine($"Issuer:          {certificate.Issuer}");
            Console.WriteLine($"Valid From:      {certificate.NotBefore}");
            Console.WriteLine($"Valid To:        {certificate.NotAfter}");
            Console.WriteLine($"Serial Number:   {certificate.SerialNumber}");
            Console.WriteLine($"Version:         {certificate.Version}");
            Console.WriteLine($"Thumbprint:      {certificate.Thumbprint}");
            Console.WriteLine($"Has Private Key: {certificate.HasPrivateKey}");

            DisplayCertificateEkuAttributes(certificate);
            DisplayCertificateSANValues(certificate);
            ValidateCertificate(certificate, "guest.nobelprize.org");
            ValidateCertificateChain(certificate);

            var sigAlg = certificate.SignatureAlgorithm;
            Console.WriteLine($"Signature Alg:   {sigAlg.FriendlyName}");
            var format = certificate.GetFormat();
            Console.WriteLine($"Format:          {format}");
            var keyAlg = certificate.GetKeyAlgorithm();
            var keyAlgOid = new Oid(keyAlg);
            Console.WriteLine($"Key Alg:         {keyAlg} ({keyAlgOid.FriendlyName})");            

            if (certificate.HasPrivateKey && keyAlgOid.FriendlyName == "RSA")
            {
                var pk = certificate.GetRSAPrivateKey();
                Console.WriteLine($"Private key len: {pk.KeySize}");
            }
            //certificate.Export(X509ContentType.Pkcs12, pfxCertificateFilePassword);
        }

        private static void DisplayCertificateEkuAttributes(X509Certificate2 certificate)
        {
            foreach (X509Extension extension in certificate.Extensions)
                if (extension is X509EnhancedKeyUsageExtension ekuExtension)
                    foreach (var oid in ekuExtension.EnhancedKeyUsages)
                        Console.WriteLine($"EKU OID: {oid.Value} ({oid.FriendlyName})");
        }

        private static void DisplayCertificateSANValues(X509Certificate2 certificate)
        {
            if (certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault() is X509SubjectAlternativeNameExtension sanExtension)
                foreach (var dnsName in sanExtension.EnumerateDnsNames())
                    Console.WriteLine($"SAN DNS Entry: {dnsName}");
        }

        private static void ValidateCertificate(X509Certificate2 certificate, string hostname)
        {
            certificate.Verify();
            if (!certificate.MatchesHostname(hostname, allowWildcards: true, allowCommonName: true))
                throw new Exception("Certificate does not match the specified host name.");
            
            Console.WriteLine($"Certificate is valid.");
        }

        private static void ValidateCertificateChain(X509Certificate2 certificate, string? rootCA = null)
        {
            var chain = new X509Chain();
            
            if (rootCA != null)
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(new X509Certificate2(rootCA)); // X509CertificateLoader.LoadCertificateFromFile(rootCA));
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            }
            Console.WriteLine($"Validating certificate chain...");
            
            if (!chain.Build(certificate))
            {
                foreach (var status in chain.ChainStatus)
                    Console.WriteLine($"Status: {status.Status}, Information: {status.StatusInformation}");
                throw new Exception("Certificate chain validation failed.");
            }

            foreach (var ce in chain.ChainElements)
            {
                var otto = ce.Certificate;
                Console.WriteLine($"  Subject: {otto.Subject}" + ((otto.Issuer == otto.Subject) ? " (Root cert)": $", Issuer: {otto.Issuer}"));                                
            }

            Console.WriteLine($"Certificate chain is valid.");
        }
    }
}
