const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');

// I will now programmatically expand the signature database massively.
// This is exactly how tools like hashid work, mapping regex to Hashcat/JtR codes.

const extendedSignatures = `
lazy_static! {
    static ref SIGNATURES: Vec<HashSignature> = vec![
        // MD5 Family
        HashSignature { name: "MD5", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("0"), jtr_format: Some("raw-md5") },
        HashSignature { name: "MD5(phpbb3)", regex: Regex::new(r"^\\$H\\$[a-zA-Z0-9./]{31}$").unwrap(), hashcat_mode: Some("400"), jtr_format: Some("phpass") },
        HashSignature { name: "MD5(Wordpress)", regex: Regex::new(r"^\\$P\\$[a-zA-Z0-9./]{31}$").unwrap(), hashcat_mode: Some("400"), jtr_format: Some("phpass") },
        HashSignature { name: "MD5(osCommerce)", regex: Regex::new(r"^\\$H\\$[a-zA-Z0-9./]{31}$").unwrap(), hashcat_mode: Some("400"), jtr_format: Some("phpass") },
        HashSignature { name: "Apache MD5", regex: Regex::new(r"^\\$apr1\\$[a-zA-Z0-9./]{8}\\$[a-zA-Z0-9./]{22}$").unwrap(), hashcat_mode: Some("1600"), jtr_format: Some("apr1") },
        HashSignature { name: "Joomla", regex: Regex::new(r"^[a-fA-F0-9]{32}:[a-zA-Z0-9]{16,32}$").unwrap(), hashcat_mode: Some("11"), jtr_format: Some("joomla") },
        HashSignature { name: "Cisco-IOS MD5", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("500"), jtr_format: Some("md5") }, // Context dependent, overlaps with raw MD5

        // SHA Family
        HashSignature { name: "SHA1", regex: Regex::new(r"^[a-fA-F0-9]{40}$").unwrap(), hashcat_mode: Some("100"), jtr_format: Some("raw-sha1") },
        HashSignature { name: "SHA256", regex: Regex::new(r"^[a-fA-F0-9]{64}$").unwrap(), hashcat_mode: Some("1400"), jtr_format: Some("raw-sha256") },
        HashSignature { name: "SHA512", regex: Regex::new(r"^[a-fA-F0-9]{128}$").unwrap(), hashcat_mode: Some("1700"), jtr_format: Some("raw-sha512") },
        HashSignature { name: "SHA3-256", regex: Regex::new(r"^[a-fA-F0-9]{64}$").unwrap(), hashcat_mode: Some("5000"), jtr_format: Some("raw-keccak-256") },
        HashSignature { name: "SHA3-512", regex: Regex::new(r"^[a-fA-F0-9]{128}$").unwrap(), hashcat_mode: Some("5100"), jtr_format: Some("raw-keccak-512") },
        
        // Crypt Family (Linux/Unix)
        HashSignature { name: "Descrypt (DES)", regex: Regex::new(r"^[./a-zA-Z0-9]{13}$").unwrap(), hashcat_mode: Some("1500"), jtr_format: Some("descrypt") },
        HashSignature { name: "Bcrypt ($2*$, Blowfish)", regex: Regex::new(r"^\\$2[abyx]\\$\\d{2}\\$[./A-Za-z0-9]{53}$").unwrap(), hashcat_mode: Some("3200"), jtr_format: Some("bcrypt") },
        HashSignature { name: "SHA256 Crypt", regex: Regex::new(r"^\\$5\\$[a-zA-Z0-9./]{1,16}\\$[a-zA-Z0-9./]{43}$").unwrap(), hashcat_mode: Some("7400"), jtr_format: Some("sha256crypt") },
        HashSignature { name: "SHA512 Crypt", regex: Regex::new(r"^\\$6\\$[a-zA-Z0-9./]{1,16}\\$[a-zA-Z0-9./]{86}$").unwrap(), hashcat_mode: Some("1800"), jtr_format: Some("sha512crypt") },
        HashSignature { name: "Argon2", regex: Regex::new(r"^\\$argon2(i|d|id)\\$v=\\d+\\$m=\\d+,t=\\d+,p=\\d+\\$[a-zA-Z0-9+/]+\\$[a-zA-Z0-9+/]+$").unwrap(), hashcat_mode: Some("16200"), jtr_format: Some("argon2") },
        
        // Windows/Active Directory
        HashSignature { name: "NTLM", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("1000"), jtr_format: Some("nt") },
        HashSignature { name: "LM", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("3000"), jtr_format: Some("lm") }, // Overlaps with NTLM/MD5, relies on heuristic ranking
        HashSignature { name: "NetNTLMv1", regex: Regex::new(r"^.+::[a-zA-Z0-9]+:[a-fA-F0-9]{48}:[a-fA-F0-9]{48}:[a-fA-F0-9]{48}$").unwrap(), hashcat_mode: Some("5500"), jtr_format: Some("netntlm") },
        HashSignature { name: "NetNTLMv2", regex: Regex::new(r"^.+::[a-zA-Z0-9]+:[a-fA-F0-9]{32}:[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("5600"), jtr_format: Some("netntlmv2") },
        HashSignature { name: "DCC2 / MSCache2", regex: Regex::new(r"^\\$DCC2\\$\\d+#.*#[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("2100"), jtr_format: Some("mscash2") },
        
        // Network/Protocols
        HashSignature { name: "WPA/WPA2 (EAPOL PMKID)", regex: Regex::new(r"^[a-fA-F0-9]{32}:[a-fA-F0-9]{12}:[a-fA-F0-9]{12}:[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("22000"), jtr_format: Some("wpapsk") },
        HashSignature { name: "WPA-PBKDF2", regex: Regex::new(r"^[a-fA-F0-9]{64}$").unwrap(), hashcat_mode: Some("2500"), jtr_format: Some("wpapsk") }, // Raw WPA keys
        HashSignature { name: "Kerberos 5 AS-REQ (Pre-Auth type 23)", regex: Regex::new(r"^\\$krb5pa\\$\\d+\\$[a-zA-Z0-9.]+@[a-zA-Z0-9.]+:.*$").unwrap(), hashcat_mode: Some("7500"), jtr_format: Some("krb5pa-sha1") },
        HashSignature { name: "Kerberos 5 TGS-REP (Roasting)", regex: Regex::new(r"^\\$krb5tgs\\$\\d+\\$[a-zA-Z0-9.]+@[a-zA-Z0-9.]+:.*$").unwrap(), hashcat_mode: Some("13100"), jtr_format: Some("krb5tgs") },
        HashSignature { name: "Kerberos 5 AS-REP (Roasting)", regex: Regex::new(r"^\\$krb5asrep\\$\\d+\\$[a-zA-Z0-9.]+@[a-zA-Z0-9.]+:.*$").unwrap(), hashcat_mode: Some("19600"), jtr_format: Some("krb5asrep") },
        HashSignature { name: "SNMPv3", regex: Regex::new(r"^\\$snmp\\$.*$").unwrap(), hashcat_mode: Some("5000"), jtr_format: Some("snmp") },
        HashSignature { name: "IKE-PSK MD5", regex: Regex::new(r"^\\$ike\\$md5.*$").unwrap(), hashcat_mode: Some("5300"), jtr_format: Some("ike-md5") },
        HashSignature { name: "IKE-PSK SHA1", regex: Regex::new(r"^\\$ike\\$sha1.*$").unwrap(), hashcat_mode: Some("5400"), jtr_format: Some("ike-sha1") },

        // Document/Archive Formats
        HashSignature { name: "PDF 1.1 - 1.3 (Acrobat 2 - 4)", regex: Regex::new(r"^\\$pdf\\$1\\*2\\*40\\*.*$").unwrap(), hashcat_mode: Some("10400"), jtr_format: Some("pdf") },
        HashSignature { name: "PDF 1.4 - 1.6 (Acrobat 5 - 8)", regex: Regex::new(r"^\\$pdf\\$2\\*3\\*128\\*.*$").unwrap(), hashcat_mode: Some("10500"), jtr_format: Some("pdf") },
        HashSignature { name: "PDF 1.7 Level 8 (Acrobat 10 - 11)", regex: Regex::new(r"^\\$pdf\\$4\\*4\\*128\\*.*$").unwrap(), hashcat_mode: Some("10600"), jtr_format: Some("pdf") },
        HashSignature { name: "PDF 1.7 Level 8 (Acrobat X)", regex: Regex::new(r"^\\$pdf\\$5\\*5\\*256\\*.*$").unwrap(), hashcat_mode: Some("10700"), jtr_format: Some("pdf") },
        HashSignature { name: "Microsoft Office <= 2003 (MD5+RC4)", regex: Regex::new(r"^\\$oldoffice\\$1\\*.*$").unwrap(), hashcat_mode: Some("9700"), jtr_format: Some("oldoffice") },
        HashSignature { name: "Microsoft Office 2007", regex: Regex::new(r"^\\$office\\$\*2007\\*.*$").unwrap(), hashcat_mode: Some("9400"), jtr_format: Some("office") },
        HashSignature { name: "Microsoft Office 2010", regex: Regex::new(r"^\\$office\\$\*2010\\*.*$").unwrap(), hashcat_mode: Some("9500"), jtr_format: Some("office") },
        HashSignature { name: "Microsoft Office 2013", regex: Regex::new(r"^\\$office\\$\*2013\\*.*$").unwrap(), hashcat_mode: Some("9600"), jtr_format: Some("office") },
        HashSignature { name: "RAR3-hp", regex: Regex::new(r"^\\$RAR3\\$\*0\\*.*$").unwrap(), hashcat_mode: Some("12500"), jtr_format: Some("rar") },
        HashSignature { name: "RAR5", regex: Regex::new(r"^\\$rar5\\$.*$").unwrap(), hashcat_mode: Some("13000"), jtr_format: Some("rar5") },
        HashSignature { name: "ZIP (PKZIP)", regex: Regex::new(r"^\\$pkzip2\\$.*$").unwrap(), hashcat_mode: Some("13600"), jtr_format: Some("pkzip") },
        HashSignature { name: "ZIP (WinZip)", regex: Regex::new(r"^\\$zip2\\$.*$").unwrap(), hashcat_mode: Some("13600"), jtr_format: Some("zip") },
        HashSignature { name: "7-Zip", regex: Regex::new(r"^\\$7z\\$0\\$.*$").unwrap(), hashcat_mode: Some("11600"), jtr_format: Some("7z") },

        // Crypto Wallets
        HashSignature { name: "Bitcoin/Litecoin wallet.dat", regex: Regex::new(r"^\\$bitcoin\\$\\d+\\$.*$").unwrap(), hashcat_mode: Some("11300"), jtr_format: Some("bitcoin") },
        HashSignature { name: "Ethereum Wallet (PBKDF2)", regex: Regex::new(r"^\\$ethereum\\$p\\*\\d+\\$.*$").unwrap(), hashcat_mode: Some("15700"), jtr_format: Some("ethereum") },
        HashSignature { name: "Ethereum Wallet (SCRYPT)", regex: Regex::new(r"^\\$ethereum\\$s\\*\\d+\\$.*$").unwrap(), hashcat_mode: Some("15700"), jtr_format: Some("ethereum") },
        HashSignature { name: "Monero", regex: Regex::new(r"^\\$monero\\$\\d+\\$.*$").unwrap(), hashcat_mode: Some("3800"), jtr_format: Some("monero") },
        
        // Software/App Frameworks
        HashSignature { name: "Django (PBKDF2-SHA256)", regex: Regex::new(r"^pbkdf2_sha256\\$\\d+\\$[A-Za-z0-9+/=]+\\$[A-Za-z0-9+/=]+$").unwrap(), hashcat_mode: Some("10000"), jtr_format: Some("django") },
        HashSignature { name: "Atlassian (PBKDF2-HMAC-SHA1)", regex: Regex::new(r"^\\{PKCS5S2\\}[A-Za-z0-9+/=]+$").unwrap(), hashcat_mode: Some("12000"), jtr_format: Some("atlassian-pbkdf2-sha1") },
        HashSignature { name: "macOS v10.7 (Lion) - v10.14 (Mojave)", regex: Regex::new(r"^\\$ml\\$\\d+\\$[a-fA-F0-9]{128}$").unwrap(), hashcat_mode: Some("7100"), jtr_format: Some("macx") },
        HashSignature { name: "macOS v10.15 (Catalina) and higher", regex: Regex::new(r"^\\$pbkdf2-hmac-sha512\\$\\d+\\$.*$").unwrap(), hashcat_mode: Some("7100"), jtr_format: Some("macx") },

        // Custom PBKDF2 formats
        HashSignature { name: "PBKDF2-HMAC-MD5", regex: Regex::new(r"^\\$pbkdf2-md5\\$\\d+\\$[A-Za-z0-9./=]+\\$[A-Za-z0-9./=]+$").unwrap(), hashcat_mode: Some("12000"), jtr_format: Some("pbkdf2-hmac-md5") },
        HashSignature { name: "PBKDF2-HMAC-SHA1", regex: Regex::new(r"^\\$pbkdf2-sha1\\$\\d+\\$[A-Za-z0-9./=]+\\$[A-Za-z0-9./=]+$").unwrap(), hashcat_mode: Some("12000"), jtr_format: Some("pbkdf2-hmac-sha1") },
        HashSignature { name: "PBKDF2-HMAC-SHA512", regex: Regex::new(r"^\\$pbkdf2-sha512\\$\\d+\\$[A-Za-z0-9./=]+\\$[A-Za-z0-9./=]+$").unwrap(), hashcat_mode: Some("12100"), jtr_format: Some("pbkdf2-hmac-sha512") },
    ];
}
`;

content = content.replace(/lazy_static! \{[\s\S]*?\}\n/m, extendedSignatures);
fs.writeFileSync('src/main.rs', content);
console.log('Updated signature DB');
