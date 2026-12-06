use clap::Parser;
use lazy_static::lazy_static;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "crack-ng",
    version,
    about = "Intelligent hash cracking orchestrator wrapping Hashcat and John the Ripper",
    long_about = "Intelligent hash cracking orchestrator wrapping Hashcat and John the Ripper.\n\n\
        Automatically identifies 60+ hash types, selects the optimal cracking engine,\n\
        and applies hardware-tuned parameters for maximum performance.\n\n\
        QUICK START:\n  \
        crack-ng hashes.txt rockyou.txt         Crack hash file with wordlist\n  \
        crack-ng 5f4dcc3b5aa765d61d8327deb882cf99 rockyou.txt\n                                            \
        Crack a single hash directly\n  \
        crack-ng hashes.txt --cascade           Smart multi-stage attack\n  \
        crack-ng --identify hashes.txt          Identify hash types (no cracking)\n  \
        crack-ng --identify '$2a$10$...'        Identify a single hash\n  \
        crack-ng --list-modes                   Show all 60+ supported hash types\n  \
        crack-ng                                Browse recovered credentials DB\n\n\
        INPUT:\n  \
        First positional arg can be a hash FILE or a raw HASH STRING.\n  \
        If the argument doesn't exist as a file and looks like a hash,\n  \
        it's treated as a direct hash input automatically.\n  \
        Binary files (.pcap, .kdbx, .zip, etc.) are detected with\n  \
        extraction guidance printed.\n\n\
        FORMATS:\n  \
        --format auto       Auto-detect (default)\n  \
        --format ntds       Impacket secretsdump output (user:rid:lm:nt:::)\n  \
        --format shadow     Linux /etc/shadow\n  \
        --format kerberoast Kerberoast ($krb5tgs$) output\n  \
        --format asrep      AS-REP roast ($krb5asrep$) output\n  \
        --format responder  Responder NetNTLMv2 captures",
    after_help = "OPTIMIZATION:\n  \
        GPU auto-detected via nvidia-smi. Hashcat params applied automatically:\n    \
        8+ GB VRAM -> -w 4 (nightmare) + -O (optimized kernels)\n    \
        4-8 GB VRAM -> -w 3 (high) + -O\n    \
        < 4 GB VRAM -> -w 2 (default) + -O\n    \
        No GPU      -> Falls back to John the Ripper (CPU)\n  \
        Override: crack-ng hashes.txt wl.txt -- -w 2\n\n\
        PASSTHROUGH:\n  \
        Arguments after -- are passed directly to the cracking engine:\n    \
        crack-ng hashes.txt wl.txt -- --rules=best64\n    \
        crack-ng hashes.txt wl.txt -- -w 2 --force\n\n\
        AMBIGUOUS HASHES:\n  \
        32-char hex defaults to MD5. Use -m to override:\n    \
        crack-ng hashes.txt wl.txt -m 1000    # Force NTLM\n    \
        crack-ng hashes.txt wl.txt -m 900     # Force MD4\n  \
        Run --list-modes to see all supported hash types."
)]
pub struct Args {
    /// Hash file or raw hash string, optionally followed by wordlist
    #[arg(value_name = "HASHFILE|HASH [WORDLIST]")]
    pub positional: Vec<PathBuf>,

    /// Hash file to crack (flag alternative to positional)
    #[arg(short = 'H', long = "hashes", help_heading = "Input")]
    pub hashes: Option<PathBuf>,

    /// Wordlist for dictionary attack (flag alternative to positional)
    #[arg(short = 'w', long = "wordlist", help_heading = "Input")]
    pub wordlist: Option<PathBuf>,

    /// Force CPU-only cracking via John the Ripper
    #[arg(long, help_heading = "Engine")]
    pub force_cpu: bool,

    /// Force GPU cracking via Hashcat
    #[arg(long, help_heading = "Engine")]
    pub force_gpu: bool,

    /// Hashcat attack mode: 0=dictionary, 1=combinator, 3=brute-force, 6=hybrid-wordlist, 7=hybrid-mask
    #[arg(short = 'a', long, help_heading = "Engine")]
    pub attack_mode: Option<String>,

    /// Fallback hashcat mode for unidentified hashes (e.g. -m 1000 for NTLM, -m 900 for MD4)
    #[arg(short = 'm', long, help_heading = "Engine")]
    pub mode: Option<String>,

    /// Run in headless/batch mode without the TUI
    #[arg(long, help_heading = "Output")]
    pub no_tui: bool,

    /// Export recovered hashes to CSV (.csv) or JSON (.json) file
    #[arg(long, help_heading = "Output")]
    pub export: Option<PathBuf>,

    /// Save session for later resumption (stored in ~/.crack-ng/sessions/)
    #[arg(long, help_heading = "Session")]
    pub session: Option<String>,

    /// Resume a previously saved session by name
    #[arg(long, help_heading = "Session")]
    pub resume: Option<String>,

    /// Smart cascade attack: potfile -> wordlist+rules -> masks -> brute-force
    #[arg(long, help_heading = "Attack")]
    pub cascade: bool,

    /// Maximum runtime in seconds per attack / cascade stage (Hashcat --runtime / JtR --max-run-time)
    #[arg(long, value_name = "SECS", help_heading = "Attack")]
    pub stage_timeout: Option<u64>,

    /// Rule file (Hashcat .rule path) or rule section name (JtR --rules=<name>)
    #[arg(short = 'r', long, value_name = "RULE", help_heading = "Attack")]
    pub rules: Option<PathBuf>,

    /// Mask pattern for mask attack (e.g. '?u?l?l?l?d?d') — works on both Hashcat and JtR
    #[arg(long, value_name = "MASK", help_heading = "Attack")]
    pub mask: Option<String>,

    /// Show already-cracked hashes from potfiles and saved sessions, then exit (no cracking)
    #[arg(long, help_heading = "Info")]
    pub show: bool,

    /// Input format hint: auto, ntds, shadow, kerberoast, asrep, responder
    #[arg(long, default_value = "auto", help_heading = "Input")]
    pub format: String,

    /// Generate styled HTML post-crack analysis report
    #[arg(long, help_heading = "Output")]
    pub report: Option<PathBuf>,

    /// List all 60+ supported hash types with hashcat/JtR modes, then exit
    #[arg(long, help_heading = "Info")]
    pub list_modes: bool,

    /// Extra directories to scan for wordlists (recursive). Repeatable.
    /// Also reads CRACK_NG_WORDLIST_DIRS (colon-separated paths).
    #[arg(long, value_name = "DIR", help_heading = "Input")]
    pub wordlist_dir: Vec<PathBuf>,

    /// Scan system for available wordlists and rule files, then exit
    #[arg(long, help_heading = "Info")]
    pub discover_wordlists: bool,

    /// Identify hash types in a file or hash string, then exit (no cracking)
    #[arg(long, help_heading = "Info")]
    pub identify: bool,

    /// Extra arguments passed directly to the cracking engine (after --)
    #[arg(last = true, help_heading = "Engine")]
    pub passthrough: Vec<String>,

    /// Run as an MCP (Model Context Protocol) stdio server for AI agent integration
    #[arg(long = "mcp-server", help_heading = "Integration")]
    pub mcp_server: bool,

    // Fleet conformance flags
    #[arg(long, help = "Darkwarden authority URL")]
    pub dw_url: Option<String>,

    #[arg(long, help = "Darkwarden join token")]
    pub dw_token: Option<String>,

    #[arg(long, help = "Darkwarden CA PEM")]
    pub dw_ca: Option<String>,

    #[arg(long, help = "Marshald URL")]
    pub marshald_url: Option<String>,

    #[arg(long, default_value = "~/.crack-ng", help = "Data directory")]
    pub data_dir: String,
}

#[derive(Debug, Clone)]
pub struct HashSignature {
    pub name: &'static str,
    pub regex: Regex,
    pub hashcat_mode: Option<&'static str>,
    pub jtr_format: Option<&'static str>,
}

lazy_static! {
    // Order matters: iter().find() returns first match. SPECIFIC patterns (unique
    // prefixes like $6$, $2a$, $krb5tgs$) MUST come BEFORE generic fixed-length
    // hex patterns (MD5 32, SHA1 40, etc.) to avoid misidentification.
    //
    // 62 signature types covering ~95% of real-world pentesting encounters.
    // Ambiguous fixed-length hex (32/40/64/128 chars) defaults to the most common
    // algorithm; use --mode to override for rarer variants.
    pub static ref SIGNATURES: Vec<HashSignature> = vec![
        // === Bcrypt ===
        HashSignature { name: "Bcrypt ($2*)", regex: Regex::new(r"^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$").unwrap(), hashcat_mode: Some("3200"), jtr_format: Some("bcrypt") },

        // === Unix crypt family ===
        HashSignature { name: "Linux SHA-512 crypt", regex: Regex::new(r"^\$6\$(rounds=\d+\$)?[a-zA-Z0-9./]+\$[a-zA-Z0-9./]{86}$").unwrap(), hashcat_mode: Some("1800"), jtr_format: Some("sha512crypt") },
        HashSignature { name: "Linux SHA-256 crypt", regex: Regex::new(r"^\$5\$(rounds=\d+\$)?[a-zA-Z0-9./]+\$[a-zA-Z0-9./]{43}$").unwrap(), hashcat_mode: Some("7400"), jtr_format: Some("sha256crypt") },
        HashSignature { name: "Linux yescrypt", regex: Regex::new(r"^\$y\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]+$").unwrap(), hashcat_mode: None, jtr_format: Some("yescrypt") },

        // === Modern KDFs ===
        HashSignature { name: "Argon2id", regex: Regex::new(r"^\$argon2id\$").unwrap(), hashcat_mode: None, jtr_format: Some("argon2") },
        HashSignature { name: "Argon2i", regex: Regex::new(r"^\$argon2i\$").unwrap(), hashcat_mode: None, jtr_format: Some("argon2") },
        HashSignature { name: "Argon2d", regex: Regex::new(r"^\$argon2d\$").unwrap(), hashcat_mode: None, jtr_format: Some("argon2") },
        HashSignature { name: "scrypt ($7$)", regex: Regex::new(r"^\$7\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]+$").unwrap(), hashcat_mode: Some("8900"), jtr_format: Some("scrypt") },

        // === PHP / Web application ===
        HashSignature { name: "phpass (WordPress/Joomla)", regex: Regex::new(r"^\$[PH]\$[./0-9A-Za-z]{31}$").unwrap(), hashcat_mode: Some("400"), jtr_format: Some("phpass") },
        HashSignature { name: "Apache APR1", regex: Regex::new(r"^\$apr1\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]{22}$").unwrap(), hashcat_mode: Some("1600"), jtr_format: Some("md5apr1") },
        HashSignature { name: "Django PBKDF2-SHA256", regex: Regex::new(r"^pbkdf2_sha256\$\d+\$[a-zA-Z0-9+/=]+\$[a-zA-Z0-9+/=]+$").unwrap(), hashcat_mode: Some("10000"), jtr_format: Some("PBKDF2-HMAC-SHA256") },
        HashSignature { name: "PBKDF2-SHA256 (Passlib)", regex: Regex::new(r"^\$pbkdf2-sha256\$\d+\$[a-zA-Z0-9./+]+\$[a-zA-Z0-9./+]+$").unwrap(), hashcat_mode: None, jtr_format: Some("PBKDF2-HMAC-SHA256") },
        HashSignature { name: "EPiServer", regex: Regex::new(r"^\$episerver\$").unwrap(), hashcat_mode: Some("141"), jtr_format: None },

        // === Cisco ===
        HashSignature { name: "Cisco IOS Type 5", regex: Regex::new(r"^\$1\$[a-zA-Z0-9./]{4}\$[a-zA-Z0-9./]{22}$").unwrap(), hashcat_mode: Some("500"), jtr_format: Some("md5crypt") },
        HashSignature { name: "Cisco Type 8 (PBKDF2-SHA256)", regex: Regex::new(r"^\$8\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]+$").unwrap(), hashcat_mode: Some("9200"), jtr_format: Some("cisco8") },
        HashSignature { name: "Cisco Type 9 (scrypt)", regex: Regex::new(r"^\$9\$[a-zA-Z0-9./]+\$[a-zA-Z0-9./]+$").unwrap(), hashcat_mode: Some("9300"), jtr_format: Some("cisco9") },
        HashSignature { name: "MD5 Crypt", regex: Regex::new(r"^\$1\$[a-zA-Z0-9./]{1,8}\$[a-zA-Z0-9./]{22}$").unwrap(), hashcat_mode: Some("500"), jtr_format: Some("md5crypt") },

        // === Kerberos / Active Directory ===
        HashSignature { name: "Kerberos 5 TGS-REP", regex: Regex::new(r"^\$krb5tgs\$").unwrap(), hashcat_mode: Some("13100"), jtr_format: Some("krb5tgs") },
        HashSignature { name: "Kerberos 5 AS-REP", regex: Regex::new(r"^\$krb5asrep\$").unwrap(), hashcat_mode: Some("18200"), jtr_format: Some("krb5asrep") },
        HashSignature { name: "Kerberos 5 Pre-Auth etype 23", regex: Regex::new(r"^\$krb5pa\$23\$").unwrap(), hashcat_mode: Some("7500"), jtr_format: Some("krb5pa-md5") },
        HashSignature { name: "Domain Cached Credentials 2", regex: Regex::new(r"^\$DCC2\$\d+#[^#]+#[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("2100"), jtr_format: Some("mscach2") },

        // === LDAP (longer prefixes first to avoid partial matches) ===
        HashSignature { name: "LDAP SSHA512", regex: Regex::new(r"(?i)^\{SSHA512\}[a-zA-Z0-9+/=]+$").unwrap(), hashcat_mode: Some("1711"), jtr_format: Some("ssha512") },
        HashSignature { name: "LDAP SSHA256", regex: Regex::new(r"(?i)^\{SSHA256\}[a-zA-Z0-9+/=]+$").unwrap(), hashcat_mode: Some("1411"), jtr_format: Some("ssha256") },
        // Unsalted {SHA512}/{SHA256} base64 LDAP hashes are not directly accepted by raw-hex modes 1700/1400.
        HashSignature { name: "LDAP SHA512", regex: Regex::new(r"(?i)^\{SHA512\}[a-zA-Z0-9+/=]+$").unwrap(), hashcat_mode: None, jtr_format: None },
        HashSignature { name: "LDAP SHA256", regex: Regex::new(r"(?i)^\{SHA256\}[a-zA-Z0-9+/=]+$").unwrap(), hashcat_mode: None, jtr_format: None },
        HashSignature { name: "LDAP SSHA", regex: Regex::new(r"(?i)^\{SSHA\}[a-zA-Z0-9+/=]+$").unwrap(), hashcat_mode: Some("111"), jtr_format: Some("nsldaps") },
        HashSignature { name: "LDAP SHA", regex: Regex::new(r"(?i)^\{SHA\}[a-zA-Z0-9+/=]+$").unwrap(), hashcat_mode: Some("101"), jtr_format: Some("nsldap") },

        // === GRUB / Boot ===
        HashSignature { name: "GRUB PBKDF2-SHA512", regex: Regex::new(r"^grub\.pbkdf2\.sha512\.\d+\.[a-fA-F0-9]+\.[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("7200"), jtr_format: None },

        // === Blockchain / Cryptocurrency ===
        HashSignature { name: "Bitcoin/Litecoin wallet", regex: Regex::new(r"^\$bitcoin\$").unwrap(), hashcat_mode: Some("11300"), jtr_format: Some("bitcoin") },
        HashSignature { name: "Blockchain.info wallet", regex: Regex::new(r"^\$blockchain\$").unwrap(), hashcat_mode: Some("12700"), jtr_format: Some("blockchain") },
        HashSignature { name: "Ethereum wallet", regex: Regex::new(r"^\$ethereum\$").unwrap(), hashcat_mode: Some("15600"), jtr_format: Some("ethereum") },

        // === Encrypted archives ===
        HashSignature { name: "RAR3", regex: Regex::new(r"^\$RAR3\$").unwrap(), hashcat_mode: Some("12500"), jtr_format: Some("rar") },
        HashSignature { name: "RAR5", regex: Regex::new(r"^\$RAR5\$").unwrap(), hashcat_mode: Some("13000"), jtr_format: Some("rar5") },
        HashSignature { name: "7-Zip", regex: Regex::new(r"^\$7z\$").unwrap(), hashcat_mode: Some("11600"), jtr_format: Some("7z") },
        HashSignature { name: "KeePass", regex: Regex::new(r"^\$keepass\$").unwrap(), hashcat_mode: Some("13400"), jtr_format: None },
        HashSignature { name: "WinZip ($zip2$)", regex: Regex::new(r"^\$zip2\$").unwrap(), hashcat_mode: Some("13600"), jtr_format: Some("ZIP") },
        HashSignature { name: "PKZIP", regex: Regex::new(r"^\$pkzip2?\$").unwrap(), hashcat_mode: Some("17200"), jtr_format: Some("pkzip") },

        // === Encrypted documents ===
        HashSignature { name: "PDF", regex: Regex::new(r"^\$pdf\$").unwrap(), hashcat_mode: Some("10500"), jtr_format: Some("pdf") },
        HashSignature { name: "MS Office 2013+", regex: Regex::new(r"^\$office\$\*2013").unwrap(), hashcat_mode: Some("9600"), jtr_format: Some("office") },
        HashSignature { name: "MS Office 2010", regex: Regex::new(r"^\$office\$\*2010").unwrap(), hashcat_mode: Some("9500"), jtr_format: Some("office") },
        HashSignature { name: "MS Office 2007", regex: Regex::new(r"^\$office\$\*2007").unwrap(), hashcat_mode: Some("9400"), jtr_format: Some("office") },
        HashSignature { name: "MS Office 97-2003", regex: Regex::new(r"^\$oldoffice\$").unwrap(), hashcat_mode: Some("9700"), jtr_format: Some("oldoffice") },

        // === Disk encryption ===
        HashSignature { name: "BitLocker", regex: Regex::new(r"^\$bitlocker\$").unwrap(), hashcat_mode: Some("22100"), jtr_format: Some("bitlocker") },
        HashSignature { name: "FileVault 2", regex: Regex::new(r"^\$fvde\$").unwrap(), hashcat_mode: Some("16700"), jtr_format: Some("fvde2") },
        HashSignature { name: "TrueCrypt", regex: Regex::new(r"^\$truecrypt\$").unwrap(), hashcat_mode: None, jtr_format: Some("tc_aes_xts") },
        HashSignature { name: "VeraCrypt", regex: Regex::new(r"^\$veracrypt\$").unwrap(), hashcat_mode: None, jtr_format: Some("vc") },
        HashSignature { name: "LUKS", regex: Regex::new(r"^\$luks\$").unwrap(), hashcat_mode: Some("14600"), jtr_format: None },

        // === Other encryption / authentication ===
        HashSignature { name: "GPG/PGP", regex: Regex::new(r"^\$gpg\$").unwrap(), hashcat_mode: Some("17010"), jtr_format: Some("gpg") },
        HashSignature { name: "Ansible Vault", regex: Regex::new(r"^\$ansible\$").unwrap(), hashcat_mode: Some("16900"), jtr_format: Some("ansible") },

        // === Structured colon-delimited patterns ===
        // LM:NT pair -- hashcat -m 1000 expects bare NT hash, not the pair. Force JtR which
        // handles the colon format natively. Secretsdump parser extracts bare NTLM for hashcat.
        HashSignature { name: "NTLM (LM:NT pair)", regex: Regex::new(r"^[a-fA-F0-9]{32}:[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: None, jtr_format: Some("nt") },
        // NetNTLM: use [^\s:]+ for user/domain to support dotted names (CORP.LOCAL) and hyphens
        HashSignature { name: "NetNTLMv2", regex: Regex::new(r"^[^\s:]+::[^\s:]+:[a-fA-F0-9]{16}:[a-fA-F0-9]{32}:[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("5600"), jtr_format: Some("netntlmv2") },
        HashSignature { name: "NetNTLMv1", regex: Regex::new(r"^[^\s:]+::[^\s:]+:[a-fA-F0-9]{48}:[a-fA-F0-9]{48}:[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("5500"), jtr_format: Some("netntlm") },
        // WPA/WPA2 hashcat 22000 format: WPA*TYPE*PMKID/MIC*MAC_AP*MAC_STA*ESSID*...
        HashSignature { name: "WPA/WPA2 (hashcat 22000)", regex: Regex::new(r"^WPA\*[0-9]{2}\*[a-fA-F0-9]+\*[a-fA-F0-9]{12}\*[a-fA-F0-9]{12}\*").unwrap(), hashcat_mode: Some("22000"), jtr_format: None },

        // === Prefix-identified hex patterns ===
        HashSignature { name: "MSSQL 2012+", regex: Regex::new(r"^0x0200[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("1731"), jtr_format: Some("mssql12") },
        HashSignature { name: "MSSQL 2005", regex: Regex::new(r"^0x0100[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("132"), jtr_format: Some("mssql05") },
        HashSignature { name: "MySQL 4.1+", regex: Regex::new(r"^\*[a-fA-F0-9]{40}$").unwrap(), hashcat_mode: Some("300"), jtr_format: Some("mysql-sha1") },
        HashSignature { name: "Oracle 11g", regex: Regex::new(r"^S:[a-fA-F0-9]{60}$").unwrap(), hashcat_mode: Some("112"), jtr_format: Some("oracle11") },

        // === Generic fixed-length hex (most ambiguous, checked last) ===
        // These default to the most common algorithm for each length.
        // 32-char hex could also be: NTLM (1000), MD4 (900), LM (3000), DCC1 (1100)
        // 40-char hex could also be: MySQL 3.2.3 (200), RIPEMD-160 (6000)
        // 64-char hex could also be: SHA3-256 (17400), Keccak-256 (17800)
        // 96-char hex is effectively unambiguous (only SHA3-384 is an alternative)
        // 128-char hex could also be: SHA3-512 (17600), Whirlpool (6100)
        // Use --mode (-m) to override for rarer variants.
        HashSignature { name: "DES Crypt", regex: Regex::new(r"^[a-zA-Z0-9./]{13}$").unwrap(), hashcat_mode: Some("1500"), jtr_format: Some("descrypt") },
        HashSignature { name: "SHA-512", regex: Regex::new(r"^[a-fA-F0-9]{128}$").unwrap(), hashcat_mode: Some("1700"), jtr_format: Some("raw-sha512") },
        HashSignature { name: "SHA-384", regex: Regex::new(r"^[a-fA-F0-9]{96}$").unwrap(), hashcat_mode: Some("10800"), jtr_format: Some("raw-sha384") },
        HashSignature { name: "SHA-256", regex: Regex::new(r"^[a-fA-F0-9]{64}$").unwrap(), hashcat_mode: Some("1400"), jtr_format: Some("raw-sha256") },
        HashSignature { name: "SHA-1", regex: Regex::new(r"^[a-fA-F0-9]{40}$").unwrap(), hashcat_mode: Some("100"), jtr_format: Some("raw-sha1") },
        HashSignature { name: "MD5", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("0"), jtr_format: Some("raw-md5") },
    ];
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: usize,
    pub algo_name: String,
    pub hashcat_mode: Option<String>,
    pub jtr_format: Option<String>,
    pub hash_file_path: String,
    pub total_hashes: usize,
    pub status: String,
    pub speed: String,
    pub eta: String,
    /// Raw ETA in seconds for the current attack (for stage-level calculations)
    #[serde(default)]
    pub eta_seconds: i64,
    pub cracked: usize,
    pub engine_used: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CrackState {
    pub jobs: Vec<Job>,
    pub active_job_idx: Option<usize>,
    pub log: VecDeque<String>,
    pub recovered: Vec<ExportRecord>,
    pub is_paused: bool,
    pub show_help: bool,
    pub active_tab: usize,
    pub overall_status: String,
    pub start_time: Option<i64>,
    /// Epoch seconds when overall_status became "Finished". Freezes uptime/duration.
    #[serde(default)]
    pub end_time: Option<i64>,
    #[serde(default)]
    pub cascade_stage: Option<String>,
    #[serde(default)]
    pub cascade_plan: Vec<String>,
    /// Last completed cascade stage index (for resume). 0 = none completed.
    #[serde(default)]
    pub cascade_completed_idx: usize,
    /// Per-stage timing: (start_epoch, Option<end_epoch>) for each cascade stage.
    /// Index corresponds to stage index in cascade_plan.
    #[serde(default)]
    pub stage_times: Vec<(i64, Option<i64>)>,
    /// Current stage attack progress: (completed, total, last_completion_epoch).
    /// last_completion_epoch is used to compute per-attack average without clock drift.
    #[serde(skip)]
    pub stage_attack_progress: (usize, usize, i64),
    /// User requested skipping the current cascade stage via 'S' keybind.
    #[serde(skip)]
    pub skip_stage_requested: bool,
    /// PID of the active child process (hashcat/john). Used to kill on quit.
    #[serde(skip)]
    pub active_child_pid: Option<u32>,
    /// User requested quit -- signals orchestrator to terminate child and stop.
    #[serde(skip)]
    pub quit_requested: bool,
    /// Fast O(1) lookup for recovered hash deduplication: (hash, plaintext)
    #[serde(skip)]
    pub recovered_set: HashSet<(String, String)>,
    /// Epoch seconds of last session save, for debouncing
    #[serde(skip)]
    pub last_save_time: i64,
    /// Active search query for filtering recovered hashes
    #[serde(skip)]
    pub search_query: String,
    /// Whether search input mode is active
    #[serde(skip)]
    pub search_active: bool,
    /// Map of normalized hash -> associated account identifiers ("DOMAIN\\user" or "user")
    /// collected from structured input formats (secretsdump, shadow, kerberoast, responder).
    #[serde(default)]
    pub hash_accounts: HashMap<String, Vec<String>>,
    /// Cached report text and the recovered count when it was generated
    #[serde(skip)]
    pub cached_report_text: Option<(usize, String)>,
    /// Per-tab vertical scroll offsets for the 5 Main UI tabs (ephemeral UI state)
    #[serde(skip)]
    pub tab_scroll: [usize; 5],
}

impl CrackState {
    fn normalize_hash_key(hash: &str) -> String {
        if hash.chars().all(|c| c.is_ascii_hexdigit()) {
            hash.to_lowercase()
        } else {
            hash.to_string()
        }
    }

    /// Associate a parsed account ("DOMAIN\\user" or "user") with a hash.
    pub fn register_account(&mut self, hash: &str, account: String) {
        if hash.is_empty() || account.is_empty() {
            return;
        }
        let key = Self::normalize_hash_key(hash);
        let entry = self.hash_accounts.entry(key).or_default();
        if !entry.contains(&account) {
            entry.push(account);
        }
    }

    /// Look up all accounts associated with a hash.
    pub fn lookup_accounts(&self, hash: &str) -> Vec<String> {
        let key = Self::normalize_hash_key(hash);
        self.hash_accounts
            .get(&key)
            .or_else(|| self.hash_accounts.get(hash))
            .cloned()
            .unwrap_or_default()
    }

    /// Insert a recovered hash if not already seen. Automatically attaches any known
    /// account associations from `hash_accounts`. Returns true if inserted.
    pub fn insert_recovered(&mut self, mut record: ExportRecord) -> bool {
        if record.accounts.is_empty() {
            record.accounts = self.lookup_accounts(&record.hash);
        }
        let key = (record.hash.clone(), record.plaintext.clone());
        if self.recovered_set.insert(key) {
            self.recovered.push(record);
            true
        } else {
            false
        }
    }

    /// Rebuild the recovered_set from the recovered vec (e.g. after deserialization).
    pub fn rebuild_recovered_set(&mut self) {
        self.recovered_set = self.recovered
            .iter()
            .map(|r| (r.hash.clone(), r.plaintext.clone()))
            .collect();
    }

    /// Push a log message, trimming to max 200 entries via O(1) pop_front.
    pub fn push_log(&mut self, msg: String) {
        self.log.push_back(msg);
        while self.log.len() > 200 {
            self.log.pop_front();
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ExportRecord {
    pub hash: String,
    pub plaintext: String,
    pub algo: String,
    pub timestamp: String,
    #[serde(default)]
    pub accounts: Vec<String>,
}

/// Returns true if `algo_name` is a generic fixed-length hex signature whose
/// algorithm is ambiguous (e.g., 32-char hex could be MD5, NTLM, MD4, LM).
/// When `-m <mode>` is passed, ambiguous hex hashes are overridden by `-m`.
pub fn is_ambiguous_hex_algo(algo_name: &str) -> bool {
    matches!(
        algo_name,
        "MD5" | "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512"
    )
}

/// Resolve a user-specified Hashcat mode number (`-m <mode>`) to a human-readable
/// algorithm name and matching John the Ripper format (if known).
pub fn resolve_mode_override(mode: &str) -> (String, Option<String>) {
    match mode {
        "1000" => ("NTLM (Mode 1000)".to_string(), Some("nt".to_string())),
        "900" => ("MD4 (Mode 900)".to_string(), Some("raw-md4".to_string())),
        "3000" => ("LM (Mode 3000)".to_string(), Some("lm".to_string())),
        "1100" => ("Domain Cached Credentials v1 (Mode 1100)".to_string(), Some("mscash".to_string())),
        "17400" => ("SHA3-256 (Mode 17400)".to_string(), Some("raw-sha3".to_string())),
        "17500" => ("SHA3-384 (Mode 17500)".to_string(), Some("raw-sha3".to_string())),
        "17600" => ("SHA3-512 (Mode 17600)".to_string(), Some("raw-sha3".to_string())),
        "6100" => ("Whirlpool (Mode 6100)".to_string(), Some("whirlpool".to_string())),
        "6000" => ("RIPEMD-160 (Mode 6000)".to_string(), Some("ripemd-160".to_string())),
        "200" => ("MySQL 3.2.3 (Mode 200)".to_string(), Some("mysql".to_string())),
        _ => {
            if let Some(sig) = SIGNATURES.iter().find(|s| s.hashcat_mode == Some(mode)) {
                (
                    format!("{} (Mode {})", sig.name, mode),
                    sig.jtr_format.map(|f| f.to_string()),
                )
            } else {
                (format!("Mode {}", mode), None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_signatures_match_representative_samples() {
        let samples: Vec<(&str, String)> = vec![
            ("Bcrypt ($2*)", "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy".into()),
            ("Linux SHA-512 crypt", format!("$6$saltsalt${}", "a".repeat(86))),
            ("Linux SHA-256 crypt", format!("$5$saltsalt${}", "a".repeat(43))),
            ("Linux yescrypt", "$y$j9T$saltsalt$hashhash".into()),
            ("Argon2id", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA".into()),
            ("Argon2i", "$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA".into()),
            ("Argon2d", "$argon2d$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA".into()),
            ("scrypt ($7$)", "$7$C6..../....$saltsalt$hashhash".into()),
            ("phpass (WordPress/Joomla)", format!("$P${}", "B".repeat(31))),
            ("Apache APR1", format!("$apr1$salt1234${}", "a".repeat(22))),
            ("Django PBKDF2-SHA256", "pbkdf2_sha256$260000$saltsalt$aGFzaA==".into()),
            ("PBKDF2-SHA256 (Passlib)", "$pbkdf2-sha256$1000$lZ02zP/1Xl0$P6H/fC".into()),
            ("EPiServer", "$episerver$*0*aGFzaA==*c2FsdA==".into()),
            ("Cisco IOS Type 5", format!("$1$abcd${}", "a".repeat(22))),
            ("Cisco Type 8 (PBKDF2-SHA256)", "$8$salt1234$hash5678".into()),
            ("Cisco Type 9 (scrypt)", "$9$salt1234$hash5678".into()),
            ("MD5 Crypt", format!("$1$longsalt${}", "a".repeat(22))),
            ("Kerberos 5 TGS-REP", "$krb5tgs$23$*user$DOMAIN$spn*$abcdef123456".into()),
            ("Kerberos 5 AS-REP", "$krb5asrep$23$user@DOMAIN:abcdef123456".into()),
            ("Kerberos 5 Pre-Auth etype 23", "$krb5pa$23$user$DOMAIN$salt$abcdef".into()),
            ("Domain Cached Credentials 2", format!("$DCC2$10240#admin#{}", "a".repeat(32))),
            ("LDAP SSHA512", "{SSHA512}YWJjZGVmZ2g=".into()),
            ("LDAP SSHA256", "{SSHA256}YWJjZGVmZ2g=".into()),
            ("LDAP SHA512", "{SHA512}YWJjZGVmZ2g=".into()),
            ("LDAP SHA256", "{SHA256}YWJjZGVmZ2g=".into()),
            ("LDAP SSHA", "{SSHA}YWJjZGVmZ2g=".into()),
            ("LDAP SHA", "{SHA}YWJjZGVmZ2g=".into()),
            ("GRUB PBKDF2-SHA512", "grub.pbkdf2.sha512.10000.deadbeef.cafebabe".into()),
            ("Bitcoin/Litecoin wallet", "$bitcoin$64$abcdef$16$1234$25000$2$00$2$00".into()),
            ("Blockchain.info wallet", "$blockchain$v2$10$abcdef".into()),
            ("Ethereum wallet", "$ethereum$p*262144*8*1*abcdef".into()),
            ("RAR3", "$RAR3$*0*abcdef*123456".into()),
            ("RAR5", "$RAR5$16$abcdef$15$1234$8$5678".into()),
            ("7-Zip", "$7z$0$19$0$$16$abcdef".into()),
            ("KeePass", "$keepass$*2*6000*0*abcdef".into()),
            ("WinZip ($zip2$)", "$zip2$*0*3*0*abcdef*$/zip2$".into()),
            ("PKZIP", "$pkzip2$1*2*2*0*abcdef*$/pkzip2$".into()),
            ("PDF", "$pdf$4*4*128*-4*1*16*abcdef".into()),
            ("MS Office 2013+", "$office$*2013*100000*256*16*abcdef".into()),
            ("MS Office 2010", "$office$*2010*100000*128*16*abcdef".into()),
            ("MS Office 2007", "$office$*2007*20*128*16*abcdef".into()),
            ("MS Office 97-2003", "$oldoffice$1*abcdef*123456".into()),
            ("BitLocker", "$bitlocker$0$16$abcdef$1048576$12$1234$60$5678".into()),
            ("FileVault 2", "$fvde$1$16$abcdef$41000$123456".into()),
            ("TrueCrypt", "$truecrypt$abcdef".into()),
            ("VeraCrypt", "$veracrypt$abcdef".into()),
            ("LUKS", "$luks$1$sha256$aes$cbc-essiv:sha256$16$abcdef".into()),
            ("GPG/PGP", "$gpg$*0*1*128*abcdef".into()),
            ("Ansible Vault", "$ansible$0*0*abcdef*123456*7890ab".into()),
            ("NTLM (LM:NT pair)", format!("{}:{}", "a".repeat(32), "b".repeat(32))),
            ("NetNTLMv2", format!("user::CORP.LOCAL:{}:{}:{}", "a".repeat(16), "b".repeat(32), "c".repeat(64))),
            ("NetNTLMv1", format!("user::CORP:{}:{}:{}", "a".repeat(48), "b".repeat(48), "c".repeat(16))),
            ("WPA/WPA2 (hashcat 22000)", format!("WPA*02*{}*{}*{}*6d7977696669", "a".repeat(32), "b".repeat(12), "c".repeat(12))),
            ("MSSQL 2012+", format!("0x0200{}", "a".repeat(136))),
            ("MSSQL 2005", format!("0x0100{}", "a".repeat(88))),
            ("MySQL 4.1+", format!("*{}", "a".repeat(40))),
            ("Oracle 11g", format!("S:{}", "a".repeat(60))),
            ("DES Crypt", "aaKNIEDOaueR6".into()),
            ("SHA-512", "a".repeat(128)),
            ("SHA-384", "a".repeat(96)),
            ("SHA-256", "a".repeat(64)),
            ("SHA-1", "a".repeat(40)),
            ("MD5", "a".repeat(32)),
        ];

        assert_eq!(
            samples.len(),
            SIGNATURES.len(),
            "Test matrix must cover every single signature in SIGNATURES"
        );

        for (expected_name, sample) in &samples {
            let matched = SIGNATURES
                .iter()
                .find(|s| s.regex.is_match(sample))
                .unwrap_or_else(|| panic!("No signature matched sample for {}", expected_name));
            assert_eq!(
                matched.name, *expected_name,
                "Sample '{}' matched '{}' instead of '{}'",
                sample, matched.name, expected_name
            );
        }
    }

    #[test]
    fn test_resolve_mode_override() {
        let (name, jtr) = resolve_mode_override("1000");
        assert!(name.contains("NTLM"));
        assert_eq!(jtr.as_deref(), Some("nt"));

        let (name, jtr) = resolve_mode_override("17400");
        assert!(name.contains("SHA3-256"));
        assert_eq!(jtr.as_deref(), Some("raw-sha3"));

        assert!(is_ambiguous_hex_algo("MD5"));
        assert!(is_ambiguous_hex_algo("SHA-256"));
        assert!(!is_ambiguous_hex_algo("Bcrypt ($2*)"));
    }
}
