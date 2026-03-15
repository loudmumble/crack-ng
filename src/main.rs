use anyhow::{Context, Result};
use clap::Parser;
use regex::Regex;
use std::process::Command;
use std::{fs, path::PathBuf};

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// File containing hashes
    #[arg(short, long)]
    hashes: PathBuf,

    /// Wordlist/dictionary
    #[arg(short, long)]
    wordlist: Option<PathBuf>,

    /// Force CPU execution (John the Ripper)
    #[arg(long)]
    force_cpu: bool,

    /// Force GPU execution (Hashcat)
    #[arg(long)]
    force_gpu: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum HashType {
    MD5,
    SHA1,
    SHA256,
    SHA512,
    Bcrypt,
    NTLM,
    Unknown,
}

impl HashType {
    fn hashcat_mode(&self) -> Option<&'static str> {
        match self {
            HashType::MD5 => Some("0"),
            HashType::SHA1 => Some("100"),
            HashType::SHA256 => Some("1400"),
            HashType::SHA512 => Some("1700"),
            HashType::Bcrypt => Some("3200"),
            HashType::NTLM => Some("1000"),
            HashType::Unknown => None,
        }
    }

    fn jtr_format(&self) -> Option<&'static str> {
        match self {
            HashType::MD5 => Some("raw-md5"),
            HashType::SHA1 => Some("raw-sha1"),
            HashType::SHA256 => Some("raw-sha256"),
            HashType::SHA512 => Some("raw-sha512"),
            HashType::Bcrypt => Some("bcrypt"),
            HashType::NTLM => Some("nt"),
            HashType::Unknown => None,
        }
    }
}

fn identify_hash(hash: &str) -> HashType {
    let md5_re = Regex::new(r"^[a-fA-F0-9]{32}$").unwrap();
    let sha1_re = Regex::new(r"^[a-fA-F0-9]{40}$").unwrap();
    let sha256_re = Regex::new(r"^[a-fA-F0-9]{64}$").unwrap();
    let sha512_re = Regex::new(r"^[a-fA-F0-9]{128}$").unwrap();
    let bcrypt_re = Regex::new(r"^\$2[abyx]\$\d{2}\$[./A-Za-z0-9]{53}$").unwrap();
    let ntlm_re = Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(); // Often overlaps with MD5

    if bcrypt_re.is_match(hash) {
        HashType::Bcrypt
    } else if sha512_re.is_match(hash) {
        HashType::SHA512
    } else if sha256_re.is_match(hash) {
        HashType::SHA256
    } else if sha1_re.is_match(hash) {
        HashType::SHA1
    } else if md5_re.is_match(hash) {
        // Simple heuristic: If it looks like NTLM/MD5, we default to MD5 for raw
        HashType::MD5
    } else {
        HashType::Unknown
    }
}

fn has_gpu() -> bool {
    Command::new("nvidia-smi")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn main() -> Result<()> {
    let args = Args::parse();
    
    println!("[*] crack-ng - The Ultimate Hashcat/JtR Orchestrator");
    println!("[*] Analyzing {}...", args.hashes.display());

    let content = fs::read_to_string(&args.hashes).context("Failed to read hash file")?;
    let first_hash = content.lines().next().context("Hash file is empty")?.trim();

    let hash_type = identify_hash(first_hash);
    println!("[+] Identified hash type: {:?}", hash_type);

    if hash_type == HashType::Unknown {
        println!("[-] Cannot determine hash type. Fallback to Jumbo John auto-detect.");
        run_jtr(&args, None)?;
        return Ok(());
    }

    let use_gpu = if args.force_gpu {
        true
    } else if args.force_cpu {
        false
    } else {
        has_gpu()
    };

    if use_gpu && hash_type.hashcat_mode().is_some() {
        println!("[+] GPU detected. Routing to Hashcat optimized kernel...");
        run_hashcat(&args, hash_type.hashcat_mode().unwrap())?;
    } else {
        println!("[+] CPU fallback or requested. Routing to Jumbo John OpenMP...");
        run_jtr(&args, hash_type.jtr_format())?;
    }

    Ok(())
}

fn run_hashcat(args: &Args, mode: &str) -> Result<()> {
    let mut cmd = Command::new("hashcat");
    cmd.arg("-a").arg("0"); // Dictionary attack
    cmd.arg("-m").arg(mode);
    cmd.arg(&args.hashes);

    if let Some(wordlist) = &args.wordlist {
        cmd.arg(wordlist);
    } else {
        cmd.arg("/usr/share/wordlists/rockyou.txt");
    }

    println!("[*] Executing: {:?}", cmd);
    
    // We would stream stdout in a real app
    let _status = cmd.status().context("Failed to execute hashcat. Is it installed?")?;
    Ok(())
}

fn run_jtr(args: &Args, format: Option<&str>) -> Result<()> {
    let mut cmd = Command::new("john");
    
    if let Some(fmt) = format {
        cmd.arg(format!("--format={}", fmt));
    }
    
    if let Some(wordlist) = &args.wordlist {
        cmd.arg(format!("--wordlist={}", wordlist.display()));
    }

    cmd.arg(&args.hashes);

    println!("[*] Executing: {:?}", cmd);
    
    let _status = cmd.status().context("Failed to execute john. Is it installed?")?;
    
    // Show cracked
    let mut show_cmd = Command::new("john");
    show_cmd.arg("--show").arg(&args.hashes);
    let _ = show_cmd.status();

    Ok(())
}
