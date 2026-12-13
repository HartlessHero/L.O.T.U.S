#![forbid(unsafe_code)]

//! Offline release signing. The secret key is a file the operator keeps
//! offline; this tool never generates or stores one in the vault.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use slh_dsa::signature::{Keypair, Signer, Verifier};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

fn main() {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("keygen") => keygen(args),
        Some("sign") => sign(args),
        Some("verify") => verify(args),
        Some("--version") | Some("-V") => {
            println!("lotus-release {}", lotus_core::VERSION);
            Ok(())
        }
        Some("--help") | Some("-h") | None => {
            usage();
            Ok(())
        }
        Some(other) => Err(format!("unknown command {other}")),
    };
    if let Err(error) = result {
        eprintln!("lotus-release: {error}");
        std::process::exit(1);
    }
}

fn usage() {
    println!("lotus-release {}", lotus_core::VERSION);
    println!("usage:");
    println!("  lotus-release keygen --out <prefix>");
    println!("  lotus-release sign --key <prefix.sk> --in <binary> --out <signature>");
    println!("  lotus-release verify --pub <prefix.pk> --in <binary> --sig <signature>");
    println!();
    println!("SLH-DSA-SHA2-128s (FIPS 205). Keep the .sk file offline and never commit it.");
}

fn keygen(args: impl Iterator<Item = String>) -> Result<(), String> {
    let options = parse_args(args, &["--out"])?;
    let prefix = PathBuf::from(&options["--out"]);
    if prefix.with_extension("sk").exists() || prefix.with_extension("pk").exists() {
        return Err("refusing to overwrite an existing key".into());
    }
    let signing = SigningKey::<Sha2_128s>::new(&mut rand::rng());
    let verifying = signing.verifying_key();
    let sk = prefix.with_extension("sk");
    let pk = prefix.with_extension("pk");
    write_secret(&sk, signing.to_bytes().as_slice())?;
    fs::write(&pk, verifying.to_bytes().as_slice()).map_err(|error| error.to_string())?;
    println!(
        "wrote {} (secret, keep offline) and {} (public, distribute)",
        sk.display(),
        pk.display()
    );
    Ok(())
}

fn sign(args: impl Iterator<Item = String>) -> Result<(), String> {
    let options = parse_args(args, &["--key", "--in", "--out"])?;
    let key = Zeroizing::new(fs::read(&options["--key"]).map_err(|error| error.to_string())?);
    let signing = SigningKey::<Sha2_128s>::try_from(key.as_slice())
        .map_err(|_| "not an SLH-DSA-SHA2-128s signing key".to_owned())?;
    let message = fs::read(&options["--in"]).map_err(|error| error.to_string())?;
    let signature = signing.sign(&message);
    fs::write(&options["--out"], signature.to_vec()).map_err(|error| error.to_string())?;
    println!("signature written");
    Ok(())
}

fn verify(args: impl Iterator<Item = String>) -> Result<(), String> {
    let options = parse_args(args, &["--pub", "--in", "--sig"])?;
    let key = fs::read(&options["--pub"]).map_err(|error| error.to_string())?;
    let verifying = VerifyingKey::<Sha2_128s>::try_from(key.as_slice())
        .map_err(|_| "not an SLH-DSA-SHA2-128s public key".to_owned())?;
    let message = fs::read(&options["--in"]).map_err(|error| error.to_string())?;
    let signature = fs::read(&options["--sig"]).map_err(|error| error.to_string())?;
    let signature = Signature::<Sha2_128s>::try_from(signature.as_slice())
        .map_err(|_| "malformed SLH-DSA signature".to_owned())?;
    verifying
        .verify(&message, &signature)
        .map_err(|_| "signature does not verify".to_owned())?;
    println!("signature verifies");
    Ok(())
}

fn parse_args(
    mut args: impl Iterator<Item = String>,
    allowed: &[&str],
) -> Result<HashMap<String, String>, String> {
    let mut values = HashMap::new();
    while let Some(arg) = args.next() {
        if !allowed.contains(&arg.as_str()) {
            return Err(format!("unknown argument {arg}"));
        }
        if values.contains_key(&arg) {
            return Err(format!("{arg} supplied twice"));
        }
        let value = args.next().ok_or(format!("{arg} needs a value"))?;
        values.insert(arg, value);
    }
    for flag in allowed {
        if !values.contains_key(*flag) {
            return Err(format!("{flag} is required"));
        }
    }
    Ok(values)
}

#[cfg(unix)]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| error.to_string())?;
    file.write_all(bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())
}

#[cfg(not(unix))]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let signing = SigningKey::<Sha2_128s>::new(&mut rand::rng());
        let verifying = signing.verifying_key();
        let message = b"lotus release artifact";
        let signature = signing.sign(message);
        assert!(verifying.verify(message, &signature).is_ok());
        let mut tampered = signature.to_vec();
        tampered[0] ^= 1;
        let tampered = Signature::<Sha2_128s>::try_from(tampered.as_slice()).unwrap();
        assert!(verifying.verify(message, &tampered).is_err());
    }
}
