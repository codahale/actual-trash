//! Manual check of a CLI-generated key in a disposable QA profile.
#![forbid(unsafe_code)]

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("Secure Enclave QA requires macOS 26 or newer");
    std::process::exit(1);
}

#[cfg(target_os = "macos")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use actual_trash_messages::{Identity, VerifyingKey87};
    use cryptokit::CryptoKitError;
    use cryptokit::secure_enclave::{
        SecureEnclaveAuthenticationContext as Authentication, SecureEnclaveMldsa87PrivateKey as Key,
    };
    use rusqlite::{Connection, OpenFlags};
    use zeroize::Zeroizing;

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [path, id] = args.as_slice() else {
        return Err("expected a disposable QA database path and identity".into());
    };
    let id: Identity = id.to_str().ok_or("invalid identity")?.parse()?;
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let data = db.query_row(
        "SELECT enclave_key FROM owners WHERE id=? AND enclave_key IS NOT NULL",
        [id.as_bytes()],
        |row| row.get::<_, Vec<u8>>(0).map(Zeroizing::new),
    )?;
    drop(db);

    let mut auth = Authentication::new()?;
    auth.set_interaction_not_allowed(true)?;
    let reopen = |bytes: &[u8]| {
        Key::from_data_representation_with_authentication_context(bytes, Some(&auth))
    };
    let public = |key: &Key| -> Result<VerifyingKey87, Box<dyn std::error::Error>> {
        Ok(VerifyingKey87::from_bytes(
            key.public_key()?.raw_representation().try_into()?,
        ))
    };
    let message = b"QA challenge";
    let context = b"actual-trash-v1 local:qa";
    let sign = |key: &Key| key.sign_with_context(message, Some(context));

    // A general failure to sign without UI must never count as a pass.
    let control_data = Zeroizing::new(Key::generate()?.data_representation()?);
    match reopen(&control_data[..4]) {
        Err(CryptoKitError::CorruptedData(_)) => {}
        Err(_) => return Err("unexpected error reopening the truncated control reference".into()),
        Ok(_) => return Err("a truncated control reference reopened".into()),
    }
    let control = reopen(&control_data)?;
    let vk = public(&control)?;
    let first = sign(&control)?;
    let sig = first.as_slice().try_into()?;
    vk.verify(message, context, sig)
        .map_err(|_| "control signature did not verify")?;
    if vk.verify(message, b"other", sig).is_ok() || first == sign(&control)? {
        return Err("control failed the context or repeated signing check".into());
    }
    let protected = reopen(&data)?;
    if Identity::from(&vk) == id || Identity::from(public(&protected)?) != id {
        return Err("reopened key does not match the QA identity".into());
    }
    match sign(&protected) {
        Err(CryptoKitError::InteractionNotAllowed(_)) => {}
        Err(_) => return Err("expected denial because interaction was disabled".into()),
        Ok(_) => return Err("enrolled key signed without user presence".into()),
    }
    println!("Control signed and verified. Enrolled key reopened and refused signing without UI.");
    Ok(())
}
