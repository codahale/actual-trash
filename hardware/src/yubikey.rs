//! USB PIV only. Never select the first available token or replace a key.
use actual_trash_identity::{SignError, SignError::Signing, Signer, VerifyingKey87};
use yubikit::{
    core::{Transport, Version},
    keys::{MlDsaParameterSet, PublicKey},
    piv::{
        KeyType, ManagementKey, ManagementKeyType, PinPolicy, PivError, PivPin, PivSession, Slot,
        TouchPolicy,
    },
    platform::pcsc::{self, PcscSmartCardConnection},
    smartcard::{SmartCardConnection, SmartCardError, Sw},
};
use zeroize::Zeroizing;

type Signature = Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>;
type DeviceResult<T> = Result<T, SignError>;

/// A USB PIV signer bound to a specific device, slot and public key.
/// Signing prompts on the controlling terminal for the PIN and requires touch.
pub struct YubiKey {
    vk: Box<VerifyingKey87>,
    serial: u32,
    slot: u8,
}

impl YubiKey {
    /// Provision an empty slot, then prove possession of the generated key.
    pub fn generate(serial: u32, slot: u8) -> DeviceResult<Self> {
        Self::enroll(serial, slot, true)
    }

    /// Enroll an existing on-device key after checking its policies and signing a challenge.
    pub fn attach(serial: u32, slot: u8) -> DeviceResult<Self> {
        Self::enroll(serial, slot, false)
    }

    fn enroll(serial: u32, slot: u8, create: bool) -> DeviceResult<Self> {
        validate(serial, slot)?;
        let signer = Self {
            vk: key(serial, slot, create)?,
            serial,
            slot,
        };
        crate::prove_device(&signer)?;
        Ok(signer)
    }

    /// Restore a trusted binding. The card is checked against it before each PIN prompt.
    pub fn from_trusted(serial: u32, slot: u8, vk: Box<VerifyingKey87>) -> DeviceResult<Self> {
        validate(serial, slot)?;
        Ok(Self { vk, serial, slot })
    }
}

fn validate(serial: u32, slot: u8) -> DeviceResult<()> {
    if serial == 0 || !matches!(slot, 0x82..=0x95 | 0x9a | 0x9c..=0x9e) {
        return Err(Signing("invalid YubiKey serial number or PIV slot"));
    }
    Ok(())
}

impl Signer for YubiKey {
    fn verifying_key(&self) -> &VerifyingKey87 {
        &self.vk
    }

    fn try_sign(&self, message: &[u8], context: &[u8]) -> DeviceResult<Signature> {
        sign(&self.vk, self.serial, self.slot, message, context)
    }
}

const ALGORITHM: KeyType = KeyType::MlDsa87;

fn open(serial: u32) -> DeviceResult<PivSession<PcscSmartCardConnection>> {
    let readers = pcsc::list_readers().map_err(|_| Signing("cannot list PC/SC readers"))?;
    // Use exclusive connections directly. The SDK's open helper can fall
    // back to shared access and stop other smart card agents.
    let cards = readers
        .iter()
        .filter(|r| pcsc::is_reader_usb(r))
        .filter_map(|r| PcscSmartCardConnection::new(r, true).ok());
    select(cards, serial)
}

fn select<C: SmartCardConnection>(
    cards: impl IntoIterator<Item = C>,
    serial: u32,
) -> DeviceResult<PivSession<C>> {
    let mut selected = None;
    for card in cards {
        if card.transport() != Transport::Usb {
            continue;
        }
        let Ok(mut session) = PivSession::new(card) else {
            continue;
        };
        if session.get_serial().ok() != Some(serial) {
            continue;
        }
        if selected.is_some() {
            return Err(Signing(
                "multiple YubiKeys have the requested serial number",
            ));
        }
        if session.version() < Version(6, 0, 0) {
            return Err(Signing("YubiKey ML-DSA requires PIV firmware 6 or later"));
        }
        selected = Some(session);
    }
    selected.ok_or(Signing(
        "requested USB YubiKey unavailable, busy or missing PIV",
    ))
}

fn slot(id: u8) -> DeviceResult<Slot> {
    Slot::key_slots()
        .find(|s| *s as u8 == id)
        .ok_or(Signing("invalid PIV key slot"))
}

fn public_key(key: &PublicKey) -> DeviceResult<Box<VerifyingKey87>> {
    if let PublicKey::MlDsa(key) = key
        && key.parameter_set == MlDsaParameterSet::MlDsa87
        && let Ok(raw) = key.key.as_slice().try_into()
    {
        return Ok(Box::new(VerifyingKey87::from_bytes(raw)));
    }
    Err(Signing("invalid PIV ML-DSA-87 public key"))
}

// yubikit 1.0.0-beta.1 indexes the slot policy without checking its length.
// Use its APDU transport and decode only the four key-slot metadata fields.
// https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/metadata.html
fn slot_metadata<C: SmartCardConnection>(
    session: &mut PivSession<C>,
    slot: Slot,
) -> Result<Vec<u8>, SmartCardError> {
    session
        .protocol_mut()
        .send_apdu(0, 0xf7, 0, slot as u8, &[])
}

fn read_key<C: SmartCardConnection>(
    session: &mut PivSession<C>,
    slot: Slot,
) -> DeviceResult<Box<VerifyingKey87>> {
    let bytes =
        slot_metadata(session, slot).map_err(|_| Signing("cannot read PIV slot metadata"))?;
    decode_key(&bytes)
}

fn decode_key(mut bytes: &[u8]) -> DeviceResult<Box<VerifyingKey87>> {
    const INVALID: &str = "invalid PIV slot metadata";
    let mut fields = [None; 4];
    while !bytes.is_empty() {
        let (field, rest) = asn1::strip_tlv(bytes).map_err(|_| Signing(INVALID))?;
        let Some(tag @ 1..=4) = field.tag().as_u8() else {
            return Err(Signing(INVALID));
        };
        if fields[usize::from(tag - 1)].replace(field.data()).is_some() {
            return Err(Signing(INVALID));
        }
        bytes = rest;
    }
    let [Some(algorithm), Some(policy), Some(origin), Some(public)] = fields else {
        return Err(Signing(INVALID));
    };
    if algorithm != [ALGORITHM as u8] || origin != [1] {
        return Err(Signing(
            "PIV requires an ML-DSA-87 key generated on the device",
        ));
    }
    if policy != [PinPolicy::Always as u8, TouchPolicy::Always as u8] {
        return Err(Signing("PIV requires PIN and touch policies set to always"));
    }
    let key = asn1::parse_single::<asn1::Tlv<'_>>(public).map_err(|_| Signing(INVALID))?;
    if key.tag().as_u8() != Some(0x87) {
        return Err(Signing(INVALID));
    }
    let raw = key.data().try_into().map_err(|_| Signing(INVALID))?;
    Ok(Box::new(VerifyingKey87::from_bytes(raw)))
}

fn require_empty<C: SmartCardConnection>(
    session: &mut PivSession<C>,
    slot: Slot,
) -> DeviceResult<()> {
    match slot_metadata(session, slot) {
        Err(SmartCardError::Apdu { sw, data })
            if sw == Sw::ReferenceDataNotFound as u16 && data.is_empty() =>
        {
            Ok(())
        }
        Ok(_) => Err(Signing("PIV slot occupied, refusing to overwrite a key")),
        Err(_) => Err(Signing("cannot establish that the PIV slot is empty")),
    }
}

fn prompt(label: &str) -> DeviceResult<Zeroizing<String>> {
    rpassword::prompt_password(label)
        .map(Zeroizing::new)
        .map_err(|_| Signing("cannot read YubiKey credentials from the controlling terminal"))
}

fn management_key(kind: ManagementKeyType, hex: &str) -> DeviceResult<ManagementKey> {
    if hex.len() != kind.key_len() * 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Signing("invalid hexadecimal PIV management key"));
    }
    let mut bytes = Zeroizing::new(vec![0; kind.key_len()]);
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| Signing("invalid hexadecimal PIV management key"))?;
    }
    ManagementKey::new(kind, &bytes).map_err(|_| Signing("invalid PIV management key"))
}

fn generate<C: SmartCardConnection>(
    session: &mut PivSession<C>,
    slot: Slot,
    authenticate: impl FnOnce(&mut PivSession<C>) -> DeviceResult<()>,
) -> DeviceResult<Box<VerifyingKey87>> {
    require_empty(session, slot)?;
    authenticate(session)?;
    require_empty(session, slot)?;
    let generated = session
        .generate_key(slot, ALGORITHM, PinPolicy::Always, TouchPolicy::Always)
        .map_err(|_| Signing("PIV key generation failed, check the slot before retrying"))?;
    let vk = read_key(session, slot)?;
    if public_key(&generated)? != vk {
        return Err(Signing("PIV key changed during generation"));
    }
    Ok(vk)
}

fn key(serial: u32, id: u8, create: bool) -> DeviceResult<Box<VerifyingKey87>> {
    let slot = slot(id)?;
    let mut session = open(serial)?;
    if create {
        generate(&mut session, slot, |s| {
            let kind = s.management_key_type();
            let hex = prompt(&format!(
                "YubiKey {serial} slot {id:02x} PIV management key ({kind}, hex): "
            ))?;
            let key = management_key(kind, &hex)?;
            s.authenticate(&key)
                .map_err(|_| Signing("PIV management authentication failed"))
        })
    } else {
        read_key(&mut session, slot)
    }
}

const INVALID_PIN: &str = "PIV PIN must contain 6 to 8 characters in at most 8 UTF-8 bytes";

fn parse_pin(value: &str) -> DeviceResult<PivPin> {
    // Firmware 5.7+ counts code points. The VERIFY field still holds eight bytes.
    if value.len() > 8 || value.chars().count() < 6 {
        return Err(Signing(INVALID_PIN));
    }
    PivPin::new(value).map_err(|_| Signing(INVALID_PIN))
}

fn sign(
    vk: &VerifyingKey87,
    serial: u32,
    id: u8,
    message: &[u8],
    context: &[u8],
) -> DeviceResult<Signature> {
    let slot = slot(id)?;
    let mut session = open(serial)?;
    sign_on_card(&mut session, slot, vk, message, context, || {
        prompt(&format!("YubiKey {serial} slot {id:02x} PIV PIN: "))
    })
}

fn sign_on_card<C: SmartCardConnection>(
    session: &mut PivSession<C>,
    slot: Slot,
    vk: &VerifyingKey87,
    message: &[u8],
    context: &[u8],
    prompt_pin: impl FnOnce() -> DeviceResult<Zeroizing<String>>,
) -> DeviceResult<Signature> {
    if read_key(session, slot)?.as_ref() != vk {
        return Err(Signing("PIV key differs from the enrolled identity"));
    }
    let pin = parse_pin(&prompt_pin()?)?;
    session.verify_pin(&pin).map_err(|e| match e {
        PivError::InvalidPin(0) => Signing("PIV PIN blocked"),
        PivError::InvalidPin(remaining) => {
            eprintln!("YubiKey reports {remaining} PIV PIN attempts remaining");
            Signing("incorrect PIV PIN, no retry attempted")
        }
        _ => Signing("PIV PIN verification failed"),
    })?;
    drop(pin);
    eprintln!("Touch the YubiKey to sign");
    session
        .sign_with_context(slot, ALGORITHM, message, context)
        .map_err(|_| Signing("PIV signing failed or touch canceled"))?
        .into_boxed_slice()
        .try_into()
        .map_err(|_| Signing("invalid PIV signature length"))
}

#[cfg(test)]
mod tests;
