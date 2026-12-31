//! Drive the real SDK over scripted USB card replies. No reader or TTY access.
use super::*;
use actual_trash_identity::{Signer, SigningKey87};
use proptest::prelude::*;
use std::collections::VecDeque;
use yubikit::core::Connection;

struct Step {
    instruction: u8,
    request: Option<Vec<u8>>,
    data: Vec<u8>,
    status: u16,
}

struct Card {
    transport: Transport,
    steps: VecDeque<Step>,
}

impl Card {
    fn new(serial: u32) -> Self {
        let mut card = Self {
            transport: Transport::Usb,
            steps: VecDeque::new(),
        };
        card.reply(0xa4, vec![]); // Select PIV
        card.reply(0xfd, vec![6, 0, 0]);
        card.reply(0xf7, vec![1, 1, 0x0c, 2, 2, 0, 1]); // AES-256 management key
        card.reply(0xf8, serial.to_be_bytes().to_vec());
        card
    }

    fn reply(&mut self, instruction: u8, data: Vec<u8>) -> &mut Step {
        self.steps.push_back(Step {
            instruction,
            request: None,
            data,
            status: 0x9000,
        });
        self.steps.back_mut().unwrap()
    }

    fn session(self) -> PivSession<Self> {
        select([self], 42).unwrap()
    }
}

impl Connection for Card {
    type Error = SmartCardError;
    fn close(&mut self) {}
}

impl SmartCardConnection for Card {
    fn transport(&self) -> Transport {
        self.transport
    }

    fn send_and_receive(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), SmartCardError> {
        let step = self.steps.pop_front().expect("unexpected card command");
        assert_eq!(apdu[1], step.instruction);
        if let Some(request) = step.request {
            assert_eq!(apdu[3], 0x9c);
            if step.instruction == 0x87 {
                assert_eq!(apdu[2], 0xe4);
            }
            let len = u16::from_be_bytes([apdu[5], apdu[6]]) as usize;
            assert_eq!(&apdu[7..7 + len], request);
        }
        Ok((step.data, step.status))
    }
}

fn tlv(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut result = vec![tag];
    match data.len() {
        n @ 0..128 => result.push(n as u8),
        n @ 128..256 => result.extend([0x81, n as u8]),
        n => {
            result.push(0x82);
            result.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    result.extend(data);
    result
}

fn metadata(vk: &VerifyingKey87) -> Vec<u8> {
    let mut data = vec![1, 1, 0xe4, 2, 2, 3, 2, 3, 1, 1];
    data.extend(tlv(4, &tlv(0x87, vk.as_bytes())));
    data
}

#[test]
fn exact_usb_serial_and_firmware_required() {
    assert!(select([Card::new(43)], 42).is_err());
    assert!(select([Card::new(42), Card::new(42)], 42).is_err());
    assert!(select([Card::new(3), Card::new(42)], 42).is_ok());
    let mut card = Card::new(42);
    card.transport = Transport::Nfc;
    assert!(select([card], 42).is_err());
    let mut old = Card::new(42);
    old.steps[1].data = vec![5, 7, 1];
    assert!(select([old], 42).is_err());
    assert!(slot(0xf9).is_err());
}

#[test]
fn generation_requires_two_confirmed_empty_reads() {
    let key = SigningKey87::from_seed(&[3; 32]).unwrap();
    let vk = key.verifying_key();
    for status in [0x9000, 0x6a82, 0x6982, 0x6a88] {
        let mut card = Card::new(42);
        card.reply(0xf7, metadata(vk)).status = status;
        assert!(generate(&mut card.session(), Slot::Signature, |_| panic!()).is_err());
    }
    let mut denied = Card::new(42);
    denied.reply(0xf7, vec![]).status = 0x6a88;
    assert!(
        generate(&mut denied.session(), Slot::Signature, |_| Err(Signing(
            "denied"
        )))
        .is_err()
    );
    let mut occupied = Card::new(42);
    occupied.reply(0xf7, vec![]).status = 0x6a88;
    occupied.reply(0xf7, metadata(vk));
    assert!(generate(&mut occupied.session(), Slot::Signature, |_| Ok(())).is_err());
    let mut card = Card::new(42);
    for _ in 0..2 {
        card.reply(0xf7, vec![]).status = 0x6a88;
    }
    let data = [vec![0x7f], tlv(0x49, &tlv(0x87, vk.as_bytes()))].concat();
    card.reply(0x47, data).request = Some(vec![0xac, 9, 0x80, 1, 0xe4, 0xaa, 1, 3, 0xab, 1, 2]);
    card.reply(0xf7, metadata(vk));
    let actual = generate(&mut card.session(), Slot::Signature, |_| Ok(())).unwrap();
    assert_eq!(actual.as_ref(), vk);
}

#[test]
fn malformed_metadata_cannot_prompt_or_authorize_generation() {
    let key = SigningKey87::from_seed(&[3; 32]).unwrap();
    let vk = key.verifying_key();
    let valid = metadata(vk);
    let invalid = [
        [&valid[..3], &tlv(2, &[]), &valid[7..]].concat(),
        [&valid[..3], &tlv(2, &[3]), &valid[7..]].concat(),
        [&valid[..3], &tlv(2, &[3, 2, 0]), &valid[7..]].concat(),
        valid[..3].to_vec(),
        [&valid[..3], &valid[7..]].concat(),
        [&valid[..7], &valid[3..]].concat(),
        [&valid[..], &[2, 2, 3, 2]].concat(),
        valid[..valid.len() - 1].to_vec(),
        [&valid[..10], &tlv(4, &tlv(0x87, &[0; 8]))].concat(),
        [&valid[..10], &tlv(4, &tlv(0x86, vk.as_bytes()))].concat(),
        [&valid[..10], &tlv(4, &[&valid[14..], &[1, 0]].concat())].concat(),
    ];
    for data in invalid {
        let mut card = Card::new(42);
        card.reply(0xf7, data.clone());
        card.reply(0xf7, data);
        let mut session = card.session();
        assert!(sign_on_card(&mut session, Slot::Signature, vk, b"m", b"c", || panic!()).is_err());
        assert!(generate(&mut session, Slot::Signature, |_| panic!()).is_err());
    }
}

#[test]
fn check_origin_algorithm_policies_and_binding_before_pin() {
    let key = SigningKey87::from_seed(&[3; 32]).unwrap();
    let vk = key.verifying_key();
    let invalid = [(2, 0xe3), (5, 2), (6, 3), (9, 2)].map(|(pos, value)| {
        let mut data = metadata(vk);
        data[pos] = value;
        data
    });
    let other = SigningKey87::from_seed(&[4; 32]).unwrap();
    for data in invalid.into_iter().chain([metadata(other.verifying_key())]) {
        let mut card = Card::new(42);
        card.reply(0xf7, data);
        assert!(
            sign_on_card(
                &mut card.session(),
                Slot::Signature,
                vk,
                b"m",
                b"c",
                || panic!()
            )
            .is_err()
        );
    }
}

fn pin() -> DeviceResult<Zeroizing<String>> {
    Ok(Zeroizing::new("123456".into()))
}

#[test]
fn invalid_pin_lengths_never_reach_the_card() {
    let key = SigningKey87::from_seed(&[3; 32]).unwrap();
    for value in ["", "1", "12345", "123456789", "££££", "é1234", "ééé123"] {
        let mut card = Card::new(42);
        card.reply(0xf7, metadata(key.verifying_key()));
        // The scripted card fails the test if it receives VERIFY.
        assert!(matches!(
            sign_on_card(
                &mut card.session(),
                Slot::Signature,
                key.verifying_key(),
                b"m",
                b"c",
                || Ok(Zeroizing::new(value.into()))
            ),
            Err(Signing(INVALID_PIN))
        ));
    }
    for value in ["123456", "a#%b789", "01234567", "éé1234"] {
        assert!(parse_pin(value).is_ok());
    }
}

#[test]
fn failed_pin_touch_and_short_signature_are_terminal() {
    let key = SigningKey87::from_seed(&[3; 32]).unwrap();
    for (verify, sign) in [
        (0x63c2, None),
        (0x63c0, None),
        (0x9000, Some(0x6985)),
        (0x9000, Some(0x9000)),
    ] {
        let mut card = Card::new(42);
        card.reply(0xf7, metadata(key.verifying_key()));
        card.reply(0x20, vec![]).status = verify;
        if let Some(sw) = sign {
            card.reply(0x87, tlv(0x7c, &tlv(0x82, &[1; 8]))).status = sw;
        }
        assert!(
            sign_on_card(
                &mut card.session(),
                Slot::Signature,
                key.verifying_key(),
                b"m",
                b"c",
                pin
            )
            .is_err()
        );
    }
}

struct ScriptedSigner(SigningKey87);

impl Signer for ScriptedSigner {
    fn verifying_key(&self) -> &VerifyingKey87 {
        self.0.verifying_key()
    }

    fn try_sign(&self, message: &[u8], context: &[u8]) -> DeviceResult<Signature> {
        let signature = self.0.try_sign(message, context)?;
        let mut card = Card::new(42);
        card.reply(0xf7, metadata(self.verifying_key()));
        card.reply(0x20, vec![]);
        let mut request = vec![0x82, 0];
        request.extend(tlv(0x87, context));
        request.extend(tlv(0x81, message));
        card.reply(0x87, tlv(0x7c, &tlv(0x82, signature.as_slice())))
            .request = Some(tlv(0x7c, &request));
        sign_on_card(
            &mut card.session(),
            Slot::Signature,
            self.verifying_key(),
            message,
            context,
            pin,
        )
    }
}

#[test]
fn pure_signing_preserves_message_and_context() {
    let signer = ScriptedSigner(SigningKey87::from_seed(&[3; 32]).unwrap());
    for n in [32, 64, 104, 201, 330] {
        let message = vec![0xab; n];
        let context = b"test signing context";
        let actual = signer.try_sign(&message, context).unwrap();
        signer
            .verifying_key()
            .verify(&message, context, &actual)
            .unwrap();
    }
}

#[test]
fn attaching_an_existing_card_requires_recovery_before_publication() {
    use actual_trash_client::thin::{ClientStore, Deployment, Error, Publication};
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let witness = SigningKey87::from_seed(&[2; 32]).unwrap();
    let pins = Deployment {
        log: (log.verifying_key(), "https://log.test"),
        witnesses: vec![witness.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec!["https://directory.test"],
    };
    let signer = ScriptedSigner(SigningKey87::from_seed(&[3; 32]).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, pins.clone()).unwrap();
    let id = store.attach_yubikey(&signer, 42, 0x9c).unwrap();
    drop(store);
    let mut store = ClientStore::open(&path, pins).unwrap();
    assert!(store.owners()[&id].recovery);
    assert!(matches!(
        store.prepare_publish(&signer, Publication::Rotate),
        Err(Error::Restricted)
    ));
    assert!(store.retry_hashes(id).unwrap().is_empty());
    assert_eq!(store.revoke_certificate(&signer).unwrap().identity(), id);
}

proptest! {
    #[test]
    fn slot_metadata_requires_exact_policies(
        policy in prop_oneof![Just(vec![3, 2]), proptest::collection::vec(any::<u8>(), 0..16)],
        suffix in prop_oneof![Just(Vec::new()), proptest::collection::vec(any::<u8>(), 1..64)]
    ) {
        // A valid response can put policy after the public key.
        let key = [42; VerifyingKey87::SIZE];
        let mut data = vec![1, 1, 0xe4, 3, 1, 1];
        data.extend(tlv(4, &tlv(0x87, &key)));
        data.extend(tlv(2, &policy));
        data.extend(&suffix);
        let result = decode_key(&data);
        prop_assert_eq!(result.is_ok(), policy == [3, 2] && suffix.is_empty());
    }

    #[test]
    fn pin_length_is_bounded_in_both_characters_and_bytes(
        value in prop_oneof!["[a-z£]{4,10}", ".{0,12}"]
    ) {
        let allowed = (6..=8).contains(&value.chars().count()) && value.len() <= 8;
        prop_assert_eq!(parse_pin(&value).is_ok(), allowed);
    }

    #[test]
    fn only_valid_management_keys_are_accepted(text in prop_oneof!["[0-9a-fA-F]{64}", ".{0,70}"]) {
        let expected = text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit());
        prop_assert_eq!(management_key(ManagementKeyType::Aes256, &text).is_ok(), expected);
    }
}
