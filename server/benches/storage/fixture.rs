//! Public benchmark seeds. Use deterministic signatures for reproducible event bytes.
use actual_trash_keys::{
    DecapsulationKey1024, Identity, SigningRequest, State,
    certificate::{Body, CosignResponse, Pins},
    leaf_hash,
};
use std::sync::LazyLock;
use verified_garbage::mldsa87::SigningKey87;

pub static LOG: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[77; 32]).unwrap());
pub static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[78; 32]).unwrap());

pub fn pins() -> Pins<'static> {
    Pins::new(LOG.verifying_key(), [WITNESS.verifying_key()], 1, 0).unwrap()
}

pub fn sign(body: &Body) -> Vec<u8> {
    let log = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    witnessed(body, &log)
}
pub fn witnessed(body: &Body, log: &actual_trash_keys::certificate::Signature) -> Vec<u8> {
    let time = 1_700_000_000 + body.tree_size();
    let mut reply = time.to_be_bytes().to_vec();
    reply.extend_from_slice(
        &WITNESS
            .sign(&body.timestamped(time), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let response = (
        Identity::from(WITNESS.verifying_key()),
        CosignResponse::parse(&reply).unwrap(),
    );
    pins().assemble(body, log, &[response].into()).unwrap()
}

pub fn generate(n: usize) -> Vec<Vec<u8>> {
    let mut events = Vec::with_capacity(2 * n);
    let mut updates = Vec::with_capacity(n);
    for i in 0..n {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let key = SigningKey87::from_seed(&seed).unwrap();
        let vk = key.verifying_key();
        let sign_event = |request: SigningRequest<'_>| {
            let signature = key
                .sign_deterministic(request.message(), request.context())
                .unwrap();
            request.finish(&signature).unwrap()
        };
        let receiver = |generation| {
            let mut seed = [generation; 64];
            seed[..8].copy_from_slice(&(i as u64).to_be_bytes());
            DecapsulationKey1024::from_seed(&seed).unwrap()
        };
        let initial = receiver(1);
        let raw = sign_event(SigningRequest::publish(vk, None, Some(&initial)).unwrap());
        let hash = leaf_hash(&raw);
        events.push(raw);
        let next = if i % 8 == 7 {
            SigningRequest::revoke(vk)
        } else {
            let previous = State::Active {
                seq: 0,
                ek: Some(Box::new(initial.encapsulation_key().clone())),
                leaf_hash: hash,
            };
            SigningRequest::publish(vk, Some(&previous), Some(&receiver(2))).unwrap()
        };
        updates.push((hash, sign_event(next)));
    }
    // Shuffle by registration hash, independent of identity and append order.
    updates.sort_unstable_by_key(|(hash, _)| *hash);
    events.extend(updates.into_iter().map(|(_, raw)| raw));
    events
}
