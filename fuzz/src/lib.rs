#[path = "../../server/tests/support/admission.rs"]
pub mod admission;
#[path = "../../server/tests/support/audit.rs"]
pub mod audit;
#[path = "../../messages/tests/support/fail_read_after.rs"]
pub mod fail_read_after;
#[path = "../../messages/tests/support/fault.rs"]
pub mod fault;
#[path = "../../messages/tests/support/fixtures.rs"]
pub mod fixtures;
#[path = "../../server/tests/support/http.rs"]
pub mod http;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "../../messages/tests/support/keys.rs"]
pub mod keys;
#[path = "../../messages/tests/support/layout.rs"]
pub mod layout;
#[path = "../../client/tests/support/local.rs"]
pub mod local;
#[path = "../../messages/tests/support/messages.rs"]
pub mod messages;
#[path = "../../client/tests/support/offline.rs"]
pub mod offline;
#[path = "../../server/tests/support/provision.rs"]
pub mod provision;
#[path = "../../messages/tests/support/scheduled.rs"]
pub mod scheduled;
#[path = "../../messages/tests/support/signatures.rs"]
pub mod signatures;
#[path = "../../server/tests/support/storage.rs"]
pub mod storage;
#[path = "../../client/tests/support/store.rs"]
pub mod store;
use actual_trash_client::sync::driver;
#[path = "../../client/tests/support/sync.rs"]
pub mod sync;
pub use key_events::log as tlog;

/// Zero-defaulting byte reader so libFuzzer exercises every input length
/// starting from 0 bytes instead of rejecting short inputs.
pub struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub fn remaining_len(&self) -> usize {
        self.0.len()
    }

    pub fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }

    pub fn bool(&mut self) -> bool {
        self.u8() & 1 != 0
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    pub fn u64(&mut self) -> u64 {
        u64::from_le_bytes([
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
        ])
    }

    pub fn i64(&mut self) -> i64 {
        i64::from_le_bytes(self.u64().to_le_bytes())
    }

    /// Consume a length-prefixed slice capped to `max_len` and the remaining input.
    pub fn bytes(&mut self, max_len: usize) -> &'a [u8] {
        let wanted = usize::from(self.u16()).min(max_len).min(self.0.len());
        let (head, tail) = self.0.split_at(wanted);
        self.0 = tail;
        head
    }

    pub fn rest(self) -> &'a [u8] {
        self.0
    }
}

/// Apply a structural mutation (XOR-splice, truncate, delete, or insert) to a
/// valid template so libFuzzer can reach both prefix/length checks and interior
/// field mutations without building large valid prefixes from scratch.
pub fn mutate_template(template: &[u8], op: u8, pos: u32, aux: u16, raw: &[u8]) -> Vec<u8> {
    if template.is_empty() {
        return raw.to_vec();
    }
    let len = template.len();
    match op % 4 {
        // XOR-splice `raw` starting at `pos`, appending any tail past `len`.
        0 => {
            let mut out = template.to_vec();
            if !raw.is_empty() {
                let start = (pos as usize) % len;
                for (i, &b) in raw.iter().enumerate() {
                    let idx = start + i;
                    if idx < out.len() {
                        out[idx] ^= b;
                    } else {
                        out.push(b);
                    }
                }
            }
            out
        }
        // Truncate at an arbitrary offset in `0..=len`.
        1 => {
            let cut = (pos as usize) % (len + 1);
            template[..cut].to_vec()
        }
        // Delete a slice of length `1..=min(len, 1 + aux)` starting at `pos`.
        2 => {
            let start = (pos as usize) % len;
            let del = (1 + usize::from(aux)).min(len - start);
            let mut out = Vec::with_capacity(len - del);
            out.extend_from_slice(&template[..start]);
            out.extend_from_slice(&template[start + del..]);
            out
        }
        // Insert `raw` (or a small non-empty byte run if `raw` is empty) at `pos`.
        _ => {
            let at = (pos as usize) % (len + 1);
            let mut out = Vec::with_capacity(len + raw.len().max(1));
            out.extend_from_slice(&template[..at]);
            if raw.is_empty() {
                let count = 1 + usize::from(aux % 64);
                let fill = (aux >> 8) as u8;
                out.resize(out.len() + count, fill);
            } else {
                out.extend_from_slice(raw);
            }
            out.extend_from_slice(&template[at..]);
            out
        }
    }
}
