#[path = "../../tests/support/fixtures.rs"]
pub mod fixtures;
#[path = "../../tests/support/key_text.rs"]
pub mod key_text;
#[path = "../../tests/support/keys.rs"]
pub mod keys;
#[path = "../../tests/support/layout.rs"]
pub mod layout;
#[path = "../../tests/support/messages.rs"]
pub mod messages;
#[path = "../../tests/support/signatures.rs"]
pub mod signatures;

/// Zero-defaulting byte reader so libFuzzer exercises every input length
/// starting from 0 bytes instead of rejecting short inputs.
pub struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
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

    pub fn rest(self) -> &'a [u8] {
        self.0
    }
}
