//! Values computed outside the crate. See vectors/README.md.

pub const KEYS: Vector = Vector(include_str!("../vectors/keys.txt"));
pub const DEM: Vector = Vector(include_str!("../vectors/dem.txt"));
pub const SIGNATURES: [Vector; 5] = [
    Vector(include_str!("../vectors/sign-0.txt")),
    Vector(include_str!("../vectors/sign-1048575.txt")),
    Vector(include_str!("../vectors/sign-1048576.txt")),
    Vector(include_str!("../vectors/sign-1048577.txt")),
    Vector(include_str!("../vectors/sign-2097152.txt")),
];

pub struct Vector(&'static str);

impl Vector {
    pub fn field(&self, name: &str) -> &'static str {
        self.0
            .lines()
            .filter_map(|line| line.split_once(" = "))
            .find(|(key, _)| *key == name)
            .unwrap()
            .1
    }

    pub fn bytes<const N: usize>(&self, name: &str) -> [u8; N] {
        let hex = self.field(name);
        assert_eq!(hex.len(), 2 * N);
        std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
    }

    pub fn file(&self) -> Vec<u8> {
        contents(usize::from_str_radix(self.field("length"), 16).unwrap())
    }
}

pub fn contents(n: usize) -> Vec<u8> {
    (0u8..=250).cycle().take(n).collect()
}
