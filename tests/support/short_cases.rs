use bolero::ValueGenerator;
use bolero::bolero_engine::driver::{ByteSliceDriver, Options};

// Bolero zero-fills exhausted inputs. Sweep every byte value at each
// position, rotating by three bits so adjacent choices vary separately.
pub fn short_cases<const N: usize, T: Copy>(inputs: impl ValueGenerator<Output = T>) -> Vec<T> {
    let options = Options::default();
    // The engine generates the first value and mutates it for later inputs.
    let mut case = inputs
        .generate(&mut ByteSliceDriver::new(&[], &options))
        .unwrap();
    let mut cases = vec![case];
    for seed in 0..=u8::MAX {
        let bytes: [u8; N] = std::array::from_fn(|i| seed.rotate_left(3 * i as u32));
        for len in 1..=N {
            let mut driver = ByteSliceDriver::new(&bytes[..len], &options);
            inputs.mutate(&mut driver, &mut case).unwrap();
            cases.push(case);
        }
    }
    cases
}
