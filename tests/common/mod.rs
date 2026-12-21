//! What the tests share: random streams that are the same on every run.

#![allow(dead_code)]

/// xorshift64*, so the streams are the same on every run.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A byte, mostly one that matters to a parser.
    pub fn byte(&mut self) -> u8 {
        const LIKELY: &[u8] = b"\x1b\x1b\x1b[]P_X^\\\x07\x18\x1a0123456789;:<?= !q~mH\x7f";
        match self.below(10) {
            0..=4 => LIKELY[self.below(LIKELY.len() as u64) as usize],
            5 => [0x9c, 0x9b, 0x9d, 0x90, 0x85, 0x80, 0xbf, 0xc2][self.below(8) as usize],
            6 => [0xc3, 0xe0, 0xe1, 0xed, 0xf0, 0xf1, 0xf4, 0xa0, 0x8f, 0x9f]
                [self.below(10) as usize],
            _ => self.below(256) as u8,
        }
    }
}

/// How many random bytes each long test reads; 10 million by default.
pub fn bytes_to_test() -> usize {
    std::env::var("VTSIFT_BYTES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(10_000_000)
}

impl Rng {
    /// A stream of `1..=max` bytes.
    pub fn stream(&mut self, max: u64) -> Vec<u8> {
        let len = 1 + self.below(max) as usize;
        (0..len).map(|_| self.byte()).collect()
    }
}
