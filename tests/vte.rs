//! vtsift against vte 0.15, the parser under Odnu's screens: on every state and
//! byte, and on long random streams.

mod common;

use common::{Rng, bytes_to_test};
use vtsift::{Act, Before, STATES, State, step};

/// What a parser did, as vte's `Perform` says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ev {
    Print(char),
    Execute(u8),
    Esc(u8),
    Csi(u8),
    Hook(u8),
    Put(u8),
    Unhook,
    Osc { bel: bool },
}

#[derive(Default)]
struct Log(Vec<Ev>);

impl vte::Perform for Log {
    fn print(&mut self, c: char) {
        self.0.push(Ev::Print(c));
    }
    fn execute(&mut self, byte: u8) {
        self.0.push(Ev::Execute(byte));
    }
    fn hook(&mut self, _: &vte::Params, _: &[u8], _: bool, action: char) {
        self.0.push(Ev::Hook(action as u8));
    }
    fn put(&mut self, byte: u8) {
        self.0.push(Ev::Put(byte));
    }
    fn unhook(&mut self) {
        self.0.push(Ev::Unhook);
    }
    fn osc_dispatch(&mut self, _: &[&[u8]], bel: bool) {
        self.0.push(Ev::Osc { bel });
    }
    fn csi_dispatch(&mut self, _: &vte::Params, _: &[u8], _: bool, action: char) {
        self.0.push(Ev::Csi(action as u8));
    }
    fn esc_dispatch(&mut self, _: &[u8], _: bool, byte: u8) {
        self.0.push(Ev::Esc(byte));
    }
}

/// vte's events for `bytes`, fed in pieces cut at `cuts` (sorted offsets).
fn vte(bytes: &[u8], cuts: &[usize]) -> Vec<Ev> {
    let mut parser = vte::Parser::new();
    let mut log = Log::default();
    let mut from = 0;
    for &cut in cuts.iter().chain([bytes.len()].iter()) {
        parser.advance(&mut log, &bytes[from..cut]);
        from = cut;
    }
    log.0
}

/// vtsift's events for `bytes`, a byte at a time from `state`, and where it ends.
fn scan_from(mut state: State, bytes: &[u8]) -> (Vec<Ev>, State) {
    let mut out = Vec::new();
    let mut cp: u32 = 0;
    for &b in bytes {
        let (next, action) = step(state, b);
        match action.before {
            Before::Nothing => {}
            Before::Replace => out.push(Ev::Print('\u{fffd}')),
            Before::Unhook => out.push(Ev::Unhook),
            Before::OscEnd => out.push(Ev::Osc { bel: false }),
        }
        let lead = state == State::Ground || action.before == Before::Replace;
        match action.act {
            Act::More if lead => {
                cp = u32::from(b)
                    & if b >= 0xf0 {
                        0x07
                    } else if b >= 0xe0 {
                        0x0f
                    } else {
                        0x1f
                    };
            }
            Act::More => cp = (cp << 6) | u32::from(b & 0x3f),
            Act::Print if lead => out.push(Ev::Print(char::from(b))),
            Act::Print => {
                let c = char::from_u32((cp << 6) | u32::from(b & 0x3f)).expect("a character");
                out.push(Ev::Print(c));
            }
            Act::Replace => out.push(Ev::Print('\u{fffd}')),
            Act::Execute => out.push(Ev::Execute(b)),
            Act::EscDispatch => out.push(Ev::Esc(b)),
            Act::CsiDispatch => out.push(Ev::Csi(b)),
            Act::Hook => out.push(Ev::Hook(b)),
            Act::Put => out.push(Ev::Put(b)),
            Act::OscBel => out.push(Ev::Osc { bel: true }),
            Act::Begin | Act::Keep | Act::Drop => {}
        }
        state = next;
    }
    (out, state)
}

fn scan(bytes: &[u8]) -> Vec<Ev> {
    scan_from(State::Ground, bytes).0
}

/// Bytes that take a parser from ground to each state.
fn into(state: State) -> &'static [u8] {
    match state {
        State::Ground => b"",
        State::Escape => b"\x1b",
        State::EscapeIntermediate => b"\x1b(",
        State::CsiEntry => b"\x1b[",
        State::CsiParam => b"\x1b[1",
        State::CsiIntermediate => b"\x1b[ ",
        State::CsiIgnore => b"\x1b[1<",
        State::DcsEntry => b"\x1bP",
        State::DcsParam => b"\x1bP1",
        State::DcsIntermediate => b"\x1bP ",
        State::DcsIgnore => b"\x1bP1<",
        State::DcsPassthrough => b"\x1bPq",
        State::OscString => b"\x1b]",
        State::SosPmApcString => b"\x1b_",
        State::Utf8C2 => b"\xc2",
        State::Utf8Last => b"\xc3",
        State::Utf8E0 => b"\xe0",
        State::Utf8Two => b"\xe1",
        State::Utf8Ed => b"\xed",
        State::Utf8F0 => b"\xf0",
        State::Utf8Three => b"\xf1",
        State::Utf8F4 => b"\xf4",
    }
}

#[test]
fn every_state_and_byte_does_what_vte_does() {
    let tails: [&[u8]; 6] = [b"", b"a", b"\x1b\\", b"\x07", "é".as_bytes(), b"\x9c"];
    for state in STATES {
        let into = into(state);
        assert_eq!(scan_from(State::Ground, into).1, state, "{state:?}");
        for byte in 0..=255u8 {
            for tail in tails {
                let bytes = [into, &[byte], tail].concat();
                assert_eq!(
                    scan(&bytes),
                    vte(&bytes, &[]),
                    "{state:?} {byte:#04x} {tail:?}"
                );
            }
        }
    }
}

#[test]
fn random_streams_read_as_vte_reads_them_whole() {
    let mut rng = Rng(0x0dd5_eed5_7501_0001);
    let mut done = 0;
    while done < bytes_to_test() {
        let len = 1 + rng.below(4096) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let want = vte(&bytes, &[]);
        let got = scan(&bytes);
        if got != want {
            let at = got.iter().zip(&want).take_while(|(a, b)| a == b).count();
            panic!(
                "differ at event {at}: vtsift {:?}, vte {:?}\nbytes {:02x?}",
                got.get(at),
                want.get(at),
                bytes
            );
        }
        done += len;
    }
}

/// vtsift reads a byte at a time, so where a stream is cut can't change what it
/// finds. vte reads in pieces, and Odnu cuts its pieces only between characters,
/// holding back the start of one a read ends in: cut there, vte reads a stream as it
/// reads it whole.
#[test]
fn vte_reads_a_stream_cut_between_characters_as_it_reads_it_whole() {
    let mut rng = Rng(0x0dd5_eed5_7501_0002);
    let mut done = 0;
    while done < bytes_to_test() {
        let len = 1 + rng.below(4096) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let mut cuts: Vec<usize> = (0..rng.below(8))
            .map(|_| rng.below(len as u64) as usize)
            .filter(|&at| !in_a_character(scan_from(State::Ground, &bytes[..at]).1))
            .collect();
        cuts.sort_unstable();
        assert_eq!(
            vte(&bytes, &cuts),
            vte(&bytes, &[]),
            "cut at {cuts:?}: {bytes:02x?}"
        );
        done += len;
    }
}

fn in_a_character(state: State) -> bool {
    matches!(
        state,
        State::Utf8C2
            | State::Utf8Last
            | State::Utf8E0
            | State::Utf8Two
            | State::Utf8Ed
            | State::Utf8F0
            | State::Utf8Three
            | State::Utf8F4
    )
}

/// Cut inside a character, vte 0.15.0 prints a C1 control written in UTF-8 instead
/// of carrying it out, and can drop the character after the one cut. vte fixed both
/// in 80d9877 (Nov 28, 2026), after 0.15.0. This fails once Odnu's vte has the fix.
#[test]
fn vte_0_15_misreads_a_character_cut_in_two() {
    assert_eq!(vte(b"\xc2\x85", &[]), [Ev::Execute(0x85)]);
    assert_eq!(vte(b"\xc2\x85", &[1]), [Ev::Print('\u{85}')]);
    assert_eq!(
        vte(b"\xc3\x9fK\xf4", &[]),
        [Ev::Print('\u{df}'), Ev::Print('K')]
    );
    assert_eq!(vte(b"\xc3\x9fK\xf4", &[1]), [Ev::Print('\u{df}')]);
    // vtsift reads both as vte reads them whole.
    assert_eq!(scan(b"\xc2\x85"), [Ev::Execute(0x85)]);
    assert_eq!(
        scan(b"\xc3\x9fK\xf4"),
        [Ev::Print('\u{df}'), Ev::Print('K')]
    );
}
