//! vtsift: every byte a terminal program prints, classified as vte 0.15 reads it.
//!
//! vte is the parser under vt100, which draws Odnu's screens. It follows Paul
//! Williams's DEC ANSI parser for the VT500 series, with UTF-8 text in the ground
//! state. `step` is that state machine, one byte at a time, written out as vte 0.15
//! has it, its quirks included: what vte does with a byte, `step` says it does.
//!
//! `scan::Scanner` runs `step` over a stream, and reports every byte in a span: text,
//! a control, or a kind of escape sequence with what it holds.
//!
//! ```
//! use vtsift::scan::{Kind, Receiver, Scanner, Span};
//!
//! /// The text a terminal shows, and nothing else.
//! struct Text(String);
//!
//! impl Receiver for Text {
//!     fn span(&mut self, span: &Span<'_>) {
//!         if span.kind == Kind::Text {
//!             self.0.push(span.ch);
//!         }
//!     }
//! }
//!
//! let mut text = Text(String::new());
//! // About 66 KB, most of it the OSC buffer.
//! let mut scanner = Box::new(Scanner::new());
//! scanner.feed(b"\x1b[1mbold\x1b[0m \x1bPa DCS body\x1b\\shown", &mut text);
//! assert_eq!(text.0, "bold shown");
//! ```
//!
//! The code keeps to what Rattle can prove: plain matches over byte ranges, no
//! iterators, no allocation, no recursion. `tests/vte.rs` checks `step` against vte on
//! every state and byte and on long random streams, and `tests/spans.rs` checks the
//! scanner's spans against what vte does.

#![no_std]
// Plain comparisons rather than `RangeInclusive::contains`: Rattle proves them as they are.
#![allow(clippy::manual_range_contains)]

pub mod scan;

/// Where the parser stands. The first 14 are vte's states. The `Utf8` ones are vte's
/// ground state partway through a character, by what the next byte has to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    Ground,
    Escape,
    EscapeIntermediate,
    CsiEntry,
    CsiParam,
    CsiIntermediate,
    CsiIgnore,
    DcsEntry,
    DcsParam,
    DcsIntermediate,
    DcsIgnore,
    DcsPassthrough,
    OscString,
    SosPmApcString,
    /// After C2: 80 to 9F ends a C1 control, A0 to BF a character.
    Utf8C2,
    /// One more byte, 80 to BF.
    Utf8Last,
    /// After E0: A0 to BF, then one more.
    Utf8E0,
    /// After E1 to EC, EE or EF: two more, 80 to BF.
    Utf8Two,
    /// After ED: 80 to 9F, then one more.
    Utf8Ed,
    /// After F0: 90 to BF, then two more.
    Utf8F0,
    /// After F1 to F3: three more, 80 to BF.
    Utf8Three,
    /// After F4: 80 to 8F, then two more.
    Utf8F4,
}

/// Every state, for tests and for anything that walks the table.
pub const STATES: [State; 22] = [
    State::Ground,
    State::Escape,
    State::EscapeIntermediate,
    State::CsiEntry,
    State::CsiParam,
    State::CsiIntermediate,
    State::CsiIgnore,
    State::DcsEntry,
    State::DcsParam,
    State::DcsIntermediate,
    State::DcsIgnore,
    State::DcsPassthrough,
    State::OscString,
    State::SosPmApcString,
    State::Utf8C2,
    State::Utf8Last,
    State::Utf8E0,
    State::Utf8Two,
    State::Utf8Ed,
    State::Utf8F0,
    State::Utf8Three,
    State::Utf8F4,
];

/// What a byte does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Text: it ends a character the screen prints.
    Print,
    /// Text: it begins or goes on with a character that isn't ended yet.
    More,
    /// Text that isn't UTF-8: the screen prints U+FFFD for it.
    Replace,
    /// A control the screen acts on: C0, a lone C1 byte, or the last byte of a C1
    /// control written in UTF-8.
    Execute,
    /// ESC: it begins an escape sequence.
    Begin,
    /// Part of a sequence, kept: an intermediate, a parameter, a byte of an OSC.
    Keep,
    /// Part of a sequence, or a byte between sequences, that nothing takes.
    Drop,
    /// The last byte of an escape sequence (`ESC` and a final byte).
    EscDispatch,
    /// The last byte of a CSI.
    CsiDispatch,
    /// The last byte of a DCS's head: its body comes next.
    Hook,
    /// A byte of a DCS's body.
    Put,
    /// BEL, ending an OSC.
    OscBel,
}

/// What ends before the byte's own act, at the same byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Before {
    Nothing,
    /// The character begun before was bad: the screen prints U+FFFD for it.
    Replace,
    /// A DCS's body ends.
    Unhook,
    /// An OSC ends, with no BEL: an ESC or a CAN or SUB ends it, and vte acts on it.
    OscEnd,
}

/// A byte's act, with what ends before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Action {
    pub before: Before,
    pub act: Act,
}

const fn act(act: Act) -> Action {
    Action {
        before: Before::Nothing,
        act,
    }
}

const fn after(before: Before, act: Act) -> Action {
    Action { before, act }
}

/// vte's "anywhere": CAN and SUB cancel the sequence and are carried out, ESC begins
/// a new one, and anything else is dropped.
fn anywhere(state: State, byte: u8) -> (State, Action) {
    match byte {
        0x18 | 0x1a => (State::Ground, act(Act::Execute)),
        0x1b => (State::Escape, act(Act::Begin)),
        _ => (state, act(Act::Drop)),
    }
}

/// A byte in the ground state, with no character begun.
fn ground(byte: u8) -> (State, Action) {
    match byte {
        0x00..=0x1a | 0x1c..=0x1f => (State::Ground, act(Act::Execute)),
        0x1b => (State::Escape, act(Act::Begin)),
        // DEL too: vte prints it.
        0x20..=0x7f => (State::Ground, act(Act::Print)),
        // A lone C1 byte: carried out, never the start of a sequence.
        0x80..=0x9f => (State::Ground, act(Act::Execute)),
        0xa0..=0xc1 | 0xf5..=0xff => (State::Ground, act(Act::Replace)),
        0xc2 => (State::Utf8C2, act(Act::More)),
        0xc3..=0xdf => (State::Utf8Last, act(Act::More)),
        0xe0 => (State::Utf8E0, act(Act::More)),
        0xe1..=0xec | 0xee..=0xef => (State::Utf8Two, act(Act::More)),
        0xed => (State::Utf8Ed, act(Act::More)),
        0xf0 => (State::Utf8F0, act(Act::More)),
        0xf1..=0xf3 => (State::Utf8Three, act(Act::More)),
        0xf4 => (State::Utf8F4, act(Act::More)),
    }
}

/// A byte after a character's first bytes: it goes on with the character if it is
/// in `low..=high`, and otherwise the character was bad and the byte starts afresh.
fn utf8(byte: u8, low: u8, high: u8, next: State, ends: Act) -> (State, Action) {
    if byte >= low && byte <= high {
        return (next, act(ends));
    }
    let (state, own) = ground(byte);
    (state, after(Before::Replace, own.act))
}

/// The parser's next state, and what `byte` does, in `state`.
pub fn step(state: State, byte: u8) -> (State, Action) {
    match state {
        State::Ground => ground(byte),
        State::Utf8C2 => {
            if byte >= 0x80 && byte <= 0x9f {
                (State::Ground, act(Act::Execute))
            } else {
                utf8(byte, 0xa0, 0xbf, State::Ground, Act::Print)
            }
        }
        State::Utf8Last => utf8(byte, 0x80, 0xbf, State::Ground, Act::Print),
        State::Utf8E0 => utf8(byte, 0xa0, 0xbf, State::Utf8Last, Act::More),
        State::Utf8Two => utf8(byte, 0x80, 0xbf, State::Utf8Last, Act::More),
        State::Utf8Ed => utf8(byte, 0x80, 0x9f, State::Utf8Last, Act::More),
        State::Utf8F0 => utf8(byte, 0x90, 0xbf, State::Utf8Two, Act::More),
        State::Utf8Three => utf8(byte, 0x80, 0xbf, State::Utf8Two, Act::More),
        State::Utf8F4 => utf8(byte, 0x80, 0x8f, State::Utf8Two, Act::More),
        State::Escape => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f => (state, act(Act::Execute)),
            0x20..=0x2f => (State::EscapeIntermediate, act(Act::Keep)),
            0x50 => (State::DcsEntry, act(Act::Keep)),
            0x58 | 0x5e | 0x5f => (State::SosPmApcString, act(Act::Keep)),
            0x5b => (State::CsiEntry, act(Act::Keep)),
            0x5d => (State::OscString, act(Act::Keep)),
            0x30..=0x7e => (State::Ground, act(Act::EscDispatch)),
            0x18 | 0x1a => (State::Ground, act(Act::Execute)),
            // A second ESC begins the sequence again; DEL and bytes from 0x80 are
            // dropped, and the sequence goes on.
            0x1b => (state, act(Act::Begin)),
            _ => (state, act(Act::Drop)),
        },
        State::EscapeIntermediate => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f => (state, act(Act::Execute)),
            0x20..=0x2f => (state, act(Act::Keep)),
            0x30..=0x7e => (State::Ground, act(Act::EscDispatch)),
            0x7f => (state, act(Act::Drop)),
            _ => anywhere(state, byte),
        },
        State::CsiEntry => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f => (state, act(Act::Execute)),
            0x20..=0x2f => (State::CsiIntermediate, act(Act::Keep)),
            0x30..=0x3f => (State::CsiParam, act(Act::Keep)),
            0x40..=0x7e => (State::Ground, act(Act::CsiDispatch)),
            _ => anywhere(state, byte),
        },
        State::CsiParam => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f => (state, act(Act::Execute)),
            0x20..=0x2f => (State::CsiIntermediate, act(Act::Keep)),
            0x30..=0x3b => (state, act(Act::Keep)),
            0x3c..=0x3f => (State::CsiIgnore, act(Act::Drop)),
            0x40..=0x7e => (State::Ground, act(Act::CsiDispatch)),
            0x7f => (state, act(Act::Drop)),
            _ => anywhere(state, byte),
        },
        State::CsiIntermediate => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f => (state, act(Act::Execute)),
            0x20..=0x2f => (state, act(Act::Keep)),
            0x30..=0x3f => (State::CsiIgnore, act(Act::Drop)),
            0x40..=0x7e => (State::Ground, act(Act::CsiDispatch)),
            _ => anywhere(state, byte),
        },
        // vte ends an ignored CSI at its final byte, but acts on nothing.
        State::CsiIgnore => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f => (state, act(Act::Execute)),
            0x20..=0x3f | 0x7f => (state, act(Act::Drop)),
            0x40..=0x7e => (State::Ground, act(Act::Drop)),
            _ => anywhere(state, byte),
        },
        State::DcsEntry => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f => (state, act(Act::Drop)),
            0x20..=0x2f => (State::DcsIntermediate, act(Act::Keep)),
            0x30..=0x3f => (State::DcsParam, act(Act::Keep)),
            0x40..=0x7e => (State::DcsPassthrough, act(Act::Hook)),
            _ => anywhere(state, byte),
        },
        State::DcsParam => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f => (state, act(Act::Drop)),
            0x20..=0x2f => (State::DcsIntermediate, act(Act::Keep)),
            0x30..=0x3b => (state, act(Act::Keep)),
            0x3c..=0x3f => (State::DcsIgnore, act(Act::Drop)),
            0x40..=0x7e => (State::DcsPassthrough, act(Act::Hook)),
            _ => anywhere(state, byte),
        },
        State::DcsIntermediate => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f => (state, act(Act::Drop)),
            0x20..=0x2f => (state, act(Act::Keep)),
            0x30..=0x3f => (State::DcsIgnore, act(Act::Drop)),
            0x40..=0x7e => (State::DcsPassthrough, act(Act::Hook)),
            _ => anywhere(state, byte),
        },
        State::DcsIgnore => anywhere(state, byte),
        State::DcsPassthrough => match byte {
            0x00..=0x17 | 0x19 | 0x1c..=0x7e => (state, act(Act::Put)),
            0x18 | 0x1a => (State::Ground, after(Before::Unhook, Act::Execute)),
            0x1b => (State::Escape, after(Before::Unhook, Act::Begin)),
            // An 8-bit ST, read as a byte here, though nowhere else.
            0x9c => (State::Ground, after(Before::Unhook, Act::Drop)),
            _ => (state, act(Act::Drop)),
        },
        State::OscString => match byte {
            0x00..=0x06 | 0x08..=0x17 | 0x19 | 0x1c..=0x1f => (state, act(Act::Drop)),
            0x07 => (State::Ground, act(Act::OscBel)),
            0x18 | 0x1a => (State::Ground, after(Before::OscEnd, Act::Execute)),
            0x1b => (State::Escape, after(Before::OscEnd, Act::Begin)),
            _ => (state, act(Act::Keep)),
        },
        State::SosPmApcString => anywhere(state, byte),
    }
}
