//! `step` run over a stream: every byte in a span, with what each sequence holds.

use crate::{Act, Before, State, step};

/// vte's limits: parameters of a CSI or DCS, intermediates, and OSC fields.
pub const MAX_PARAMS: usize = 32;
pub const MAX_INTERMEDIATES: usize = 2;
pub const MAX_FIELDS: usize = 16;
/// The most of an OSC kept. vte keeps any amount; past this, the rest is dropped and
/// the OSC is marked cut, as Odnu's `MAX_OSC` does. A status report needs 4,096.
pub const OSC_CAPACITY: usize = 64 * 1024;

/// What kind of character a printed one is, by what a person sees of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Visible,
    /// U+E0000 to U+E007F. Real text uses them only inside subdivision flags.
    Tag,
    /// Variation selectors 1 to 16, U+FE00 to U+FE0F, common in emoji.
    Selector,
    /// Variation selectors 17 to 256, U+E0100 to U+E01EF, almost never in real text.
    RareSelector,
    /// U+200B, U+200C, U+200D, U+2060 and U+FEFF.
    ZeroWidth,
    /// The bidi controls U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069.
    Reordering,
    /// DEL, which vte prints as a character, though nothing shows.
    Delete,
}

/// A character's class.
pub fn class(c: char) -> Class {
    let u = c as u32;
    if u == 0x7f {
        Class::Delete
    } else if u >= 0xe0000 && u <= 0xe007f {
        Class::Tag
    } else if u >= 0xfe00 && u <= 0xfe0f {
        Class::Selector
    } else if u >= 0xe0100 && u <= 0xe01ef {
        Class::RareSelector
    } else if u == 0x200b || u == 0x200c || u == 0x200d || u == 0x2060 || u == 0xfeff {
        Class::ZeroWidth
    } else if u == 0x061c
        || u == 0x200e
        || u == 0x200f
        || (u >= 0x202a && u <= 0x202e)
        || (u >= 0x2066 && u <= 0x2069)
    {
        Class::Reordering
    } else {
        Class::Visible
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A character the screen prints.
    Text,
    /// Bytes that aren't UTF-8: the screen prints U+FFFD for them.
    Invalid,
    /// A control the screen carries out: C0, a lone C1 byte, or a C1 control in
    /// UTF-8 (two bytes). C0 inside an escape sequence or a CSI is carried out where
    /// it stands, as vte does, so such a span lies inside the sequence's.
    Control,
    /// `ESC`, intermediates and a final byte.
    Escape,
    Csi,
    Osc,
    Dcs,
    Sos,
    Pm,
    Apc,
    /// A sequence that CAN, SUB or another ESC ended before its final byte.
    Cancelled,
}

/// How a sequence ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// At its final byte (Escape, CSI), or not a sequence.
    Final,
    /// BEL.
    Bel,
    /// ST: `ESC \`. The two bytes are the end of the span.
    St,
    /// An ESC that doesn't begin ST. vte acts on an OSC or DCS ended so; the ESC
    /// begins the next sequence.
    Esc,
    /// CAN or SUB, which the screen then carries out.
    Cancel,
    /// A raw 9C byte, which ends a DCS body and nothing else.
    C1St,
}

/// One span: where it lies in the stream, and what it holds.
#[derive(Clone, Copy, Debug)]
pub struct Span<'a> {
    pub kind: Kind,
    /// Its first byte's offset in the stream, and the offset after its last.
    pub at: u64,
    pub end: u64,
    /// Text: the character and its class.
    pub ch: char,
    pub class: Class,
    /// Control: the control. Escape, CSI, DCS: the final byte.
    pub code: u8,
    pub ended: End,
    /// Whether the screen acts on it. Not for a CSI or DCS whose head is
    /// malformed, which vte drops, or for SOS, PM and APC, whose bodies it drops.
    pub acted: bool,
    /// A control carried out inside a sequence's head, which goes on after it. Its
    /// span lies inside the sequence's, which comes later. Every other span begins
    /// where the one before it ended.
    pub inside: bool,
    /// vte's ignore flag: more parameters or intermediates than it keeps.
    pub ignored: bool,
    /// An OSC not kept whole: longer than `OSC_CAPACITY`, kept only to there, or
    /// with more than 16 fields, kept only to the 16th, as vte keeps them.
    pub cut: bool,
    /// The bytes of a DCS, SOS, PM or APC body, after its head and before its end.
    pub body: u64,
    /// CSI and DCS: parameters and subparameters, as vte keeps them. `groups[i]`
    /// is how many values the parameter starting at `i` has (more than one when it
    /// has subparameters), and 0 where a subparameter stands.
    pub params: &'a [u16],
    pub groups: &'a [u8],
    pub intermediates: &'a [u8],
    /// OSC: its fields, `;`-separated, as vte keeps them (the first 16).
    pub osc: &'a [u8],
    pub fields: &'a [(u32, u32)],
}

impl<'a> Span<'a> {
    /// The OSC field at `i`.
    pub fn field(&self, i: usize) -> Option<&'a [u8]> {
        if i < self.fields.len() {
            let (a, b) = self.fields[i];
            Some(&self.osc[a as usize..b as usize])
        } else {
            None
        }
    }

    /// An OSC's number: its first field, if that is 1 to 9 digits.
    pub fn number(&self) -> Option<u32> {
        let first = self.field(0)?;
        if first.is_empty() || first.len() > 9 {
            return None;
        }
        let mut n: u32 = 0;
        let mut i = 0;
        while i < first.len() {
            let b = first[i];
            if b < b'0' || b > b'9' {
                return None;
            }
            n = n * 10 + u32::from(b - b'0');
            i += 1;
        }
        Some(n)
    }
}

/// What takes the spans, as they come. A span comes once its last byte has.
pub trait Receiver {
    fn span(&mut self, span: &Span<'_>);
}

/// The scanner. Its size is fixed, it allocates nothing, and it reads a byte at a
/// time, so where a stream is cut doesn't change what it reports.
pub struct Scanner {
    state: State,
    /// The offset of the next byte.
    at: u64,
    /// The character being read, and where it began.
    cp: u32,
    char_at: u64,
    /// Where the sequence being read began, and its head's end (DCS, SOS, PM, APC).
    seq_at: u64,
    body_at: u64,
    /// What began the string being read: `]`, `P`, `X`, `^` or `_`.
    string: u8,
    /// An ESC ended a string: the next byte says whether it began ST.
    ending: bool,
    /// The DCS being read got its final byte: vte took its head, and passes on its body.
    hooked: bool,
    dcs_final: u8,
    params: [u16; MAX_PARAMS],
    groups: [u8; MAX_PARAMS],
    nparams: usize,
    /// The values in the parameter being read, and its value so far.
    current: u8,
    param: u16,
    intermediates: [u8; MAX_INTERMEDIATES],
    ninter: usize,
    ignoring: bool,
    osc: [u8; OSC_CAPACITY],
    nosc: usize,
    fields: [(u32, u32); MAX_FIELDS],
    nfields: usize,
    cut: bool,
}

impl Default for Scanner {
    fn default() -> Scanner {
        Scanner::new()
    }
}

impl Scanner {
    pub const fn new() -> Scanner {
        Scanner {
            state: State::Ground,
            at: 0,
            cp: 0,
            char_at: 0,
            seq_at: 0,
            body_at: 0,
            string: 0,
            ending: false,
            hooked: false,
            dcs_final: 0,
            params: [0; MAX_PARAMS],
            groups: [0; MAX_PARAMS],
            nparams: 0,
            current: 0,
            param: 0,
            intermediates: [0; MAX_INTERMEDIATES],
            ninter: 0,
            ignoring: false,
            osc: [0; OSC_CAPACITY],
            nosc: 0,
            fields: [(0, 0); MAX_FIELDS],
            nfields: 0,
            cut: false,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The offset of the next byte.
    pub fn offset(&self) -> u64 {
        self.at
    }

    /// Where the span still being read began: a character or a sequence not ended
    /// yet. With none, the offset of the next byte. Bytes from here on are in no span
    /// yet, unless a control carried out inside a sequence's head.
    pub fn pending(&self) -> u64 {
        match self.state {
            State::Ground => self.at,
            State::Utf8C2
            | State::Utf8Last
            | State::Utf8E0
            | State::Utf8Two
            | State::Utf8Ed
            | State::Utf8F0
            | State::Utf8Three
            | State::Utf8F4 => self.char_at,
            _ => self.seq_at,
        }
    }

    /// Read `bytes`, sending each span to `out` once its last byte has come.
    pub fn feed<R: Receiver>(&mut self, bytes: &[u8], out: &mut R) {
        let mut i = 0;
        while i < bytes.len() {
            self.byte(bytes[i], out);
            i += 1;
        }
    }

    fn span(&self, kind: Kind, at: u64, end: u64) -> Span<'_> {
        Span {
            kind,
            at,
            end,
            ch: '\0',
            class: Class::Visible,
            code: 0,
            ended: End::Final,
            acted: true,
            inside: false,
            ignored: false,
            cut: false,
            body: 0,
            params: &[],
            groups: &[],
            intermediates: &[],
            osc: &[],
            fields: &[],
        }
    }

    fn head(&self, kind: Kind, end: u64, code: u8, acted: bool) -> Span<'_> {
        let mut s = self.span(kind, self.seq_at, end);
        s.code = code;
        s.acted = acted;
        s.ignored = self.ignoring;
        s.params = &self.params[..self.nparams];
        s.groups = &self.groups[..self.nparams];
        s.intermediates = &self.intermediates[..self.ninter];
        s
    }

    /// The string being read ends, `end` being the offset after it.
    fn end_string<R: Receiver>(&mut self, ended: End, end: u64, out: &mut R) {
        let kind = match self.string {
            b']' => Kind::Osc,
            b'P' => Kind::Dcs,
            b'X' => Kind::Sos,
            b'^' => Kind::Pm,
            _ => Kind::Apc,
        };
        if kind == Kind::Osc {
            self.end_field();
        }
        let close = match ended {
            End::St => 2,
            End::Bel | End::C1St => 1,
            _ => 0,
        };
        let mut s = self.head(kind, end, self.code(), kind == Kind::Osc || self.hooked);
        s.ended = ended;
        s.body = if kind == Kind::Osc {
            0
        } else {
            end - close - self.body_at
        };
        s.cut = self.cut;
        s.osc = &self.osc[..self.nosc];
        s.fields = &self.fields[..self.nfields];
        if kind == Kind::Osc {
            s.params = &[];
            s.groups = &[];
            s.intermediates = &[];
            s.ignored = false;
        }
        out.span(&s);
    }

    /// A DCS's final byte, once it has one.
    fn code(&self) -> u8 {
        if self.string == b'P' {
            self.dcs_final
        } else {
            0
        }
    }

    fn reset(&mut self) {
        self.nparams = 0;
        self.current = 0;
        self.param = 0;
        self.ninter = 0;
        self.ignoring = false;
    }

    fn end_field(&mut self) {
        if self.nfields == MAX_FIELDS {
            // vte drops the 17th field on.
            self.cut = true;
        } else {
            let from = if self.nfields == 0 {
                0
            } else {
                self.fields[self.nfields - 1].1
            };
            self.fields[self.nfields] = (from, self.nosc as u32);
            self.nfields += 1;
        }
    }

    fn collect(&mut self, b: u8) {
        if self.ninter == MAX_INTERMEDIATES {
            self.ignoring = true;
        } else {
            self.intermediates[self.ninter] = b;
            self.ninter += 1;
        }
    }

    /// vte's push: the parameter being read is done.
    fn push(&mut self) {
        if self.nparams == MAX_PARAMS {
            self.ignoring = true;
        } else {
            let first = self.nparams - self.current as usize;
            self.groups[self.nparams] = 0;
            self.groups[first] = self.current + 1;
            self.params[self.nparams] = self.param;
            self.nparams += 1;
            self.current = 0;
            self.param = 0;
        }
    }

    /// vte's extend: a subparameter (`:`) is done.
    fn extend(&mut self) {
        if self.nparams == MAX_PARAMS {
            self.ignoring = true;
        } else {
            let first = self.nparams - self.current as usize;
            self.groups[self.nparams] = 0;
            self.groups[first] = self.current + 1;
            self.params[self.nparams] = self.param;
            self.nparams += 1;
            self.current += 1;
            self.param = 0;
        }
    }

    fn digit(&mut self, b: u8) {
        if self.nparams == MAX_PARAMS {
            self.ignoring = true;
        } else {
            self.param = self
                .param
                .saturating_mul(10)
                .saturating_add(u16::from(b - b'0'));
        }
    }

    /// What vte keeps of a parameter, an intermediate or an OSC byte.
    fn keep(&mut self, from: State, b: u8) {
        match from {
            State::Escape | State::EscapeIntermediate => self.collect(b),
            State::CsiEntry | State::CsiParam | State::DcsEntry | State::DcsParam => match b {
                b'0'..=b'9' => self.digit(b),
                b':' => self.extend(),
                b';' => self.push(),
                // An intermediate, or a private marker (`<` to `?`) first in the head.
                _ => self.collect(b),
            },
            State::CsiIntermediate | State::DcsIntermediate => self.collect(b),
            State::OscString => {
                if b == b';' {
                    self.end_field();
                } else if self.nosc < OSC_CAPACITY {
                    self.osc[self.nosc] = b;
                    self.nosc += 1;
                } else {
                    self.cut = true;
                }
            }
            _ => {}
        }
    }

    fn byte<R: Receiver>(&mut self, b: u8, out: &mut R) {
        let at = self.at;
        self.at += 1;
        let from = self.state;
        if self.ending {
            self.ending = false;
            if b == b'\\' {
                // ST: the string ends here, ESC and all.
                self.state = step(from, b).0;
                self.end_string(End::St, at + 1, out);
                return;
            }
            // The ESC ended the string, and begins a sequence of its own.
            self.end_string(End::Esc, at - 1, out);
            self.seq_at = at - 1;
            self.reset();
        }
        let (next, action) = step(from, b);
        if action.before == Before::Replace {
            out.span(&self.span(Kind::Invalid, self.char_at, at));
        }
        let fresh = from == State::Ground || action.before == Before::Replace;
        if is_string(from) {
            match action.act {
                // An ESC ends the string: whether as ST, the next byte says.
                Act::Begin => {
                    self.ending = true;
                    self.state = next;
                    return;
                }
                Act::Execute => self.end_string(End::Cancel, at, out),
                Act::OscBel => {
                    self.end_string(End::Bel, at + 1, out);
                    self.state = next;
                    return;
                }
                _ if b == 0x9c && from == State::DcsPassthrough => {
                    self.end_string(End::C1St, at + 1, out);
                    self.state = next;
                    return;
                }
                _ => {
                    if from == State::OscString && action.act == Act::Keep {
                        self.keep(from, b);
                    }
                    self.state = next;
                    return;
                }
            }
        }
        match action.act {
            Act::Print => {
                let (start, c) = if fresh {
                    (at, char::from(b))
                } else {
                    let u = (self.cp << 6) | u32::from(b & 0x3f);
                    // `step` ends a character only on a valid one, so this is never U+FFFD.
                    (self.char_at, char::from_u32(u).unwrap_or('\u{fffd}'))
                };
                let mut s = self.span(Kind::Text, start, at + 1);
                s.ch = c;
                s.class = class(c);
                out.span(&s);
            }
            Act::More => {
                if fresh {
                    self.char_at = at;
                    let mask = if b >= 0xf0 {
                        0x07
                    } else if b >= 0xe0 {
                        0x0f
                    } else {
                        0x1f
                    };
                    self.cp = u32::from(b) & mask;
                } else {
                    self.cp = (self.cp << 6) | u32::from(b & 0x3f);
                }
            }
            Act::Replace => out.span(&self.span(Kind::Invalid, at, at + 1)),
            Act::Execute => {
                // A C1 control in UTF-8 is the character's two bytes.
                let in_char = from == State::Utf8C2 && !fresh;
                if is_head(from) && (b == 0x18 || b == 0x1a) {
                    // CAN or SUB cancels the sequence, then is carried out.
                    let mut s = self.head(Kind::Cancelled, at, 0, false);
                    s.ended = End::Cancel;
                    out.span(&s);
                }
                let start = if in_char { self.char_at } else { at };
                let mut s = self.span(Kind::Control, start, at + 1);
                s.code = b;
                s.inside = is_head(next);
                out.span(&s);
            }
            Act::Begin => {
                if is_head(from) {
                    let mut s = self.head(Kind::Cancelled, at, 0, false);
                    s.ended = End::Esc;
                    out.span(&s);
                }
                self.seq_at = at;
                self.reset();
            }
            Act::Keep if from == State::Escape => match b {
                b'[' => self.reset(),
                b'P' => {
                    self.reset();
                    self.string = b;
                    self.hooked = false;
                    self.dcs_final = 0;
                }
                b']' => {
                    self.string = b;
                    self.nosc = 0;
                    self.nfields = 0;
                    self.cut = false;
                }
                b'X' | b'^' | b'_' => {
                    self.string = b;
                    self.body_at = at + 1;
                    self.hooked = false;
                }
                _ => self.collect(b),
            },
            Act::Keep => self.keep(from, b),
            Act::Drop => {
                if from == State::CsiIgnore && next == State::Ground {
                    // vte ends a malformed CSI at its final byte and drops it.
                    out.span(&self.head(Kind::Csi, at + 1, b, false));
                } else if next == State::DcsIgnore && from != State::DcsIgnore {
                    // A malformed DCS head: vte drops the rest, up to its end.
                    self.body_at = at + 1;
                    self.hooked = false;
                }
            }
            Act::EscDispatch => out.span(&self.head(Kind::Escape, at + 1, b, true)),
            Act::CsiDispatch => {
                self.push();
                out.span(&self.head(Kind::Csi, at + 1, b, true));
            }
            Act::Hook => {
                self.push();
                self.hooked = true;
                self.dcs_final = b;
                self.body_at = at + 1;
            }
            Act::Put | Act::OscBel => {}
        }
        self.state = next;
    }
}

/// States inside a sequence's head, where ESC abandons it and CAN or SUB cancel it.
fn is_head(state: State) -> bool {
    matches!(
        state,
        State::Escape
            | State::EscapeIntermediate
            | State::CsiEntry
            | State::CsiParam
            | State::CsiIntermediate
            | State::CsiIgnore
            | State::DcsEntry
            | State::DcsParam
            | State::DcsIntermediate
    )
}

/// States inside a string: an OSC, a DCS's body, SOS, PM or APC.
fn is_string(state: State) -> bool {
    matches!(
        state,
        State::OscString | State::DcsPassthrough | State::DcsIgnore | State::SosPmApcString
    )
}
