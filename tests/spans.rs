//! The scanner's spans against vte 0.15: every byte in one, the same however the
//! stream is cut, and holding just what vte reads.

mod common;

use common::{Rng, bytes_to_test};
use vtsift::scan::{Class, End, Kind, OSC_CAPACITY, Receiver, Scanner, Span};

/// What vte did, with everything it passed on.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Print(char),
    Execute(u8),
    Esc {
        intermediates: Vec<u8>,
        ignore: bool,
        byte: u8,
    },
    Csi {
        params: Vec<Vec<u16>>,
        intermediates: Vec<u8>,
        ignore: bool,
        action: u8,
    },
    Hook {
        params: Vec<Vec<u16>>,
        intermediates: Vec<u8>,
        ignore: bool,
        action: u8,
    },
    Put(u8),
    Unhook,
    Osc {
        fields: Vec<Vec<u8>>,
        bel: bool,
    },
}

#[derive(Default)]
struct Log(Vec<Ev>);

fn params(params: &vte::Params) -> Vec<Vec<u16>> {
    params.iter().map(<[u16]>::to_vec).collect()
}

impl vte::Perform for Log {
    fn print(&mut self, c: char) {
        self.0.push(Ev::Print(c));
    }
    fn execute(&mut self, byte: u8) {
        self.0.push(Ev::Execute(byte));
    }
    fn hook(&mut self, p: &vte::Params, intermediates: &[u8], ignore: bool, action: char) {
        self.0.push(Ev::Hook {
            params: params(p),
            intermediates: intermediates.to_vec(),
            ignore,
            action: action as u8,
        });
    }
    fn put(&mut self, byte: u8) {
        self.0.push(Ev::Put(byte));
    }
    fn unhook(&mut self) {
        self.0.push(Ev::Unhook);
    }
    fn osc_dispatch(&mut self, fields: &[&[u8]], bel: bool) {
        self.0.push(Ev::Osc {
            fields: fields.iter().map(|f| f.to_vec()).collect(),
            bel,
        });
    }
    fn csi_dispatch(&mut self, p: &vte::Params, intermediates: &[u8], ignore: bool, action: char) {
        self.0.push(Ev::Csi {
            params: params(p),
            intermediates: intermediates.to_vec(),
            ignore,
            action: action as u8,
        });
    }
    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        self.0.push(Ev::Esc {
            intermediates: intermediates.to_vec(),
            ignore,
            byte,
        });
    }
}

/// vte's events for a whole stream.
fn vte(bytes: &[u8]) -> Vec<Ev> {
    let mut parser = vte::Parser::new();
    let mut log = Log::default();
    parser.advance(&mut log, bytes);
    log.0
}

/// A span, kept.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Got {
    kind: Kind,
    at: u64,
    end: u64,
    ch: char,
    class: Class,
    code: u8,
    ended: End,
    acted: bool,
    inside: bool,
    ignored: bool,
    cut: bool,
    body: u64,
    params: Vec<Vec<u16>>,
    intermediates: Vec<u8>,
    fields: Vec<Vec<u8>>,
    number: Option<u32>,
}

impl Got {
    fn of(s: &Span<'_>) -> Got {
        assert_eq!(s.params.len(), s.groups.len(), "{s:?}");
        let mut params = Vec::new();
        let mut i = 0;
        while i < s.params.len() {
            let n = s.groups[i] as usize;
            assert!(n > 0 && i + n <= s.params.len(), "groups in {s:?}");
            assert!(
                s.groups[i + 1..i + n].iter().all(|&g| g == 0),
                "groups in {s:?}"
            );
            params.push(s.params[i..i + n].to_vec());
            i += n;
        }
        let mut fields = Vec::new();
        let mut i = 0;
        while let Some(field) = s.field(i) {
            fields.push(field.to_vec());
            i += 1;
        }
        Got {
            kind: s.kind,
            at: s.at,
            end: s.end,
            ch: s.ch,
            class: s.class,
            code: s.code,
            ended: s.ended,
            acted: s.acted,
            inside: s.inside,
            ignored: s.ignored,
            cut: s.cut,
            body: s.body,
            params,
            intermediates: s.intermediates.to_vec(),
            fields,
            number: s.number(),
        }
    }
}

/// The spans, and how many bytes the scanner has been given so far.
#[derive(Default)]
struct Spans(Vec<Got>, u64);

impl Receiver for Spans {
    fn span(&mut self, span: &Span<'_>) {
        assert!(span.at < span.end, "an empty span: {span:?}");
        // Each byte lies in one span, and at most one control inside it.
        assert!(
            span.end <= self.1,
            "a span past the {} bytes given: {span:?}",
            self.1
        );
        assert!(
            self.0.len() < 2 * self.1 as usize,
            "more spans than the bytes can hold"
        );
        self.0.push(Got::of(span));
    }
}

/// The scanner's spans for `bytes` fed in pieces cut at `cuts` (sorted offsets), and
/// where the span it was still reading began.
fn scan(bytes: &[u8], cuts: &[usize]) -> (Vec<Got>, u64) {
    let mut scanner = Box::new(Scanner::new());
    let mut spans = Spans::default();
    let mut from = 0;
    for &cut in cuts.iter().chain([bytes.len()].iter()) {
        spans.1 = cut as u64;
        scanner.feed(&bytes[from..cut], &mut spans);
        from = cut;
    }
    assert_eq!(scanner.offset(), bytes.len() as u64);
    (spans.0, scanner.pending())
}

/// ST, as vte reads it after the string it ends: an escape sequence of its own.
fn st() -> Ev {
    Ev::Esc {
        intermediates: Vec::new(),
        ignore: false,
        byte: b'\\',
    }
}

/// What vte should have done, by the spans: the screen's view of them.
fn as_vte(spans: &[Got], bytes: &[u8]) -> Vec<Ev> {
    let mut out = Vec::new();
    for s in spans {
        match s.kind {
            Kind::Text => out.push(Ev::Print(s.ch)),
            Kind::Invalid => out.push(Ev::Print('\u{fffd}')),
            Kind::Control => out.push(Ev::Execute(s.code)),
            Kind::Escape => out.push(Ev::Esc {
                intermediates: s.intermediates.clone(),
                ignore: s.ignored,
                byte: s.code,
            }),
            Kind::Csi if s.acted => out.push(Ev::Csi {
                params: s.params.clone(),
                intermediates: s.intermediates.clone(),
                ignore: s.ignored,
                action: s.code,
            }),
            Kind::Csi | Kind::Cancelled => {}
            Kind::Osc => out.push(Ev::Osc {
                fields: s.fields.clone(),
                bel: s.ended == End::Bel,
            }),
            Kind::Dcs if s.acted => {
                out.push(Ev::Hook {
                    params: s.params.clone(),
                    intermediates: s.intermediates.clone(),
                    ignore: s.ignored,
                    action: s.code,
                });
                let close = closing(s.ended);
                for &b in &bytes[(s.end - close - s.body) as usize..(s.end - close) as usize] {
                    // vte passes on a body's bytes up to 7E; it drops DEL and 80 on.
                    if b < 0x7f {
                        out.push(Ev::Put(b));
                    }
                }
                out.push(Ev::Unhook);
            }
            Kind::Dcs | Kind::Sos | Kind::Pm | Kind::Apc => {}
        }
        if s.ended == End::St {
            out.push(st());
        }
    }
    out
}

/// How many bytes end a string, by how it ended.
fn closing(ended: End) -> u64 {
    match ended {
        End::St => 2,
        End::Bel | End::C1St => 1,
        End::Final | End::Esc | End::Cancel => 0,
    }
}

/// Every byte up to `pending` lies in one span, the spans in order; a control
/// carried out inside a sequence lies inside the span that comes next, or inside
/// the part still being read.
fn tiles(spans: &[Got], pending: u64, len: u64) {
    let mut next = 0;
    let mut inside: Vec<&Got> = Vec::new();
    for s in spans {
        if s.inside {
            assert!(s.kind == Kind::Control && s.end == s.at + 1, "{s:?}");
            inside.push(s);
            continue;
        }
        assert_eq!(s.at, next, "a gap or an overlap before {s:?}");
        for c in inside.drain(..) {
            assert!(s.at < c.at && c.end <= s.end, "{c:?} not inside {s:?}");
        }
        next = s.end;
    }
    assert_eq!(
        next, pending,
        "spans end at {next}, the rest pending from {pending}"
    );
    for c in inside {
        assert!(
            pending < c.at && c.end <= len,
            "{c:?} not inside the pending part"
        );
    }
}

/// The spans' kinds and the bytes they lie on, to read in a failure.
fn show(spans: &[Got], bytes: &[u8]) -> String {
    let mut s = String::new();
    for g in spans {
        s += &format!(
            "  {:?}{} {:02x?}\n",
            g.kind,
            if g.inside { " (inside)" } else { "" },
            &bytes[g.at as usize..g.end as usize]
        );
    }
    s
}

/// How many spans of each sort the random streams gave, so a test can show it met
/// every sort.
#[derive(Default)]
struct Seen(std::collections::BTreeMap<String, usize>);

impl Seen {
    fn add(&mut self, spans: &[Got]) {
        for s in spans {
            let mut sort = format!("{:?}", s.kind);
            if s.ended != End::Final {
                sort += &format!(" {:?}", s.ended);
            }
            for (on, flag) in [
                (!s.acted, "dropped"),
                (s.ignored, "ignored"),
                (s.inside, "inside"),
                (s.code >= 0x80, "C1"),
                (s.params.iter().any(|p| p.len() > 1), "subparameters"),
                (s.fields.len() == 16, "16 fields"),
            ] {
                if on {
                    sort += &format!(", {flag}");
                }
            }
            *self.0.entry(sort).or_default() += 1;
        }
    }

    fn met(&self, sorts: &[&str]) {
        let missing: Vec<&&str> = sorts.iter().filter(|s| !self.0.contains_key(**s)).collect();
        assert!(missing.is_empty(), "never met {missing:?} in {:#?}", self.0);
    }
}

/// Every sort of span a random stream should give.
const SORTS: &[&str] = &[
    "Text",
    "Invalid",
    "Control",
    "Control, C1",
    "Control, inside",
    "Escape",
    "Escape, ignored",
    "Csi",
    "Csi, subparameters",
    "Csi, dropped",
    "Csi, ignored",
    "Osc Bel",
    "Osc St",
    "Osc Esc",
    "Osc Cancel",
    "Dcs St",
    "Dcs Esc",
    "Dcs Cancel",
    "Dcs C1St",
    "Dcs St, dropped",
    "Apc St, dropped",
    "Pm Esc, dropped",
    "Sos Cancel, dropped",
    "Cancelled Esc, dropped",
    "Cancelled Cancel, dropped",
];

/// One stream: tiled, read as vte reads it, and the same however it's cut.
fn check(bytes: &[u8], rng: &mut Rng, seen: &mut Seen) {
    let (spans, pending) = scan(bytes, &[]);
    tiles(&spans, pending, bytes.len() as u64);

    // A CAN at the end ends whatever is still being read, as vte ends it.
    let ended = [bytes, b"\x18"].concat();
    let (all, rest) = scan(&ended, &[]);
    assert_eq!(rest, ended.len() as u64, "{}", show(&all, &ended));
    tiles(&all, rest, ended.len() as u64);
    seen.add(&all);
    let want = vte(&ended);
    let got = as_vte(&all, &ended);
    if got != want {
        let at = got.iter().zip(&want).take_while(|(a, b)| a == b).count();
        panic!(
            "differ at event {at}: spans give {:?}, vte {:?}\nbytes {:02x?}\nspans\n{}",
            got.get(at),
            want.get(at),
            ended,
            show(&all, &ended)
        );
    }

    let mut cuts: Vec<usize> = (0..rng.below(8))
        .map(|_| rng.below(bytes.len() as u64 + 1) as usize)
        .collect();
    cuts.sort_unstable();
    assert_eq!(scan(bytes, &cuts), (spans, pending), "cut at {cuts:?}");
}

#[test]
fn random_streams_are_read_as_vte_reads_them() {
    let mut rng = Rng(0x0dd5_eed5_7501_0003);
    let mut seen = Seen::default();
    let mut done = 0;
    while done < bytes_to_test() / 4 {
        let bytes = rng.stream(4096);
        check(&bytes, &mut rng, &mut seen);
        done += bytes.len();
    }
    seen.met(SORTS);
}

/// Short streams, many of them, so every way a sequence can end is met often.
#[test]
fn short_streams_are_read_as_vte_reads_them() {
    let mut rng = Rng(0x0dd5_eed5_7501_0004);
    let mut seen = Seen::default();
    for _ in 0..bytes_to_test() / 64 {
        let bytes = rng.stream(24);
        check(&bytes, &mut rng, &mut seen);
    }
    // 24 bytes are too few for 33 parameters, and a dropped DCS seldom meets ST.
    let short: Vec<&str> = SORTS
        .iter()
        .copied()
        .filter(|s| !["Csi, ignored", "Dcs St, dropped"].contains(s))
        .collect();
    seen.met(&short);
}

fn kinds(bytes: &[u8]) -> Vec<(Kind, u64, u64)> {
    scan(bytes, &[])
        .0
        .iter()
        .map(|s| (s.kind, s.at, s.end))
        .collect()
}

#[test]
fn each_kind_of_span() {
    use Kind::*;
    assert_eq!(
        kinds(b"a\xc3\xa9\n"),
        [(Text, 0, 1), (Text, 1, 3), (Control, 3, 4)]
    );
    assert_eq!(
        kinds(b"\xff\xe2\x82A"),
        [(Invalid, 0, 1), (Invalid, 1, 3), (Text, 3, 4)]
    );
    // A C1 control: a lone byte, or two in UTF-8.
    assert_eq!(kinds(b"\x9b\xc2\x9b"), [(Control, 0, 1), (Control, 1, 3)]);
    assert_eq!(kinds(b"\x1b7\x1b(B"), [(Escape, 0, 2), (Escape, 2, 5)]);
    assert_eq!(kinds(b"\x1b[1;31mx"), [(Csi, 0, 7), (Text, 7, 8)]);
    assert_eq!(
        kinds(b"\x1b]0;t\x07\x1b]0;t\x1b\\"),
        [(Osc, 0, 6), (Osc, 6, 13)]
    );
    assert_eq!(kinds(b"\x1bPq#0\x1b\\"), [(Dcs, 0, 7)]);
    assert_eq!(
        kinds(b"\x1bX.\x1b\\\x1b^.\x1b\\\x1b_.\x1b\\"),
        [(Sos, 0, 5), (Pm, 5, 10), (Apc, 10, 15)]
    );
    // ESC, CAN and SUB end a sequence's head; only CAN and SUB are carried out.
    assert_eq!(kinds(b"\x1b[1\x1b[2m"), [(Cancelled, 0, 3), (Csi, 3, 7)]);
    assert_eq!(kinds(b"\x1b[1\x18"), [(Cancelled, 0, 3), (Control, 3, 4)]);
    // A control inside a CSI's head is carried out where it stands.
    assert_eq!(kinds(b"\x1b[1\n2m"), [(Control, 3, 4), (Csi, 0, 6)]);
    // An unfinished character or sequence is in no span yet.
    assert_eq!(scan(b"ab\xe2\x82", &[]).1, 2);
    assert_eq!(scan(b"ab\x1b]0;t", &[]).1, 2);
    assert_eq!(scan(b"ab\x1b]0;t\x1b", &[]).1, 2);
}

fn first(bytes: &[u8]) -> Got {
    scan(bytes, &[]).0.remove(0)
}

#[test]
fn what_each_span_holds() {
    let csi = first(b"\x1b[?1;2:3:4;;5h");
    assert_eq!(csi.intermediates, b"?");
    assert_eq!(csi.params, [vec![1], vec![2, 3, 4], vec![0], vec![5]]);
    assert_eq!((csi.code, csi.acted, csi.ignored), (b'h', true, false));

    // vte drops a CSI whose head is malformed.
    assert!(!first(b"\x1b[1<2m").acted);
    // and marks one with more parameters than it keeps.
    let many = [b"\x1b[".as_slice(), &b"1;".repeat(40), b"m"].concat();
    let csi = first(&many);
    assert!(csi.acted && csi.ignored && csi.params.len() == 32);

    let osc = first(b"\x1b]7501;1;id=a;state=done\x1b\\");
    assert_eq!(
        osc.fields,
        [
            b"7501".to_vec(),
            b"1".to_vec(),
            b"id=a".to_vec(),
            b"state=done".to_vec()
        ]
    );
    assert_eq!((osc.ended, osc.acted), (End::St, true));
    assert_eq!(first(b"\x1b]2;t\x07").ended, End::Bel);
    assert_eq!(first(b"\x1b]2;t\x1b[m").ended, End::Esc);
    assert_eq!(first(b"\x1b]2;t\x18").ended, End::Cancel);

    let dcs = first(b"\x1bP1$qm\x1b\\");
    assert_eq!(
        (dcs.code, dcs.params.clone(), dcs.intermediates.clone()),
        (b'q', vec![vec![1]], b"$".to_vec())
    );
    assert_eq!((dcs.body, dcs.ended), (1, End::St));
    // A raw 9C ends a DCS's body, and nothing else.
    assert_eq!(first(b"\x1bPqab\x9c").ended, End::C1St);
    assert_eq!(kinds(b"\x1b_a\x9cb\x1b\\").len(), 1);
    // vte drops SOS, PM and APC, and a DCS whose head is malformed.
    assert!(!first(b"\x1b_Gm=1\x1b\\").acted);
    assert!(!first(b"\x1bP1<q\x1b\\").acted);

    let text = scan(
        "a\u{e0041}\u{fe0f}\u{e0100}\u{200d}\u{202e}\x7f".as_bytes(),
        &[],
    )
    .0;
    let classes: Vec<Class> = text.iter().map(|s| s.class).collect();
    use Class::*;
    assert_eq!(
        classes,
        [
            Visible,
            Tag,
            Selector,
            RareSelector,
            ZeroWidth,
            Reordering,
            Delete
        ]
    );
}

#[test]
fn an_osc_has_a_number_and_up_to_16_fields() {
    assert_eq!(first(b"\x1b]7501;x\x07").fields.len(), 2);
    let spans = scan(
        b"\x1b]7501;x\x07\x1b]52;c;x\x07\x1b]x;1\x07\x1b];\x07\x1b]1234567890\x07",
        &[],
    )
    .0;
    let numbers: Vec<Option<u32>> = spans.iter().map(|s| s.number).collect();
    assert_eq!(numbers, [Some(7501), Some(52), None, None, None]);
    let sixteen = [b"\x1b]0".as_slice(), &b";x".repeat(15), b"\x07"].concat();
    let osc = first(&sixteen);
    assert_eq!((osc.fields.len(), osc.cut), (16, false));
    // vte drops the 17th field, even an empty one.
    for more in [";\x07".as_bytes(), b";x;y\x07"] {
        let osc = first(&[&sixteen[..sixteen.len() - 1], more].concat());
        assert_eq!((osc.fields.len(), osc.cut), (16, true), "{more:?}");
    }
}

/// The scanner keeps 64 KiB of an OSC, and marks a longer one cut; vte keeps all of it.
#[test]
fn a_long_osc_is_cut_at_the_capacity() {
    let body = vec![b'x'; OSC_CAPACITY + 10];
    let bytes = [b"\x1b]2;".as_slice(), &body, b"\x07"].concat();
    let osc = first(&bytes);
    assert!(osc.cut);
    assert_eq!(osc.fields.len(), 2);
    assert_eq!(osc.fields[1].len(), OSC_CAPACITY - 1);
    assert_eq!(osc.end, bytes.len() as u64);
    let short = first(b"\x1b]2;x\x07");
    assert!(!short.cut);
}

/// The classes, written a second time from their list, and checked on every character.
#[test]
fn every_character_has_its_class() {
    let tag = 0xe0000..=0xe007f;
    let selectors = 0xfe00..=0xfe0f;
    let rare = 0xe0100..=0xe01ef;
    let zero_width = [0x200b, 0x200c, 0x200d, 0x2060, 0xfeff];
    let reordering = [
        0x61c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
    ];
    let isolates = 0x2066..=0x2069;
    for c in (0..=0x10ffff).filter_map(char::from_u32) {
        let u = c as u32;
        let want = if u == 0x7f {
            Class::Delete
        } else if tag.contains(&u) {
            Class::Tag
        } else if selectors.contains(&u) {
            Class::Selector
        } else if rare.contains(&u) {
            Class::RareSelector
        } else if zero_width.contains(&u) {
            Class::ZeroWidth
        } else if reordering.contains(&u) || isolates.contains(&u) {
            Class::Reordering
        } else {
            Class::Visible
        };
        assert_eq!(vtsift::scan::class(c), want, "U+{u:04X}");
    }
}

/// The scanner's memory is its struct, and nothing it reads makes it grow.
#[test]
fn the_scanner_has_a_fixed_size() {
    let size = std::mem::size_of::<Scanner>();
    assert!(
        size > OSC_CAPACITY && size < OSC_CAPACITY + 512,
        "{size} bytes"
    );
}
