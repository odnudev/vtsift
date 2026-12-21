# vtsift

Every byte a terminal program prints, sorted as vte 0.15 reads it: text, a control,
or a kind of escape sequence.

[vte](https://crates.io/crates/vte) is the parser under vt100, which draws
[Odnu](https://github.com/odnudev/odnu)'s screens. vtsift is vte's state machine
written out again, a byte at a time, so a program can tell the text a terminal shows
from the codes and bodies it doesn't, ending each one exactly where the terminal ends
it. Odnu uses it to clean what it shows people and agents, such as review notes, where
words no screen shows must not slip through. The code keeps to what
[Rattle](https://github.com/anthropics/rattle) can prove, and the plan is to prove it.

## Where it stands

Written in plain Rust and tested against vte itself. Nothing is proved yet.

- **`step`** in `src/lib.rs` is vte 0.15's state machine: its 14 states, plus 8 for a
  UTF-8 character partway through. Plain matches over byte ranges, no iterators, no
  allocation, no recursion, `no_std`. `tests/vte.rs` checks it on every state, every
  byte and 6 bytes after it (33,792 cases), and on random streams: it does what vte
  does in every one.
- **`Scanner`** in `src/scan.rs` runs `step` over a stream and hands each span to a
  `Receiver` as its last byte comes. Its memory is its struct, about 66 KB, 64 KiB of
  it the OSC buffer; it allocates nothing.
- **`tests/spans.rs`** checks that every byte lies in a span, in order; that the spans
  are the same however the stream is cut; and that what the spans say a terminal does
  is exactly what vte does, print for print and dispatch for dispatch. Random streams
  also check nothing panics. The tests count every sort of span they meet, and fail if
  one never comes up.
- **`scripts/plant-bugs.py`** plants 12 bugs one at a time (a missed CAN, a dropped
  state, indexes past the end, a loop and eight more), and the tests catch all 12.

Random streams run 10 million bytes by default; `VTSIFT_BYTES=100000000` runs 100
million, in about 15 seconds.

Next: the state table and contracts for Rattle, then the proofs that `step` is total
and matches the table, and that the scanner never panics or loops.

## What it reports

Each span has its offsets in the stream and one of these kinds:

| Kind | What it holds |
| --- | --- |
| Text | One character the screen prints, and its class: visible, tag, selector (1 to 16), rare selector (17 to 256), zero width, reordering, or DEL |
| Invalid | Bad UTF-8, for which the screen prints one U+FFFD |
| Control | A C0 control, a lone C1 byte, or a C1 control written in UTF-8 |
| Escape | ESC, its intermediates and final byte |
| Csi | Parameters with subparameters, intermediates, final byte, and whether vte marked it ignored or dropped it |
| Osc | Its fields (the first 16), its number, how it ended (BEL, ST, ESC, CAN or SUB), and whether it was cut |
| Dcs | Its head, as Csi, and its body's length; whether vte took it |
| Sos, Pm, Apc | The body's length; vte drops them |
| Cancelled | A sequence's head that CAN, SUB or another ESC cut short |

`Scanner::pending()` says where the character or sequence still being read began.

```rust
use vtsift::scan::{Kind, Receiver, Scanner, Span};

/// The text a terminal shows, and nothing else.
struct Text(String);

impl Receiver for Text {
    fn span(&mut self, span: &Span<'_>) {
        if span.kind == Kind::Text {
            self.0.push(span.ch);
        }
    }
}

let mut text = Text(String::new());
let mut scanner = Box::new(Scanner::new());
scanner.feed(b"\x1b[1mbold\x1b[0m \x1bPa DCS body\x1b\\shown", &mut text);
assert_eq!(text.0, "bold shown");
```

## What vte does that you might not expect

Found while writing `step`, and checked by the tests:

- **A C1 control written in UTF-8** (C2 80 to C2 9F) is carried out as a control,
  like a lone C1 byte. It isn't text.
- **DEL** (7F) is printed as a character in the ground state.
- **ESC followed by a byte from 80** stays in the escape state and drops the byte.
- **A raw 9C byte** (8-bit ST) ends a DCS body, and nothing else. As vte reads bytes,
  that includes the second byte of a character such as Ŝ (C5 9C).
- **CAN or SUB** ends an OSC with vte acting on it, then is carried out; in a DCS
  body, the body ends first.
- **A C0 control inside an escape sequence or a CSI** is carried out where it stands,
  and the sequence goes on (in a DCS's head, it's dropped). So spans can overlap in
  this one way: such a control is a span of its own, marked `inside`, that lies inside
  its sequence's span. Every other span begins where the one before it ended.
- **A malformed CSI**, such as `ESC [ 1 < 2 m`, ends at its final byte, and vte drops
  all of it. vtsift reports it as a CSI that vte dropped.
- **ESC inside a sequence's head** cuts it short just as CAN and SUB do, so vtsift
  reports a cancelled span for that too.

## vte 0.15.0 depends on where a read ends

Cut inside a character, vte 0.15.0 prints a C1 control written in UTF-8 instead of
carrying it out, and can drop the character after the one cut: `C3 | 9F 4B F4` loses
the `K`. vte fixed both in 80d9877 (Nov 28, 2026), not yet released.
`vte_0_15_misreads_a_character_cut_in_two` pins them. Odnu isn't affected: its server
holds back a character a read ends in, and its clients get only what the server's
screen took in. vtsift reads a byte at a time, so where a stream is cut can't change
what it finds.

## Building and testing

```sh
cargo test --release
VTSIFT_BYTES=100000000 cargo test --release random_streams
python3 scripts/plant-bugs.py
```

## Licence

MIT or Apache-2.0, at your choice, as Odnu is: see `LICENSE-MIT` and
`LICENSE-APACHE`.
