//! Reader for VIctory's console-level capture format (`VICREC02`) and a
//! restore of the capture's title memory at the recorded addresses.
//!
//! Format definitions are copied from the user's own capture branch
//! (`<capture checkout>`, `capture/step1-probes`):
//! - `event`: `crates/victory-gpu/src/record.rs` (kinds, entries, framing,
//!   `each_event`),
//! - `memfile`: `snapshot.rs` (`memory.bin`, `VICMEM01/02`),
//! - `regions`: `probe.rs` (`regions.txt`),
//! - `pipeline`: `replay.rs` (`CreatePipeline` argument layout).
//!
//! No title dependencies; the capture is streamed, never loaded whole. The
//! address-space calls a restore needs are one seam (`platform`), so the reader
//! builds and runs on Windows as well as Linux.

mod platform;

pub mod args;
pub mod event;
pub mod memfile;
pub mod pipeline;
pub mod regions;
pub mod restore;

pub use event::{Entry, Event, Parsed, Reader};
