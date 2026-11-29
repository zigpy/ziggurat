//! Writing an ASDU into the room its frame leaves.

use ziggurat_ieee_802154::FrameWriter;

use super::frame::Asdu;

/// Writes one ASDU and knows two limits.
///
/// - The hard limit is the room the frame leaves with no source route. A payload within
///   it can always be sent: routing only picks a source route that still fits. The
///   writer refuses to write past it.
/// - The fill limit is the room on the route the frame would take now. A response that
///   may be cut short (a page of a table, a partial attribute read) stops there, so it
///   does not push the frame off that route.
pub struct AsduWriter<'a> {
    writer: FrameWriter<'a>,
    fill: usize,
}

impl<'a> AsduWriter<'a> {
    pub fn new(buffer: &'a mut Asdu, limit: usize, fill: usize) -> Self {
        Self {
            writer: FrameWriter::new(buffer, limit),
            fill: fill.min(limit),
        }
    }

    /// For payloads of a fixed size, which may use the room up to the hard limit.
    pub const fn writer(&mut self) -> &mut FrameWriter<'a> {
        &mut self.writer
    }

    /// How many more bytes a payload that may be cut short should write.
    pub fn fill_remaining(&self) -> usize {
        self.fill.saturating_sub(self.writer.len())
    }
}
