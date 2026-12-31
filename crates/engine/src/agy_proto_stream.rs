//! Streaming protobuf wire reader over fixed-buffer random-access blobs.
//!
//! Parses only the fields needed by Antigravity history import and local scan,
//! seeking past unknown or unneeded length-delimited fields in O(1) without
//! allocating or reading skipped bytes from SQLite overflow pages.

use std::io;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AgyModelUsage {
    pub model: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
}

const BUF_BYTES: usize = 8192;
const DEPTH_MAX: u8 = 64;
const SMALL_STRING_MAX: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WireError {
    Io,
    Truncated,
    InvalidTag,
    InvalidWireType,
    InvalidVarint,
    InvalidUtf8,
    DepthExceeded,
    StringTooLarge,
}

pub(crate) trait BlobSource {
    fn len(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String>;
}

impl BlobSource for [u8] {
    fn len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.len() {
            return Ok(0);
        }
        let available = &self[start..];
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        Ok(n)
    }
}

impl BlobSource for &[u8] {
    fn len(&self) -> u64 {
        (*self).len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        <[u8] as BlobSource>::read_at(self, offset, buf)
    }
}

impl BlobSource for rusqlite::blob::Blob<'_> {
    fn len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.len() || buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(self.len() - start);
        self.read_at_exact(&mut buf[..n], start)
            .map_err(|_| "cannot read conversation blob slice".to_owned())?;
        Ok(n)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    pub(crate) const EMPTY: Self = Self { start: 0, end: 0 };

    pub(crate) fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub(crate) fn is_empty(self) -> bool {
        self.end <= self.start
    }
}

/// Zero-allocation `std::io::Read` adapter over a byte range in a `BlobSource`.
pub(crate) struct BlobSliceReader<'a, S: BlobSource + ?Sized> {
    source: &'a S,
    pos: u64,
    end: u64,
}

impl<'a, S: BlobSource + ?Sized> BlobSliceReader<'a, S> {
    pub(crate) fn new(source: &'a S, range: ByteRange) -> Self {
        let clamped_end = range.end.min(source.len());
        let clamped_start = range.start.min(clamped_end);
        Self {
            source,
            pos: clamped_start,
            end: clamped_end,
        }
    }
}

impl<S: BlobSource + ?Sized> io::Read for BlobSliceReader<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end || buf.is_empty() {
            return Ok(0);
        }
        let remaining = (self.end - self.pos).min(buf.len() as u64) as usize;
        let n = self
            .source
            .read_at(self.pos, &mut buf[..remaining])
            .map_err(io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

pub(crate) fn read_range_prefix_utf8<S: BlobSource + ?Sized>(
    source: &S,
    range: ByteRange,
    max_bytes: usize,
) -> Result<String, WireError> {
    let want = range.len().min(max_bytes as u64) as usize;
    let mut raw = vec![0_u8; want];
    let mut filled = 0;
    while filled < want {
        let n = source
            .read_at(range.start + filled as u64, &mut raw[filled..])
            .map_err(|_| WireError::Io)?;
        if n == 0 {
            return Err(WireError::Truncated);
        }
        filled += n;
    }
    if want as u64 == range.len() {
        String::from_utf8(raw).map_err(|_| WireError::InvalidUtf8)
    } else {
        match std::str::from_utf8(&raw) {
            Ok(s) => Ok(s.to_owned()),
            Err(err) if err.error_len().is_none() => {
                raw.truncate(err.valid_up_to());
                String::from_utf8(raw).map_err(|_| WireError::InvalidUtf8)
            }
            Err(_) => Err(WireError::InvalidUtf8),
        }
    }
}

pub(crate) fn read_range_exact_bytes<S: BlobSource + ?Sized>(
    source: &S,
    range: ByteRange,
) -> Result<Vec<u8>, WireError> {
    let want = usize::try_from(range.len()).map_err(|_| WireError::StringTooLarge)?;
    let mut raw = vec![0_u8; want];
    let mut filled = 0;
    while filled < want {
        let n = source
            .read_at(range.start + filled as u64, &mut raw[filled..])
            .map_err(|_| WireError::Io)?;
        if n == 0 {
            return Err(WireError::Truncated);
        }
        filled += n;
    }
    Ok(raw)
}

/// Fixed-memory sliding-window protobuf wire reader.
pub(crate) struct WireReader<'a, S: BlobSource + ?Sized> {
    source: &'a S,
    buf: [u8; BUF_BYTES],
    buf_offset: u64,
    buf_len: usize,
    pos: u64,
    total_len: u64,
}

impl<'a, S: BlobSource + ?Sized> WireReader<'a, S> {
    pub(crate) fn new(source: &'a S) -> Self {
        Self {
            source,
            buf: [0_u8; BUF_BYTES],
            buf_offset: 0,
            buf_len: 0,
            pos: 0,
            total_len: source.len(),
        }
    }

    fn refill(&mut self) -> Result<(), WireError> {
        let remaining = self.total_len.saturating_sub(self.pos);
        if remaining == 0 {
            self.buf_offset = self.pos;
            self.buf_len = 0;
            return Ok(());
        }
        let want = remaining.min(BUF_BYTES as u64) as usize;
        let n = self
            .source
            .read_at(self.pos, &mut self.buf[..want])
            .map_err(|_| WireError::Io)?;
        if n == 0 {
            return Err(WireError::Truncated);
        }
        self.buf_offset = self.pos;
        self.buf_len = n;
        Ok(())
    }

    #[inline]
    fn read_byte(&mut self, limit: u64) -> Result<u8, WireError> {
        if self.pos >= limit {
            return Err(WireError::Truncated);
        }
        let end_cached = self.buf_offset.saturating_add(self.buf_len as u64);
        if self.pos < self.buf_offset || self.pos >= end_cached {
            self.refill()?;
            if self.buf_len == 0 {
                return Err(WireError::Truncated);
            }
        }
        let idx = (self.pos - self.buf_offset) as usize;
        self.pos += 1;
        Ok(self.buf[idx])
    }

    #[inline]
    fn skip(&mut self, count: u64, limit: u64) -> Result<(), WireError> {
        let next = self.pos.checked_add(count).ok_or(WireError::Truncated)?;
        if next > limit {
            return Err(WireError::Truncated);
        }
        self.pos = next;
        Ok(())
    }

    fn read_varint(&mut self, limit: u64) -> Result<u64, WireError> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let byte = self.read_byte(limit)?;
            if shift == 63 && byte > 1 {
                return Err(WireError::InvalidVarint);
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(WireError::InvalidVarint)
    }

    fn read_tag(&mut self, limit: u64) -> Result<Option<(u32, u8)>, WireError> {
        if self.pos == limit {
            return Ok(None);
        }
        let key = self.read_varint(limit)?;
        let field = u32::try_from(key >> 3).map_err(|_| WireError::InvalidTag)?;
        if field == 0 {
            return Err(WireError::InvalidTag);
        }
        let wire_type = (key & 0x07) as u8;
        Ok(Some((field, wire_type)))
    }

    fn read_len_range(&mut self, limit: u64) -> Result<ByteRange, WireError> {
        let len = self.read_varint(limit)?;
        let start = self.pos;
        let end = start.checked_add(len).ok_or(WireError::Truncated)?;
        if end > limit {
            return Err(WireError::Truncated);
        }
        Ok(ByteRange { start, end })
    }

    fn skip_field(
        &mut self,
        field_number: u32,
        wire_type: u8,
        limit: u64,
        depth: u8,
    ) -> Result<(), WireError> {
        match wire_type {
            0 => {
                self.read_varint(limit)?;
                Ok(())
            }
            1 => self.skip(8, limit),
            2 => {
                let range = self.read_len_range(limit)?;
                self.pos = range.end;
                Ok(())
            }
            3 => {
                if depth >= DEPTH_MAX {
                    return Err(WireError::DepthExceeded);
                }
                while let Some((inner_field, inner_wire)) = self.read_tag(limit)? {
                    if inner_wire == 4 {
                        return if inner_field == field_number {
                            Ok(())
                        } else {
                            Err(WireError::InvalidWireType)
                        };
                    }
                    self.skip_field(inner_field, inner_wire, limit, depth + 1)?;
                }
                Err(WireError::Truncated)
            }
            5 => self.skip(4, limit),
            _ => Err(WireError::InvalidWireType),
        }
    }

    fn read_small_string(&mut self, limit: u64) -> Result<String, WireError> {
        let range = self.read_len_range(limit)?;
        let len = usize::try_from(range.len()).map_err(|_| WireError::StringTooLarge)?;
        if len > SMALL_STRING_MAX {
            return Err(WireError::StringTooLarge);
        }
        let mut raw = vec![0_u8; len];
        let mut filled = 0;
        while filled < len {
            let n = self
                .source
                .read_at(range.start + filled as u64, &mut raw[filled..])
                .map_err(|_| WireError::Io)?;
            if n == 0 {
                return Err(WireError::Truncated);
            }
            filled += n;
        }
        self.pos = range.end;
        String::from_utf8(raw).map_err(|_| WireError::InvalidUtf8)
    }

    fn read_range_skip_body(&mut self, limit: u64) -> Result<ByteRange, WireError> {
        let range = self.read_len_range(limit)?;
        self.pos = range.end;
        Ok(range)
    }

    fn validate_utf8_range(&mut self, range: ByteRange) -> Result<(), WireError> {
        let mut offset = range.start;
        let mut carry = [0_u8; 4];
        let mut carry_len = 0_usize;
        let mut chunk = [0_u8; BUF_BYTES];
        while offset < range.end {
            let want = (range.end - offset).min((BUF_BYTES - carry_len) as u64) as usize;
            chunk[..carry_len].copy_from_slice(&carry[..carry_len]);
            let n = self
                .source
                .read_at(offset, &mut chunk[carry_len..carry_len + want])
                .map_err(|_| WireError::Io)?;
            if n == 0 {
                return Err(WireError::Truncated);
            }
            offset += n as u64;
            let total = carry_len + n;
            match std::str::from_utf8(&chunk[..total]) {
                Ok(_) => carry_len = 0,
                Err(err) if err.error_len().is_none() && offset < range.end => {
                    let tail = total - err.valid_up_to();
                    if tail > 3 {
                        return Err(WireError::InvalidUtf8);
                    }
                    carry[..tail].copy_from_slice(&chunk[err.valid_up_to()..total]);
                    carry_len = tail;
                }
                Err(_) => return Err(WireError::InvalidUtf8),
            }
        }
        if carry_len != 0 {
            return Err(WireError::InvalidUtf8);
        }
        Ok(())
    }
}

/// Stream-decode a `gen_metadata.data` protobuf row in O(1) memory, skipping
/// arbitrarily large prompt/context fields on disk without reading them. Returns the
/// ID of the generation, and its counts if the row has them.
pub(crate) fn decode_gen_metadata_stream<S: BlobSource + ?Sized>(
    source: &S,
) -> Result<(String, Option<AgyModelUsage>), WireError> {
    let mut reader = WireReader::new(source);
    let limit = source.len();
    let mut generation_id = String::new();
    let mut model = String::new();
    let mut has_usage = false;
    let mut input_tokens = 0_i64;
    let mut output_tokens = 0_i64;
    let mut cache_read_tokens = 0_i64;

    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 2) => {
                let range = reader.read_len_range(limit)?;
                decode_gen_response_into(
                    &mut reader,
                    range.end,
                    1,
                    &mut model,
                    &mut has_usage,
                    &mut input_tokens,
                    &mut output_tokens,
                    &mut cache_read_tokens,
                )?;
            }
            (4, 2) => {
                generation_id = reader.read_small_string(limit)?;
            }
            (1 | 4, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, 0)?,
        }
    }

    if !has_usage {
        return Ok((generation_id, None));
    }
    let model = model.trim().to_owned();
    let input_tokens = input_tokens.max(0);
    let output_tokens = output_tokens.max(0);
    let cache_read_tokens = cache_read_tokens.max(0);
    let total = input_tokens
        .checked_add(output_tokens)
        .and_then(|n| n.checked_add(cache_read_tokens));
    let usage = AgyModelUsage {
        model,
        input_tokens,
        output_tokens,
        cache_read_tokens,
    };
    let counted = !usage.model.is_empty() && total.is_some_and(|n| n > 0);
    Ok((generation_id, counted.then_some(usage)))
}

#[allow(clippy::too_many_arguments)]
fn decode_gen_response_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    model: &mut String,
    has_usage: &mut bool,
    input_tokens: &mut i64,
    output_tokens: &mut i64,
    cache_read_tokens: &mut i64,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (4, 2) => {
                let range = reader.read_len_range(limit)?;
                *has_usage = true;
                decode_gen_usage_into(
                    reader,
                    range.end,
                    depth + 1,
                    input_tokens,
                    output_tokens,
                    cache_read_tokens,
                )?;
            }
            (19, 2) => {
                *model = reader.read_small_string(limit)?;
            }
            (4 | 19, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_gen_usage_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    input_tokens: &mut i64,
    output_tokens: &mut i64,
    cache_read_tokens: &mut i64,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (2, 0) => *input_tokens = reader.read_varint(limit)? as i64,
            (3, 0) => *output_tokens = reader.read_varint(limit)? as i64,
            (5, 0) => *cache_read_tokens = reader.read_varint(limit)? as i64,
            (2 | 3 | 5, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamTimestamp {
    pub seconds: i64,
    pub nanos: i32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamToolCall {
    pub id: String,
    pub name: String,
    pub arguments_range: ByteRange,
    pub has_invalid_json: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamMetadata {
    pub created_at: Option<StreamTimestamp>,
    pub tool_call: Option<StreamToolCall>,
    pub generation_id: String,
    pub modified_tool_call: Option<StreamToolCall>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamCommandOutput {
    pub full: ByteRange,
    pub truncated: ByteRange,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamUserInput {
    pub query: ByteRange,
    pub user_response: ByteRange,
    pub text_items: Vec<ByteRange>,
    /// Whether it has an image (field 9), or an item that is not text.
    pub has_attachment: bool,
}

impl StreamUserInput {
    /// Whether nobody sent anything.
    pub(crate) fn is_empty(&self) -> bool {
        self.query.is_empty()
            && self.user_response.is_empty()
            && self.text_items.is_empty()
            && !self.has_attachment
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamPlannerResponse {
    pub response: ByteRange,
    pub modified_response: ByteRange,
    pub tool_calls: Vec<StreamToolCall>,
    pub has_steps: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamRunCommand {
    pub exit_code: Option<i32>,
    pub stdout: ByteRange,
    pub stderr: ByteRange,
    pub stdout_output: Option<StreamCommandOutput>,
    pub stderr_output: Option<StreamCommandOutput>,
    pub combined_output: Option<StreamCommandOutput>,
    pub combined_output_snapshot: Option<StreamCommandOutput>,
    pub user_rejected: bool,
    pub timed_out: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamMcpTool {
    pub tool_call: Option<StreamToolCall>,
    pub result_string: Option<ByteRange>,
    pub user_rejected: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamGeneric {
    pub result: Option<ByteRange>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum StreamBody {
    #[default]
    None,
    UserInput(StreamUserInput),
    PlannerResponse(StreamPlannerResponse),
    RunCommand(StreamRunCommand),
    McpTool(StreamMcpTool),
    Generic(StreamGeneric),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StreamStep {
    pub kind: i32,
    pub status: i32,
    pub metadata: Option<StreamMetadata>,
    pub body: StreamBody,
}

/// Stream-decode a `steps.step_payload` row keeping byte ranges for large text
/// payloads so scan and history import stream in O(1) memory. When `for_scan`
/// is false (SaaS import), `UserInput` body fields and invalid-JSON UTF-8
/// checks are skipped.
pub(crate) fn decode_step_stream<S: BlobSource + ?Sized>(
    source: &S,
    for_scan: bool,
) -> Result<StreamStep, WireError> {
    let mut reader = WireReader::new(source);
    let limit = source.len();
    let mut step = StreamStep::default();

    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 0) => step.kind = reader.read_varint(limit)? as i32,
            (4, 0) => step.status = reader.read_varint(limit)? as i32,
            (5, 2) => {
                let range = reader.read_len_range(limit)?;
                let md = step.metadata.get_or_insert_with(StreamMetadata::default);
                decode_metadata_into(&mut reader, range.end, 1, md, for_scan)?;
            }
            (19, 2) => {
                let range = reader.read_len_range(limit)?;
                if !matches!(step.body, StreamBody::UserInput(_)) {
                    step.body = StreamBody::UserInput(StreamUserInput::default());
                }
                if for_scan {
                    if let StreamBody::UserInput(ui) = &mut step.body {
                        decode_user_input_into(&mut reader, range.end, 1, ui)?;
                    }
                } else {
                    reader.pos = range.end;
                }
            }
            (20, 2) => {
                let range = reader.read_len_range(limit)?;
                if !matches!(step.body, StreamBody::PlannerResponse(_)) {
                    step.body = StreamBody::PlannerResponse(StreamPlannerResponse::default());
                }
                if let StreamBody::PlannerResponse(pr) = &mut step.body {
                    decode_planner_into(&mut reader, range.end, 1, pr, for_scan)?;
                }
            }
            (28, 2) => {
                let range = reader.read_len_range(limit)?;
                if !matches!(step.body, StreamBody::RunCommand(_)) {
                    step.body = StreamBody::RunCommand(StreamRunCommand::default());
                }
                if let StreamBody::RunCommand(cmd) = &mut step.body {
                    decode_run_command_into(&mut reader, range.end, 1, cmd)?;
                }
            }
            (47, 2) => {
                let range = reader.read_len_range(limit)?;
                if !matches!(step.body, StreamBody::McpTool(_)) {
                    step.body = StreamBody::McpTool(StreamMcpTool::default());
                }
                if let StreamBody::McpTool(mcp) = &mut step.body {
                    decode_mcp_into(&mut reader, range.end, 1, mcp, for_scan)?;
                }
            }
            (140, 2) => {
                let range = reader.read_len_range(limit)?;
                if !matches!(step.body, StreamBody::Generic(_)) {
                    step.body = StreamBody::Generic(StreamGeneric::default());
                }
                if let StreamBody::Generic(generic) = &mut step.body {
                    decode_generic_into(&mut reader, range.end, 1, generic)?;
                }
            }
            (1 | 4 | 5 | 19 | 20 | 28 | 47 | 140, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, 0)?,
        }
    }

    Ok(step)
}

fn decode_metadata_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamMetadata,
    validate_invalid_json_utf8: bool,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 2) => {
                let range = reader.read_len_range(limit)?;
                let ts = out.created_at.get_or_insert_with(StreamTimestamp::default);
                decode_timestamp_into(reader, range.end, depth + 1, ts)?;
            }
            (4, 2) => {
                let range = reader.read_len_range(limit)?;
                let tc = out.tool_call.get_or_insert_with(StreamToolCall::default);
                decode_tool_call_into(
                    reader,
                    range.end,
                    depth + 1,
                    tc,
                    validate_invalid_json_utf8,
                )?;
            }
            (12, 2) => {
                out.generation_id = reader.read_small_string(limit)?;
            }
            (29, 2) => {
                let range = reader.read_len_range(limit)?;
                let tc = out
                    .modified_tool_call
                    .get_or_insert_with(StreamToolCall::default);
                decode_tool_call_into(
                    reader,
                    range.end,
                    depth + 1,
                    tc,
                    validate_invalid_json_utf8,
                )?;
            }
            (1 | 4 | 12 | 29, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_timestamp_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamTimestamp,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 0) => out.seconds = reader.read_varint(limit)? as i64,
            (2, 0) => out.nanos = reader.read_varint(limit)? as i32,
            (1 | 2, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_tool_call_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamToolCall,
    validate_invalid_json_utf8: bool,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 2) => out.id = reader.read_small_string(limit)?,
            (2, 2) => out.name = reader.read_small_string(limit)?,
            (3, 2) => {
                out.arguments_range = reader.read_range_skip_body(limit)?;
            }
            (4 | 5, 2) => {
                let range = reader.read_range_skip_body(limit)?;
                if validate_invalid_json_utf8 && !range.is_empty() {
                    reader.validate_utf8_range(range)?;
                }
                if !range.is_empty() {
                    out.has_invalid_json = true;
                }
            }
            (1..=5, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_user_input_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamUserInput,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 2) => out.query = reader.read_range_skip_body(limit)?,
            (2, 2) => out.user_response = reader.read_range_skip_body(limit)?,
            (3, 2) => {
                let range = reader.read_len_range(limit)?;
                let mut item_text = ByteRange::EMPTY;
                let mut has_item_text = false;
                while let Some((item_field, item_wt)) = reader.read_tag(range.end)? {
                    match (item_field, item_wt) {
                        (1, 2) => {
                            item_text = reader.read_range_skip_body(range.end)?;
                            has_item_text = true;
                        }
                        (2, 2) => {
                            let opaque = reader.read_len_range(range.end)?;
                            reader.pos = opaque.end;
                            has_item_text = false;
                            out.has_attachment = true;
                        }
                        (1 | 2, _) => return Err(WireError::InvalidWireType),
                        (f, wt) => reader.skip_field(f, wt, range.end, depth + 1)?,
                    }
                }
                if has_item_text && !item_text.is_empty() {
                    out.text_items.push(item_text);
                }
            }
            (9, 2) => {
                let image = reader.read_len_range(limit)?;
                reader.pos = image.end;
                out.has_attachment = true;
            }
            (1..=3, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_planner_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamPlannerResponse,
    for_scan: bool,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 2) => out.response = reader.read_range_skip_body(limit)?,
            (7, 2) => {
                let range = reader.read_len_range(limit)?;
                let mut tc = StreamToolCall::default();
                decode_tool_call_into(reader, range.end, depth + 1, &mut tc, for_scan)?;
                out.tool_calls.push(tc);
            }
            (8, 2) => out.modified_response = reader.read_range_skip_body(limit)?,
            (21, 2) => {
                let range = reader.read_len_range(limit)?;
                reader.pos = range.end;
                out.has_steps = true;
            }
            (1 | 7 | 8 | 21, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_command_output_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamCommandOutput,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (1, 2) => out.full = reader.read_range_skip_body(limit)?,
            (2, 2) => out.truncated = reader.read_range_skip_body(limit)?,
            (1 | 2, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_run_command_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamRunCommand,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (4, 2) => out.stdout = reader.read_range_skip_body(limit)?,
            (5, 2) => out.stderr = reader.read_range_skip_body(limit)?,
            (6, 0) => out.exit_code = Some(reader.read_varint(limit)? as i32),
            (14, 0) => out.user_rejected = reader.read_varint(limit)? != 0,
            (19, 2) => {
                let range = reader.read_len_range(limit)?;
                let target = out
                    .stdout_output
                    .get_or_insert_with(StreamCommandOutput::default);
                decode_command_output_into(reader, range.end, depth + 1, target)?;
            }
            (20, 2) => {
                let range = reader.read_len_range(limit)?;
                let target = out
                    .stderr_output
                    .get_or_insert_with(StreamCommandOutput::default);
                decode_command_output_into(reader, range.end, depth + 1, target)?;
            }
            (21, 2) => {
                let range = reader.read_len_range(limit)?;
                let target = out
                    .combined_output
                    .get_or_insert_with(StreamCommandOutput::default);
                decode_command_output_into(reader, range.end, depth + 1, target)?;
            }
            (26, 2) => {
                let range = reader.read_len_range(limit)?;
                let target = out
                    .combined_output_snapshot
                    .get_or_insert_with(StreamCommandOutput::default);
                decode_command_output_into(reader, range.end, depth + 1, target)?;
            }
            (37, 0) => out.timed_out = reader.read_varint(limit)? != 0,
            (4 | 5 | 6 | 14 | 19 | 20 | 21 | 26 | 37, _) => {
                return Err(WireError::InvalidWireType);
            }
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_mcp_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamMcpTool,
    validate: bool,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (2, 2) => {
                let range = reader.read_len_range(limit)?;
                let tc = out.tool_call.get_or_insert_with(StreamToolCall::default);
                decode_tool_call_into(reader, range.end, depth + 1, tc, validate)?;
            }
            (3, 2) => {
                out.result_string = Some(reader.read_range_skip_body(limit)?);
            }
            (7, 0) => out.user_rejected = reader.read_varint(limit)? != 0,
            (2 | 3 | 7, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

fn decode_generic_into<S: BlobSource + ?Sized>(
    reader: &mut WireReader<'_, S>,
    limit: u64,
    depth: u8,
    out: &mut StreamGeneric,
) -> Result<(), WireError> {
    if depth >= DEPTH_MAX {
        return Err(WireError::DepthExceeded);
    }
    while let Some((field, wire_type)) = reader.read_tag(limit)? {
        match (field, wire_type) {
            (2, 2) => {
                let range = reader.read_len_range(limit)?;
                out.result.get_or_insert(ByteRange::EMPTY);
                while let Some((res_field, res_wt)) = reader.read_tag(range.end)? {
                    match (res_field, res_wt) {
                        (1, 2) => out.result = Some(reader.read_range_skip_body(range.end)?),
                        (1, _) => return Err(WireError::InvalidWireType),
                        (f, wt) => reader.skip_field(f, wt, range.end, depth + 1)?,
                    }
                }
            }
            (2, _) => return Err(WireError::InvalidWireType),
            (f, wt) => reader.skip_field(f, wt, limit, depth)?,
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::agy_proto as proto;
    use prost::Message;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    /// Virtual `BlobSource` that synthesizes a multi-megabyte unknown field in
    /// the middle of a real `GenMetadataRow` without allocating it in memory.
    struct GiantSparseBlob {
        prefix: Vec<u8>,
        gap_len: u64,
        suffix: Vec<u8>,
    }

    impl BlobSource for GiantSparseBlob {
        fn len(&self) -> u64 {
            self.prefix.len() as u64 + self.gap_len + self.suffix.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            let total = self.len();
            if offset >= total || buf.is_empty() {
                return Ok(0);
            }
            let prefix_end = self.prefix.len() as u64;
            let gap_end = prefix_end + self.gap_len;
            let mut written = 0;
            let mut cur = offset;
            while written < buf.len() && cur < total {
                if cur < prefix_end {
                    let take = ((prefix_end - cur) as usize).min(buf.len() - written);
                    let start = cur as usize;
                    buf[written..written + take].copy_from_slice(&self.prefix[start..start + take]);
                    written += take;
                    cur += take as u64;
                } else if cur < gap_end {
                    let take = ((gap_end - cur) as usize).min(buf.len() - written);
                    buf[written..written + take].fill(b'A');
                    written += take;
                    cur += take as u64;
                } else {
                    let start = (cur - gap_end) as usize;
                    let take = (self.suffix.len() - start).min(buf.len() - written);
                    buf[written..written + take].copy_from_slice(&self.suffix[start..start + take]);
                    written += take;
                    cur += take as u64;
                }
            }
            Ok(written)
        }
    }

    // Integration: Stream-decode a GenMetadataRow spanning a 2 GiB unknown field in O(1) RAM.
    #[test]
    fn gen_metadata_skips_multi_gigabyte_unknown_fields_without_reading() {
        let gap_len: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB unknown field!
        let mut prefix = Vec::new();
        // Unknown field 99, wire type 2 (length-delimited), length = 2 GiB.
        encode_varint((99 << 3) | 2, &mut prefix);
        encode_varint(gap_len, &mut prefix);

        let real = proto::GenMetadataRow {
            generation_id: "gen-giant-2gib".into(),
            response: Some(proto::GenModelResponse {
                model: "gemini-2.5-pro".into(),
                usage: Some(proto::GenModelUsage {
                    input_tokens: 42_000,
                    output_tokens: 1_337,
                    cache_read_tokens: 99_000,
                }),
            }),
        };
        let suffix = real.encode_to_vec();
        let blob = GiantSparseBlob {
            prefix,
            gap_len,
            suffix,
        };
        let decoded = decode_gen_metadata_stream(&blob).unwrap();
        assert_eq!(decoded.0, "gen-giant-2gib");
        assert_eq!(
            decoded.1,
            Some(AgyModelUsage {
                model: "gemini-2.5-pro".into(),
                input_tokens: 42_000,
                output_tokens: 1_337,
                cache_read_tokens: 99_000,
            })
        );
    }

    #[hegel::test]
    fn streaming_gen_metadata_agrees_with_prost(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let gen_id = tc.draw(gs::text().max_size(32));
        let model = tc.draw(gs::text().max_size(32));
        let input = tc.draw(gs::integers::<i64>().min_value(-10).max_value(1_000_000));
        let output = tc.draw(gs::integers::<i64>().min_value(-10).max_value(1_000_000));
        let cache = tc.draw(gs::integers::<i64>().min_value(-10).max_value(1_000_000));
        let has_response = tc.draw(gs::booleans());
        let has_usage = tc.draw(gs::booleans());
        let pad_len = tc.draw(gs::integers::<usize>().min_value(0).max_value(20_000));

        let msg = proto::GenMetadataRow {
            generation_id: gen_id,
            response: has_response.then(|| proto::GenModelResponse {
                model,
                usage: has_usage.then_some(proto::GenModelUsage {
                    input_tokens: input,
                    output_tokens: output,
                    cache_read_tokens: cache,
                }),
            }),
        };
        let mut wire = Vec::new();
        // Prepend an unknown length-delimited field before the real message.
        encode_varint((77 << 3) | 2, &mut wire);
        encode_varint(pad_len as u64, &mut wire);
        wire.extend(std::iter::repeat_n(b'z', pad_len));
        wire.extend_from_slice(&msg.encode_to_vec());

        let expected = crate::agy::decode_gen_metadata_row(&wire);
        let (id, usage) = decode_gen_metadata_stream(wire.as_slice()).unwrap();
        assert_eq!(id, msg.generation_id);
        assert_eq!(usage.map(|usage| (id, usage)), expected);
    }

    #[hegel::test]
    fn streaming_scan_step_agrees_with_prost_record_proto(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let variant = tc.draw(gs::integers::<u8>().min_value(0).max_value(4));
        let exit_code = tc.draw(gs::integers::<i32>().min_value(0).max_value(2));
        let rejected = tc.draw(gs::booleans());
        let has_pii = tc.draw(gs::booleans());
        let pad_len = tc.draw(gs::integers::<usize>().min_value(0).max_value(10_000));
        let text = if has_pii {
            "contact stream.user@example.com for details".to_owned()
        } else {
            "ordinary clean output".to_owned()
        };
        let ts = Some(proto::Timestamp {
            seconds: 1_777_680_000, // 2026-05-02T00:00:00Z
            nanos: 0,
        });
        let call = proto::ToolCall {
            id: "call-prop-1".into(),
            name: "run_command".into(),
            arguments_json: r#"{"command":"echo ok"}"#.into(),
            ..Default::default()
        };
        let step = match variant {
            0 => proto::Step {
                kind: 14,
                status: 3,
                metadata: Some(proto::Metadata {
                    created_at: ts,
                    ..Default::default()
                }),
                body: Some(proto::Body::UserInput(proto::UserInput {
                    query: "synthetic prompt".into(),
                    ..Default::default()
                })),
            },
            1 => proto::Step {
                kind: 15,
                status: 3,
                metadata: Some(proto::Metadata {
                    created_at: ts,
                    ..Default::default()
                }),
                body: Some(proto::Body::PlannerResponse(proto::PlannerResponse {
                    response: text,
                    tool_calls: vec![call],
                    ..Default::default()
                })),
            },
            2 => proto::Step {
                kind: 21,
                status: if exit_code == 0 { 3 } else { 7 },
                metadata: Some(proto::Metadata {
                    created_at: ts,
                    tool_call: Some(call),
                    ..Default::default()
                }),
                body: Some(proto::Body::RunCommand(proto::RunCommand {
                    exit_code: Some(exit_code),
                    user_rejected: rejected,
                    combined_output: Some(proto::CommandOutput {
                        full: text,
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            },
            3 => proto::Step {
                kind: 38,
                status: 3,
                metadata: Some(proto::Metadata {
                    created_at: ts,
                    ..Default::default()
                }),
                body: Some(proto::Body::McpTool(proto::McpTool {
                    tool_call: Some(call),
                    result_string: Some(text),
                    user_rejected: rejected,
                })),
            },
            _ => proto::Step {
                kind: 132,
                status: 3,
                metadata: Some(proto::Metadata {
                    created_at: ts,
                    tool_call: Some(call),
                    ..Default::default()
                }),
                body: Some(proto::Body::Generic(proto::Generic {
                    result: Some(proto::GenericResult { result: text }),
                })),
            },
        };

        let mut wire = Vec::new();
        encode_varint((91 << 3) | 2, &mut wire);
        encode_varint(pad_len as u64, &mut wire);
        wire.extend(std::iter::repeat_n(b'p', pad_len));
        wire.extend_from_slice(&step.encode_to_vec());

        let prost_step = proto::Step::decode(wire.as_slice()).unwrap();
        let decoded = decode_step_stream(wire.as_slice(), true).unwrap();

        let read_str = |range: ByteRange| -> String {
            let bytes = read_range_exact_bytes(wire.as_slice(), range).unwrap();
            String::from_utf8(bytes).unwrap()
        };
        let to_tool = |call: &StreamToolCall| proto::ToolCall {
            id: call.id.clone(),
            name: call.name.clone(),
            arguments_json: read_str(call.arguments_range),
            ..Default::default()
        };
        let to_output = |out: &Option<StreamCommandOutput>| {
            out.as_ref().map(|o| proto::CommandOutput {
                full: read_str(o.full),
                truncated: read_str(o.truncated),
            })
        };
        let materialized = proto::Step {
            kind: decoded.kind,
            status: decoded.status,
            metadata: decoded.metadata.as_ref().map(|m| proto::Metadata {
                created_at: m.created_at.as_ref().map(|ts| proto::Timestamp {
                    seconds: ts.seconds,
                    nanos: ts.nanos,
                }),
                tool_call: m.tool_call.as_ref().map(to_tool),
                generation_id: m.generation_id.clone(),
                modified_tool_call: m.modified_tool_call.as_ref().map(to_tool),
            }),
            body: match &decoded.body {
                StreamBody::None => None,
                StreamBody::UserInput(ui) => Some(proto::Body::UserInput(proto::UserInput {
                    query: read_str(ui.query),
                    user_response: read_str(ui.user_response),
                    items: ui
                        .text_items
                        .iter()
                        .map(|&r| proto::TextItem {
                            body: Some(proto::TextBody::Text(read_str(r))),
                        })
                        .collect(),
                })),
                StreamBody::PlannerResponse(pr) => {
                    Some(proto::Body::PlannerResponse(proto::PlannerResponse {
                        response: read_str(pr.response),
                        modified_response: read_str(pr.modified_response),
                        tool_calls: pr.tool_calls.iter().map(to_tool).collect(),
                        steps: Vec::new(),
                    }))
                }
                StreamBody::RunCommand(cmd) => Some(proto::Body::RunCommand(proto::RunCommand {
                    exit_code: cmd.exit_code,
                    stdout: read_str(cmd.stdout),
                    stderr: read_str(cmd.stderr),
                    stdout_output: to_output(&cmd.stdout_output),
                    stderr_output: to_output(&cmd.stderr_output),
                    combined_output: to_output(&cmd.combined_output),
                    combined_output_snapshot: to_output(&cmd.combined_output_snapshot),
                    user_rejected: cmd.user_rejected,
                    timed_out: cmd.timed_out,
                })),
                StreamBody::McpTool(mcp) => Some(proto::Body::McpTool(proto::McpTool {
                    tool_call: mcp.tool_call.as_ref().map(to_tool),
                    result_string: mcp.result_string.map(read_str),
                    user_rejected: mcp.user_rejected,
                })),
                StreamBody::Generic(generic) => Some(proto::Body::Generic(proto::Generic {
                    result: generic.result.map(|r| proto::GenericResult {
                        result: read_str(r),
                    }),
                })),
            },
        };
        assert_eq!(materialized, prost_step);

        let mut stream_report = crate::report::Report {
            schema_version: 1,
            window_start: "2026-05-01T00:00:00Z".parse().unwrap(),
            window_end_exclusive: "2026-05-31T00:00:00Z".parse().unwrap(),
            claude: Default::default(),
            codex: Default::default(),
            pi: Default::default(),
            omp: Default::default(),
            agy: Default::default(),
            coverage: Default::default(),
            diagnostics: Default::default(),
            projects: Default::default(),
            by_agent: Default::default(),
            facts: Default::default(),
            problems: Vec::new(),
            verification: None,
        };
        let mut stream_state = crate::records::RecordState::default();
        crate::agy::record_stream_step(
            wire.as_slice(),
            decoded,
            &mut stream_state,
            &mut stream_report,
        )
        .unwrap();

        assert_eq!(stream_report.agy.tasks, u64::from(variant == 0));
        assert_eq!(stream_report.agy.tool_calls, u64::from(variant >= 1));
        assert_eq!(
            stream_report.agy.failed_tool_calls,
            u64::from(variant == 2 && !rejected && exit_code != 0)
        );
        assert_eq!(
            stream_report.agy.potential_pii_outputs,
            u64::from(variant >= 1 && has_pii)
        );
        assert_eq!(stream_state.unresolved_calls(), u64::from(variant == 1));
    }
}
