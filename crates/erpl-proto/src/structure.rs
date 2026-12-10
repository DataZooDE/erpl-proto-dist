//! DDIC structure layouts, and decoding structure-valued parameters.
//!
//! See `docs/spec/07-structures.md`.
//!
//! A structure or table parameter arrives as a flat byte image whose layout is
//! the DDIC definition of its type. `RFC_GET_FUNCTION_INTERFACE` names that
//! type but not its fields, so the layout comes from `DDIF_FIELDINFO_GET`.
//!
//! Field offsets come from the dictionary rather than being computed here.
//! ABAP aligns fields — `RFCTEST` places a one-byte `INT1` at offset 12 and the
//! next field at 14 — and reproducing those rules independently would be a
//! second source of truth that could silently disagree.
//!
//! [`StructureMeta::narrow`] is the one exception, and it is forced: a call
//! arriving at a registered server uses the single-byte layout, and DDIC will
//! not describe that one at all — `DDIF_FIELDINFO_GET` returns the Unicode
//! layout whatever `UCLEN` is set to. So those offsets *are* computed here,
//! and the test that guards them compares against bytes an SAP system actually
//! sent rather than against our own description of them.

use crate::client::Connection;
use crate::error::{Error, Result};
use erpl_proto_wire::types::{from_utf16le, RfcType, RfcValue};
use std::sync::Arc;

/// One field of a DDIC structure.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldMeta {
    pub name: String,
    /// Byte offset within the structure image, as the dictionary reports it.
    pub offset: usize,
    /// Field width in bytes.
    pub length_bytes: usize,
    pub ty: RfcType,
    /// DDIC type name, e.g. `CHAR`, `FLTP`, `CURR`, `TTYP`.
    pub data_type: String,
    pub decimals: usize,
    /// The DDIC type this field refers to, for a member that is itself a
    /// structure or a table (spec STR-3). Empty for a plain field.
    pub ref_type: String,
}

impl FieldMeta {
    /// Width in characters, for the fixed-width text types.
    /// Where this field ends, or `None` if the dictionary gave values that
    /// overflow. Metadata arrives over the network, so it is not trusted to be
    /// sane any more than data is.
    pub fn end(&self) -> Option<usize> {
        self.offset.checked_add(self.length_bytes)
    }

    pub fn length_chars(&self) -> usize {
        self.length_bytes / 2
    }
}

/// A DDIC structure's layout.
#[derive(Debug, Clone)]
pub struct StructureMeta {
    pub name: String,
    pub fields: Vec<FieldMeta>,
    /// Total width in bytes, **including trailing alignment padding**: the end
    /// of the last field rounded up to the structure's own alignment.
    ///
    /// So it is not the smallest decodable image -- the server sends the
    /// fields without that padding, and `RFC_FUNINT` arrives two bytes short
    /// of this (spec TBL-1). Use [`StructureMeta::fields_end`] when the
    /// question is "does this image cover the fields".
    pub row_bytes: usize,
}

impl StructureMeta {
    pub fn field(&self, name: &str) -> Option<&FieldMeta> {
        self.fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// Decodes one structure image into typed values.
    ///
    /// A field whose bytes are missing or undecodable is reported rather than
    /// skipped: a structure short by one field is a layout disagreement, and
    /// silently returning the rest would hide it.
    pub fn decode(&self, image: &[u8]) -> Result<Vec<(String, RfcValue)>> {
        Ok(self
            .decode_ref(image)?
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect())
    }

    /// As [`decode`](Self::decode), with the field names borrowed from the
    /// layout: a consumer decoding every row of a table pays for the values
    /// and not for a copy of each name per row.
    pub fn decode_ref(&self, image: &[u8]) -> Result<Vec<(&str, RfcValue)>> {
        let mut out = Vec::with_capacity(self.fields.len());
        for field in &self.fields {
            let end = field.end().ok_or_else(|| Error::UnexpectedRecord {
                during: "structure decode",
                got: format!(
                    "field {} claims offset {} length {}, which overflows",
                    field.name, field.offset, field.length_bytes
                ),
            })?;
            // Spec STR-3: a nested member occupies none of the image, so
            // there are no bytes to decode for it. It is in the layout so a
            // caller can see it, not so it can be read from here.
            if field.length_bytes == 0 {
                continue;
            }
            let bytes = image.get(field.offset..end).ok_or_else(|| {
                Error::UnexpectedRecord {
                    during: "structure decode",
                    got: format!(
                        "field {} needs bytes {}..{} of a {}-byte image",
                        field.name,
                        field.offset,
                        end,
                        image.len()
                    ),
                }
            })?;
            let value = erpl_proto_wire::types::decode_value_scaled(bytes, field.ty, field.decimals as u32)
                .map_err(Error::Value)?;
            out.push((field.name.as_str(), value));
        }
        Ok(out)
    }

    /// Builds a structure image from named values.
    ///
    /// The counterpart to [`StructureMeta::decode`], and what a server needs:
    /// answering a call means *producing* a structure, not reading one. Fields
    /// not supplied are left as ABAP's initial value — blanks for text, zeros
    /// for everything else — because that is what an untouched ABAP structure
    /// contains, and NUL-filling text fields instead makes ABAP show them as
    /// `#`.
    ///
    /// A name that is not in the structure is an error rather than a no-op: it
    /// means the caller is filling a field that will silently not arrive.
    pub fn encode(&self, values: &[(&str, RfcValue)]) -> Result<Vec<u8>> {
        // The layout is built from dictionary values that arrived over the
        // network, and its arithmetic saturates rather than wrapping, so an
        // absurd one yields an absurd `row_bytes`. Allocating that is a denial
        // of service dressed as a structure.
        if self.row_bytes > MAX_ROW_BYTES {
            return Err(Error::UnexpectedRecord {
                during: "structure encode",
                got: format!(
                    "{} claims a {}-byte row, past the {MAX_ROW_BYTES}-byte limit",
                    self.name, self.row_bytes
                ),
            });
        }
        let mut image = vec![0u8; self.row_bytes];
        for field in &self.fields {
            if field.ty.is_fixed_width_text() {
                // A field nobody set goes as ABAP's initial value: blanks for
                // CHAR, but zeros for NUMC, DATE and TIME, which is what SAP's
                // library sends (ABAP echoes RFCDATE `00000000` back from it).
                let fill = if field.ty == RfcType::Char { b' ' } else { b'0' };
                let end = field.end().unwrap_or(usize::MAX).min(image.len());
                for slot in image[field.offset.min(end)..end].chunks_mut(2) {
                    slot[0] = fill;
                    if slot.len() > 1 {
                        slot[1] = 0;
                    }
                }
            }
        }

        for (name, value) in values {
            let field = self.field(name).ok_or_else(|| Error::UnexpectedRecord {
                during: "structure encode",
                got: format!("{} has no field {name}", self.name),
            })?;
            // Spec VAL-6: a structure field carries its own scale, so a
            // packed decimal in one needs no DDIC lookup.
            let width = u32::try_from(field.length_bytes).map_err(|_| Error::UnexpectedRecord {
                during: "structure encode",
                got: format!("field {name} is {} bytes wide", field.length_bytes),
            })?;
            let bytes =
                erpl_proto_wire::types::encode_value_scaled(value, field.ty, width, field.decimals as u32)
                    .map_err(Error::Value)?;
            let end = field.end().ok_or_else(|| Error::UnexpectedRecord {
                during: "structure encode",
                got: format!("field {name} has an offset and length that overflow"),
            })?;
            if end > image.len() {
                return Err(Error::UnexpectedRecord {
                    during: "structure encode",
                    got: format!(
                        "field {name} ends at {end}, past the {}-byte row",
                        image.len()
                    ),
                });
            }
            // A value shorter than the field keeps the padding already there;
            // a longer one is cut, exactly as ABAP cuts an over-long value.
            let take = bytes.len().min(field.length_bytes);
            image[field.offset..field.offset + take].copy_from_slice(&bytes[..take]);
        }
        Ok(image)
    }

    /// The same structure in the **single-byte** layout.
    ///
    /// A call *arriving* at a registered server carries structures and table
    /// rows in the non-Unicode representation: text is one byte per character
    /// where the reply uses two, so an RFCTEST row is 143 bytes inbound and
    /// 264 outbound. DDIC will not describe that layout — `DDIF_FIELDINFO_GET`
    /// returns the Unicode one whatever `UCLEN` is set to — so it is derived:
    /// halve the text widths, keep the numeric ones, and realign.
    ///
    /// Alignment is what makes this more than halving. Each field sits at the
    /// next multiple of its natural alignment (a numeric type's own size, one
    /// for text and raw bytes) and the row is padded to the widest of them.
    /// For RFCTEST that yields 143 bytes of fields in a 144-byte row, which is
    /// exactly what the wire shows.
    pub fn narrow(&self) -> StructureMeta {
        let mut fields = Vec::with_capacity(self.fields.len());
        let mut cursor = 0usize;
        let mut widest = 1usize;

        for field in &self.fields {
            let length_bytes = if field.ty.is_fixed_width_text() {
                field.length_bytes / 2
            } else {
                field.length_bytes
            };
            let align = narrow_alignment(field.ty, length_bytes);
            widest = widest.max(align);
            // Saturating rather than wrapping: absurd dictionary values give a
            // layout that then fails every bounds check, which is a readable
            // failure. Wrapping would give one that silently reads elsewhere.
            cursor = cursor.checked_next_multiple_of(align).unwrap_or(usize::MAX);

            fields.push(FieldMeta {
                name: field.name.clone(),
                offset: cursor,
                length_bytes,
                ty: field.ty,
                data_type: field.data_type.clone(),
                decimals: field.decimals,
                ref_type: field.ref_type.clone(),
            });
            cursor = cursor.saturating_add(length_bytes);
        }

        StructureMeta {
            name: self.name.clone(),
            row_bytes: cursor.checked_next_multiple_of(widest).unwrap_or(usize::MAX),
            fields,
        }
    }

    /// Decodes an image in whichever layout it turns out to be in.
    ///
    /// The two layouts have different widths — 264 bytes against 143 for
    /// RFCTEST — so the image says which it is. That matters because the
    /// layout depends on the *destination's* Unicode flag, which is the
    /// caller's configuration and not something a server chooses.
    pub fn decode_auto(&self, image: &[u8]) -> Result<Vec<(String, RfcValue)>> {
        // A guess, and one with a genuinely ambiguous case: a narrow image can
        // be exactly as long as the Unicode fields when alignment padding
        // makes up the difference -- `CHAR(2)` then `INT4` is eight bytes
        // either way. No length separates them, so a caller that *knows* the
        // direction must not come here: a client reply is always Unicode and
        // should call `decode` (see `convert.rs` and `erpl-proto-nwrfc`, both
        // of which learned this the hard way).
        //
        // Against where the fields end, not against `row_bytes`: that is the
        // *aligned* row size, and the server sends the fields without the
        // trailing alignment padding. `RFC_FUNINT` declares 404 and 402
        // arrives (spec TBL-1) -- two bytes that belong to no field.
        //
        // Comparing with `row_bytes` sent every such row down the narrow path,
        // where each character is one byte instead of two. Every field after
        // the first then reads from half its proper offset, which does not
        // fail: it yields text that is one byte out and looks like an encoding
        // problem rather than a layout one.
        if image.len() >= self.fields_end() {
            self.decode(image)
        } else {
            self.narrow().decode_narrow(image)
        }
    }

    /// Where the last field ends: the smallest image this layout can decode.
    ///
    /// Fields are not necessarily in offset order, so this is a maximum rather
    /// than the last entry's end.
    pub fn fields_end(&self) -> usize {
        self.fields
            .iter()
            .filter_map(|f| f.end())
            .max()
            .unwrap_or(0)
    }

    /// Decodes an image in the single-byte layout, as a server receives it.
    ///
    /// Text is one byte per character here, so it cannot go through the
    /// ordinary decoder: reading it as UTF-16 pairs each character with its
    /// neighbour and yields CJK.
    pub fn decode_narrow(&self, image: &[u8]) -> Result<Vec<(String, RfcValue)>> {
        let mut out = Vec::with_capacity(self.fields.len());
        for field in &self.fields {
            let end = field.end().ok_or_else(|| Error::UnexpectedRecord {
                during: "narrow structure decode",
                got: format!(
                    "field {} claims offset {} length {}, which overflows",
                    field.name, field.offset, field.length_bytes
                ),
            })?;
            let bytes = image.get(field.offset..end).ok_or_else(|| Error::UnexpectedRecord {
                during: "narrow structure decode",
                got: format!(
                    "field {} needs bytes {}..{} of a {}-byte image",
                    field.name,
                    field.offset,
                    end,
                    image.len()
                ),
            })?;
            let value = erpl_proto_wire::types::decode_inbound_value_scaled(bytes, field.ty, field.decimals as u32)
                .map_err(Error::Value)?;
            out.push((field.name.clone(), value));
        }
        Ok(out)
    }

    /// Decodes rows in the single-byte layout.
    pub fn decode_narrow_rows(
        &self,
        image: &[u8],
        row_bytes: usize,
    ) -> Result<Vec<Vec<(String, RfcValue)>>> {
        if row_bytes == 0 {
            return Err(Error::UnexpectedRecord {
                during: "narrow table decode",
                got: format!("{} was sent with a row width of zero", self.name),
            });
        }
        if image.len() % row_bytes != 0 {
            return Err(Error::UnexpectedRecord {
                during: "narrow table decode",
                got: format!(
                    "{} bytes do not divide into {row_bytes}-byte rows, so the last row is short",
                    image.len()
                ),
            });
        }
        image.chunks(row_bytes).map(|row| self.decode_narrow(row)).collect()
    }

    /// Decodes a table of these structures.
    pub fn decode_rows(&self, image: &[u8]) -> Result<Vec<Vec<(String, RfcValue)>>> {
        if self.row_bytes == 0 {
            return Ok(Vec::new());
        }
        // A trailing partial row is reported rather than dropped: it means the
        // image and the layout disagree, and returning the rows before it
        // presents a truncated table as a complete one.
        if image.len() % self.row_bytes != 0 {
            return Err(Error::UnexpectedRecord {
                during: "table decode",
                got: format!(
                    "{} bytes do not divide into {}-byte rows",
                    image.len(),
                    self.row_bytes
                ),
            });
        }
        image.chunks(self.row_bytes).map(|row| self.decode(row)).collect()
    }
}

/// Alignment of a field in the single-byte layout.
///
/// Numeric types align to their own width; text and raw bytes to one. An
/// eight-byte float is what pushes RFCTEST's row from 143 to 144.
/// Alignment of a field in the Unicode layout (spec STR-7).
///
/// DDIC reports an *unaligned* offset — `DFIES` puts an 8-byte string
/// reference straight after a 40-byte character field, at 92 — while the image
/// on the wire aligns it to 96. Offsets are therefore computed rather than
/// taken from the dictionary.
fn unicode_alignment(ty: RfcType, data_type: &str) -> usize {
    match ty {
        RfcType::Int1 | RfcType::Byte => 1,
        RfcType::Int2 => 2,
        RfcType::Int4 => 4,
        RfcType::Int8 | RfcType::Float | RfcType::DecFloat16 | RfcType::Utclong => 8,
        // A DECFLOAT34 is sixteen bytes and aligns to sixteen -- the only
        // field that asks for more than eight. Aligned to eight it sits eight
        // bytes early and decodes as a different number, not as a failure.
        RfcType::DecFloat34 => 16,
        // A STRING, XSTRING or nested table is a reference, and references are
        // eight-byte aligned.
        RfcType::String | RfcType::XString | RfcType::Table => 8,
        // An embedded structure aligns to whatever its widest member needs,
        // which is not known here; eight is the widest an ABAP field can ask
        // for, so it can only over-align, never under-align.
        _ if data_type == "STRU" => 8,
        _ if ty.is_fixed_width_text() => 2,
        _ => 1,
    }
}

/// Places fields at their aligned offsets and sizes the structure (spec STR-7).
fn unicode_layout(fields: Vec<FieldMeta>) -> (Vec<FieldMeta>, usize) {
    let mut cursor = 0usize;
    let mut widest = 1usize;
    let mut placed = Vec::with_capacity(fields.len());
    for field in fields {
        let align = unicode_alignment(field.ty, &field.data_type);
        widest = widest.max(align);
        cursor = cursor.checked_next_multiple_of(align).unwrap_or(usize::MAX);
        let length_bytes = field.length_bytes;
        placed.push(FieldMeta {
            offset: cursor,
            ..field
        });
        cursor = cursor.saturating_add(length_bytes);
    }
    let row_bytes = cursor.checked_next_multiple_of(widest).unwrap_or(usize::MAX);
    (placed, row_bytes)
}

fn narrow_alignment(ty: RfcType, length_bytes: usize) -> usize {
    match ty {
        RfcType::Int2 => 2,
        RfcType::Int4 => 4,
        RfcType::Int8 | RfcType::Float | RfcType::Utclong => 8,
        RfcType::Int1 | RfcType::Byte => 1,
        // Packed fields are byte-aligned in both layouts: SAP's library puts an
        // 8-byte BCD (QUAN 14,3) at an odd offset (measured, ZERPL_TYPES_BV).
        RfcType::Bcd => 1,
        _ if ty.is_fixed_width_text() => 1,
        // Anything else keeps its own width when that is a power of two, which
        // is what alignment means for the packed and decimal types.
        _ if length_bytes.is_power_of_two() && length_bytes <= 8 => length_bytes,
        _ => 1,
    }
}

/// A table type's row: a named DDIC type, or a built-in (spec STR-9).
#[derive(Debug, Clone)]
pub(crate) enum RowType {
    Named { name: String, kind: String },
    Builtin { data_type: String, leng: usize, decimals: usize },
}

/// The single unnamed field of a table whose rows are a built-in type.
///
/// `LENG` is zero for the fixed-width numerics, so their widths come from the
/// type rather than from the dictionary.
fn builtin_field(data_type: &str, leng: usize, decimals: usize) -> FieldMeta {
    let (ty, length_bytes) = match data_type {
        "INT1" => (RfcType::Int1, 1),
        "INT2" => (RfcType::Int2, 2),
        "INT4" => (RfcType::Int4, 4),
        "INT8" => (RfcType::Int8, 8),
        "FLTP" => (RfcType::Float, 8),
        "UTCL" | "UTCLONG" => (RfcType::Utclong, 8),
        "DATS" => (RfcType::Date, 16),
        "TIMS" => (RfcType::Time, 12),
        "STRG" => (RfcType::String, 8),
        "RSTR" | "RAWSTRING" => (RfcType::XString, 8),
        "RAW" | "LRAW" => (RfcType::Byte, leng.max(1)),
        "DEC" | "CURR" | "QUAN" => (RfcType::Bcd, leng / 2 + 1),
        // Everything else is fixed-width text, two bytes per character.
        _ => (RfcType::Char, leng.max(1) * 2),
    };
    FieldMeta {
        name: String::new(),
        offset: 0,
        length_bytes,
        ty,
        data_type: data_type.to_string(),
        decimals,
        ref_type: String::new(),
    }
}


/// Largest structure this library will build an image for.
///
/// ABAP's own limit on a structure is far below this; the point is only to turn
/// nonsense metadata into an error instead of an allocation.
pub(crate) const MAX_ROW_BYTES: usize = 64 * 1024 * 1024;

// -- DFIES row layout (spec STR-1) -----------------------------------------

const TABNAME: (usize, usize) = (0, 30);
const FIELDNAME: (usize, usize) = (30, 60);
const POSITION: (usize, usize) = (61, 65);
const OFFSET: (usize, usize) = (65, 71);
// The numeric block starts at character 161, after TABNAME, FIELDNAME, LANGU,
// POSITION, OFFSET, DOMNAME, ROLLNAME and a run of blank-padded name fields.
// Locating it by eye is easy to get wrong: a first attempt read the offsets
// from a trimmed dump and landed 30 characters early, which decoded every
// field as a zero-length unknown type without failing.
const ROLLNAME: (usize, usize) = (101, 131);
const LENG: (usize, usize) = (161, 167);
const INTLEN: (usize, usize) = (167, 173);
const OUTPUTLEN: (usize, usize) = (173, 179);
const DECIMALS: (usize, usize) = (179, 185);
const DATATYPE: (usize, usize) = (185, 189);
const INTTYPE: (usize, usize) = (189, 190);
/// Smallest row we can interpret: through the internal type.
const MIN_DFIES_CHARS: usize = 190;

/// Decodes one `DFIES` row.
/// Reads a line type's fields out of a `LINES_DESCR` section (spec DEEP-5).
///
/// The shape is `LINES_DESCR / item / FIELDS / item`, each innermost element a
/// DFIES row with its columns as named children — which is the same
/// information `decode_dfies_row` reads out of a flat row, only named rather
/// than at fixed offsets.
fn fields_from_lines_descr(tree: &[erpl_proto_wire::deep::DeepElement]) -> Vec<(u32, FieldMeta)> {
    let Some(section) = tree.iter().find(|e| e.name == "LINES_DESCR") else {
        return Vec::new();
    };
    // The first structured line type described. A table of a table would nest
    // further, and taking the first is what makes that visible as a wrong
    // layout rather than a silent mixture of two.
    let Some(line) = section
        .children
        .iter()
        .find(|item| item.child("FIELDS").is_some())
    else {
        return Vec::new();
    };
    let Some(list) = line.child("FIELDS") else {
        return Vec::new();
    };

    let mut fields = Vec::new();
    for row in &list.children {
        let text = |name: &str| row.child_text(name).unwrap_or("").trim().to_string();
        let name = text("FIELDNAME");
        // DDIC represents structure includes as pseudo-fields named `.INCLUDE`.
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        let length_bytes: usize = text("INTLEN").parse().unwrap_or(0);
        let data_type = text("DATATYPE");
        // Spec STR-3, as in the flat decoder above.
        let nested = data_type == "TTYP";
        if length_bytes == 0 && !nested {
            continue;
        }
        fields.push((
            text("POSITION").parse().unwrap_or(0),
            FieldMeta {
                name,
                offset: text("OFFSET").parse().unwrap_or(0),
                length_bytes,
                ty: if nested {
                    RfcType::Table
                } else {
                    RfcType::from_code(text("INTTYPE").chars().next().unwrap_or(' '))
                },
                data_type,
                decimals: text("DECIMALS").parse().unwrap_or(0),
                ref_type: text("ROLLNAME"),
            },
        ));
    }
    fields
}

/// Drops the leaves of an embedded component (spec STR-6).
///
/// A structure embedded in another is reported *twice*: once as a component
/// with `DATATYPE = STRU` covering a byte range, and again as its individual
/// leaves flattened into the same list at offsets inside that range. Kept
/// both ways, a structure that embeds the same component twice ends up with
/// two `TYPE` fields and two `DIRECTION`s, and a consumer refuses to build a
/// row from a layout whose field names repeat.
///
/// The component is the one to keep: it names the member as the caller knows
/// it, and its own type describes the leaves.
fn without_component_leaves(fields: Vec<FieldMeta>) -> Vec<FieldMeta> {
    // Checked: these come from the dictionary, over the network, so an absurd
    // pair must not wrap into a range that swallows real fields.
    let components: Vec<(usize, usize)> = fields
        .iter()
        .filter(|field| field.data_type == "STRU" && field.length_bytes > 0)
        .filter_map(|field| field.end().map(|end| (field.offset, end)))
        .collect();
    if components.is_empty() {
        return fields;
    }
    // A component nested inside another is dropped along with the leaves:
    // it belongs to the inner structure's own layout, and keeping it puts the
    // same member name at the outer level twice over when a structure embeds
    // two components that share a member.
    fields
        .into_iter()
        .filter(|field| {
            // A field whose extent overflows is kept: it is already broken,
            // and dropping it here would hide that behind a short layout.
            let Some(end) = field.end() else { return true };
            !components.iter().any(|(start, stop)| {
                let contains = field.offset >= *start && end <= *stop;
                let is_self = field.offset == *start && end == *stop;
                contains && !is_self
            })
        })
        .collect()
}

/// The type a DFIES row belongs to (spec STR-5).
///
/// With `ALL_TYPES`, the reply describes the nested types as well as the one
/// asked about, and their fields carry names that repeat — two `ATTRIBUTE_ID`s
/// and two `TYPE`s in one BICS structure. Keeping them all produces a layout
/// with duplicate field names, which a consumer refuses to build a row from.
/// Decodes a DFIES row to its UTF-16 characters, or `None` when the row is
/// shorter than a DFIES row can be. The DFIES field readers share this prologue
/// so the width guard and the code-unit decode live in one place.
fn dfies_chars(row: &[u8]) -> Option<Vec<char>> {
    let chars: Vec<char> = row
        .chunks_exact(2)
        .map(|c| char::from_u32(u16::from_le_bytes([c[0], c[1]]) as u32).unwrap_or('\u{fffd}'))
        .collect();
    (chars.len() >= MIN_DFIES_CHARS).then_some(chars)
}

fn dfies_row_owner(row: &[u8]) -> Option<String> {
    let chars = dfies_chars(row)?;
    Some(
        chars[TABNAME.0..TABNAME.1]
            .iter()
            .collect::<String>()
            .trim()
            .to_string(),
    )
}

/// Reads just `DECIMALS` out of a DFIES row.
///
/// Separate from [`decode_dfies_row`], which requires a `FIELDNAME`: a data
/// element's own row has none, so that decoder rejects it.
pub fn decode_dfies_scale(row: &[u8]) -> Option<u32> {
    let chars = dfies_chars(row)?;
    chars[DECIMALS.0..DECIMALS.1]
        .iter()
        .collect::<String>()
        .trim()
        .parse()
        .ok()
}

pub fn decode_dfies_row(row: &[u8]) -> Option<(u32, FieldMeta)> {
    decode_dfies_row_inner(row, true)
}

/// As [`decode_dfies_row`], accepting a row with no `FIELDNAME`.
///
/// A data element's own row has none — it is the element, not a field of
/// something — and that is exactly the row a table of scalars is described
/// from (spec STR-8).
fn decode_dfies_row_unnamed(row: &[u8]) -> Option<(u32, FieldMeta)> {
    decode_dfies_row_inner(row, false)
}

fn decode_dfies_row_inner(row: &[u8], require_name: bool) -> Option<(u32, FieldMeta)> {
    let chars = dfies_chars(row)?;
    let seg = |range: (usize, usize)| -> String {
        chars[range.0..range.1].iter().collect::<String>().trim().to_string()
    };

    let name = seg(FIELDNAME);
    // DDIC represents structure includes as pseudo-fields named `.INCLUDE`.
    if (require_name && name.is_empty()) || name.starts_with('.') {
        return None;
    }

    let inttype = seg(INTTYPE).chars().next().unwrap_or(' ');
    let length_bytes: usize = seg(INTLEN).parse().unwrap_or(0);
    let data_type = seg(DATATYPE);
    // Spec STR-3: a nested table is a member of the structure that occupies no
    // bytes of its image -- `TTYP` with INTLEN 0. Dropping it as zero-width
    // loses it from the layout entirely, and a caller looking for it is told
    // the field does not exist. Every other zero-width field really does carry
    // nothing and is still dropped, since including it would produce an empty
    // value of an unknown type on every decode.
    let nested = data_type == "TTYP";
    if length_bytes == 0 && !nested {
        return None;
    }
    let _ = (seg(LENG), seg(OUTPUTLEN));
    Some((
        seg(POSITION).parse().unwrap_or(0),
        FieldMeta {
            name,
            offset: seg(OFFSET).parse().unwrap_or(0),
            // INTLEN is the internal (Unicode) width; LENG is the DDIC length
            // in characters, which is not the same for text.
            length_bytes,
            ty: if nested {
                RfcType::Table
            } else {
                RfcType::from_code(inttype)
            },
            data_type,
            decimals: seg(DECIMALS).parse().unwrap_or(0),
            ref_type: seg(ROLLNAME),
        },
    ))
}

impl Connection {
    /// Fetches a DDIC structure's layout, using the per-connection cache.
    pub fn describe_structure(&mut self, name: &str) -> Result<Arc<StructureMeta>> {
        let key = name.to_ascii_uppercase();
        if let Some(cached) = self.meta.get_structure(&key) {
            return Ok(cached);
        }

        let result = self.lookup(|c| {
            c.invoke("DDIF_FIELDINFO_GET", &[("TABNAME", key.as_str()), ("ALL_TYPES", "X")])
        })?;

        // Spec DEEP-5: when the reply names a *line* type, that is what the
        // caller asked about -- a table type has no fields of its own. Ask
        // about the line type by name rather than reading the field list here:
        // the list in the section is flat, so a member that is itself a table
        // is missing from it, and `DFIES_TAB` for a table type carries that
        // same flattened list. Either way the layout comes out short by
        // exactly the nested members, and a caller is told the field does not
        // exist.
        // `DDOBJTYPE` says what kind of object was asked about. Keying on the
        // presence of a LINES_DESCR section instead is wrong: the section
        // appears for *any* type holding a nested table, describing that
        // member's line type, and following it replaces a structure's own
        // layout with its member's.
        let ddobjtype = result
            .values
            .iter()
            .find(|(name, _)| name == "DDOBJTYPE")
            .and_then(|(_, value)| value.as_str().map(|text| text.trim().to_string()))
            .unwrap_or_default();
        // Spec STR-4: a table type's row type comes from `DD40L`, not from the
        // reply. `DFIES_TAB` for a table type carries the row's *flat* fields,
        // so a member that is itself a table is missing from it, and the
        // `LINES_DESCR` section lists the row type together with every type
        // nested inside it -- eleven entries for one BICS table type -- with
        // nothing marking which is the row. `DD40L` says so outright.
        if ddobjtype.eq_ignore_ascii_case("TTYP") {
            if let Some(row) = self.row_type_of(&key)? {
                let (row_type, row_kind) = match row {
                    RowType::Named { name, kind } => (name, kind),
                    // A built-in row is one unnamed field, like a data
                    // element's (spec STR-8) but described from DD40L.
                    RowType::Builtin {
                        data_type,
                        leng,
                        decimals,
                    } => {
                        let field = builtin_field(&data_type, leng, decimals);
                        let (fields, row_bytes) = unicode_layout(vec![field]);
                        let meta = Arc::new(StructureMeta {
                            name: key.clone(),
                            fields,
                            row_bytes,
                        });
                        self.meta.put_structure(key, meta.clone());
                        return Ok(meta);
                    }
                };
                // Spec STR-8: a table of a scalar has a single unnamed field,
                // which is how a caller tells it apart from a table of a
                // structure -- and it still needs a layout, or the member
                // cannot be described at all.
                if !row_kind.eq_ignore_ascii_case("S") {
                    if let Ok(field) = self.describe_element_field(&row_type) {
                        let (fields, row_bytes) = unicode_layout(vec![field]);
                        let meta = Arc::new(StructureMeta {
                            name: key.clone(),
                            fields,
                            row_bytes,
                        });
                        self.meta.put_structure(key, meta.clone());
                        return Ok(meta);
                    }
                }
                if !row_type.eq_ignore_ascii_case(&key) {
                    if let Ok(row) = self.describe_structure(&row_type) {
                        let meta = Arc::new(StructureMeta {
                            name: key.clone(),
                            fields: row.fields.clone(),
                            row_bytes: row.row_bytes,
                        });
                        self.meta.put_structure(key, meta.clone());
                        return Ok(meta);
                    }
                }
            }
        }

        let rows: Vec<Vec<u8>> = match result.table("DFIES_TAB") {
            Some(table) => table.rows()?.to_vec(),
            None => Vec::new(),
        };
        // Spec STR-5: keep only the rows belonging to the type asked about.
        let own: Vec<&Vec<u8>> = rows
            .iter()
            .filter(|row| {
                dfies_row_owner(row).is_some_and(|owner| owner.eq_ignore_ascii_case(&key))
            })
            .collect();
        let mut fields: Vec<(u32, FieldMeta)> = if own.is_empty() {
            rows.iter().filter_map(|row| decode_dfies_row(row)).collect()
        } else {
            own.into_iter()
                .filter_map(|row| decode_dfies_row(row))
                .collect()
        };

        // A line type that could not be described on its own: the section's
        // own field list is the fallback.
        if fields.is_empty() {
            fields = fields_from_lines_descr(&result.deep_tree);
        }

        if fields.is_empty() {
            return Err(Error::UnexpectedRecord {
                during: "describe_structure",
                got: format!("{key} has no readable fields; is it a DDIC type?"),
            });
        }
        // DFIES is returned in dictionary order already, but POSITION is
        // authoritative and sorting by it costs nothing.
        fields.sort_by_key(|(position, _)| *position);
        let mut fields: Vec<FieldMeta> = fields.into_iter().map(|(_, f)| f).collect();

        // Spec STR-11: components must advance. The dictionary lists two at
        // the same offset -- `SELECTION_STATE_NON_CART` and `TUPLES` both at
        // 848 of `BICS_PROV_STATE` -- and a component that does not move past
        // its predecessor is an alternative view of the same bytes, not a
        // further field. Keeping both adds a field the reference does not
        // report and pushes everything after it eight bytes along.
        let mut furthest: Option<usize> = None;
        fields.retain(|field| match furthest {
            Some(previous) if field.offset <= previous => false,
            _ => {
                furthest = Some(field.offset);
                true
            }
        });

        let fields = without_component_leaves(fields);

        // Spec STR-10: an embedded structure occupies at least what the
        // dictionary says and at least what its own fields need. The two
        // disagree in both directions -- DDIC reports 128 for a component
        // whose fields reach 130, and 336 for one whose fields reach 332 --
        // and taking the smaller shifts every field after it.
        let mut fields = fields;
        for index in 0..fields.len() {
            if fields[index].data_type != "STRU" || fields[index].ref_type.is_empty() {
                continue;
            }
            let ref_type = fields[index].ref_type.clone();
            // Guarded against a type that reaches itself: the cache is written
            // only on the way out, so a cycle would otherwise recurse for ever.
            if self.describing.iter().any(|n| n == &ref_type) {
                continue;
            }
            self.describing.push(ref_type.clone());
            let inner = self.describe_structure(&ref_type);
            self.describing.pop();
            if let Ok(inner) = inner {
                if let Some(extent) = inner.fields.iter().filter_map(|f| f.end()).max() {
                    fields[index].length_bytes = fields[index].length_bytes.max(extent);
                }
            }
        }

        // Spec STR-7: the dictionary's offsets are unaligned, so they are
        // recomputed rather than trusted.
        let (fields, row_bytes) = unicode_layout(fields);

        let meta = Arc::new(StructureMeta {
            name: key.clone(),
            fields,
            row_bytes,
        });
        self.meta.put_structure(key, meta.clone());
        Ok(meta)
    }

    /// One field describing a DDIC data element, for a table whose rows are a
    /// scalar rather than a structure (spec STR-8).
    ///
    /// The field has no name: that is how a caller tells a table of a scalar
    /// from a table of a structure, and it is what the reference library
    /// reports.
    fn describe_element_field(&mut self, element: &str) -> Result<FieldMeta> {
        let result = self.lookup(|c| {
            c.invoke("DDIF_FIELDINFO_GET", &[("TABNAME", element), ("ALL_TYPES", "X")])
        })?;
        let row = result
            .values
            .iter()
            .find(|(name, _)| name == "DFIES_WA")
            .and_then(|(_, value)| match value {
                RfcValue::Bytes(bytes) => Some(bytes.clone()),
                RfcValue::Undecoded { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .ok_or_else(|| Error::UnexpectedRecord {
                during: "describe_element_field",
                got: format!("{element} returned no DFIES_WA"),
            })?;
        let (_, mut field) = decode_dfies_row_unnamed(&row).ok_or_else(|| Error::UnexpectedRecord {
            during: "describe_element_field",
            got: format!("{element} is not a readable data element"),
        })?;
        field.name = String::new();
        field.offset = 0;
        Ok(field)
    }

    /// The row type of a DDIC table type, from `DD40L` (spec STR-4).
    ///
    /// Cached like a layout: it cannot change within a session, and the lookup
    /// would otherwise repeat for every table parameter of every function.
    fn row_type_of(&mut self, table_type: &str) -> Result<Option<RowType>> {
        if let Some(cached) = self.meta.get_row_type(table_type) {
            return Ok(cached);
        }
        let rows = self.read_table(
            "DD40L",
            &crate::table::ReadTableOptions {
                fields: vec![
                    "ROWTYPE".into(),
                    "ROWKIND".into(),
                    "DATATYPE".into(),
                    "LENG".into(),
                    "DECIMALS".into(),
                ],
                delimiter: '|',
                where_clauses: vec![format!("TYPENAME = '{table_type}'")],
                ..Default::default()
            },
        )?;
        let row_type = rows.first().and_then(|row| {
            let text = row.text();
            let mut parts = text.split('|');
            let name = parts.next().unwrap_or("").trim().to_string();
            let kind = parts.next().unwrap_or("").trim().to_string();
            let data_type = parts.next().unwrap_or("").trim().to_string();
            let leng: usize = parts.next().unwrap_or("").trim().parse().unwrap_or(0);
            let decimals: usize = parts.next().unwrap_or("").trim().parse().unwrap_or(0);
            if !name.is_empty() {
                return Some(RowType::Named { name, kind });
            }
            // Spec STR-9: a table of a *built-in* type names no row type at
            // all; DD40L carries the type itself instead.
            (!data_type.is_empty()).then_some(RowType::Builtin {
                data_type,
                leng,
                decimals,
            })
        });
        self.meta
            .put_row_type(table_type.to_string(), row_type.clone());
        Ok(row_type)
    }

    /// The decimal scale a DDIC data element declares (spec VAL-6).
    ///
    /// A packed decimal cannot be encoded without it, and a bare parameter's
    /// interface row does not carry it — only the element it refers to does.
    /// `DDIF_FIELDINFO_GET` answers for an element as well as a structure: the
    /// element's own DFIES row comes back in `DFIES_WA` rather than as a row
    /// of `DFIES_TAB`.
    pub fn describe_element_scale(&mut self, name: &str) -> Result<u32> {
        let key = name.to_ascii_uppercase();
        if let Some(cached) = self.meta.get_element_scale(&key) {
            return Ok(cached);
        }
        let result = match self.lookup(|c| {
            c.invoke("DDIF_FIELDINFO_GET", &[("TABNAME", key.as_str()), ("ALL_TYPES", "X")])
        }) {
            Ok(result) => result,
            // An element the dictionary does not know has no scale to report:
            // that is a legitimate 0, cached as such, not a failure. Only a
            // transport-level error -- a connection dropped mid-describe --
            // propagates, so a degraded lookup fails the call instead of
            // silently publishing scale 0 (L-3, VAL-6 digit loss).
            Err(Error::AbapException { .. }) => {
                self.meta.put_element_scale(key, 0);
                return Ok(0);
            }
            Err(e) => return Err(e),
        };
        let scale = result
            .values
            .iter()
            .find(|(name, _)| name == "DFIES_WA")
            .and_then(|(_, value)| match value {
                RfcValue::Bytes(bytes) => Some(bytes.clone()),
                RfcValue::Undecoded { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .and_then(|row| decode_dfies_scale(&row))
            .unwrap_or(0);
        self.meta.put_element_scale(key, scale);
        Ok(scale)
    }

    /// Decodes a structure-valued export using its declared DDIC type.
    pub fn decode_structure_value(
        &mut self,
        ddic_type: &str,
        value: &RfcValue,
    ) -> Result<Vec<(String, RfcValue)>> {
        let meta = self.describe_structure(ddic_type)?;
        match value {
            RfcValue::Bytes(bytes) => meta.decode(bytes),
            // A structure that arrived as text was decoded before its type was
            // known; re-encoding it would be lossy, so this is refused.
            other => Err(Error::UnexpectedRecord {
                during: "decode_structure_value",
                got: format!("expected a structure image, got {other:?}"),
            }),
        }
    }
}

/// Renders a decoded field for display, trimming ABAP's fixed-width padding.
pub fn render_field(value: &RfcValue) -> String {
    match value {
        RfcValue::Text(t) => t.trim_end().to_string(),
        RfcValue::Int(i) => i.to_string(),
        RfcValue::Float(x) => x.to_string(),
        RfcValue::Bytes(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
        // Says what it is rather than presenting the bytes as if they had been
        // read: hex of a packed decimal looks exactly like a number.
        RfcValue::Undecoded { ty, bytes } => format!("<undecoded {ty}, {} bytes>", bytes.len()),
    }
}

/// Decodes a fixed-width text image, for callers holding raw structure bytes.
pub fn text_at(image: &[u8], offset: usize, length_bytes: usize) -> Option<String> {
    // Checked: the caller's offsets come from the dictionary, and `get` only
    // guards the range it is handed -- computing that range can overflow first.
    let end = offset.checked_add(length_bytes)?;
    let bytes = image.get(offset..end)?;
    Some(from_utf16le(bytes).trim_end().to_string())
}

#[cfg(test)]
mod decode_auto_tests {
    use super::*;

    fn char_field(name: &str, offset: usize, length_bytes: usize) -> FieldMeta {
        FieldMeta {
            name: name.to_string(),
            offset,
            length_bytes,
            ty: RfcType::Char,
            data_type: "CHAR".to_string(),
            decimals: 0,
            ref_type: String::new(),
        }
    }

    /// A row whose fields end before its aligned width, which is the shape
    /// `RFC_FUNINT` has: 402 bytes of fields in a 404-byte row (spec TBL-1).
    fn padded_layout() -> StructureMeta {
        StructureMeta {
            name: "PADDED".to_string(),
            fields: vec![char_field("A", 0, 2), char_field("B", 2, 14)],
            // Four bytes past where the fields end, as alignment padding.
            row_bytes: 20,
        }
    }

    /// The bug this guards: comparing the image against the *padded* width
    /// sent every such row down the single-byte path, where each character is
    /// one byte instead of two. Every field after the first then read from
    /// half its proper offset — which does not fail, it returns text one byte
    /// out that reads like an encoding problem rather than a layout one.
    #[test]
    fn a_row_shorter_than_its_padding_still_decodes_as_unicode() {
        let meta = padded_layout();
        assert_eq!(meta.fields_end(), 16);
        let mut image = erpl_proto_wire::types::utf16le("E");
        image.extend_from_slice(&erpl_proto_wire::types::utf16le("ET_DATA"));
        assert_eq!(image.len(), 16, "exactly the fields, no padding");
        assert!(image.len() < meta.row_bytes);

        let fields = meta.decode_auto(&image).expect("decodes");
        assert_eq!(fields[0].1, RfcValue::Text("E".into()));
        assert_eq!(fields[1].1, RfcValue::Text("ET_DATA".into()));
    }

    /// The narrow layout is still chosen for an image that genuinely is one
    /// byte per character — half the width, not two bytes short of it.
    #[test]
    fn a_single_byte_row_still_decodes_as_narrow() {
        let meta = padded_layout();
        let image = b"EET_DATA".to_vec(); // 1 + 4 characters, one byte each
        assert!(image.len() < meta.fields_end());
        let fields = meta.decode_auto(&image).expect("decodes");
        assert_eq!(fields[0].1, RfcValue::Text("E".into()));
    }
}

#[cfg(test)]
mod encode_initial_tests {
    use super::*;

    fn field(name: &str, offset: usize, length_bytes: usize, ty: RfcType, data_type: &str) -> FieldMeta {
        FieldMeta {
            name: name.to_string(),
            offset,
            length_bytes,
            ty,
            data_type: data_type.to_string(),
            decimals: 0,
            ref_type: String::new(),
        }
    }

    /// A field the caller leaves out goes as ABAP's initial value, which for
    /// DATE, TIME and NUMC is zeros, not blanks. Measured: SAP's library sends
    /// `STFC_STRUCTURE` an IMPORTSTRUCT with only RFCINT4 set, and ABAP echoes
    /// RFCDATE `00000000` and RFCTIME `000000`; blanks came back from ours.
    #[test]
    fn omitted_date_time_and_numc_fields_are_zeros() {
        let meta = StructureMeta {
            name: "S".to_string(),
            fields: vec![
                field("C", 0, 4, RfcType::Char, "CHAR"),
                field("D", 4, 16, RfcType::Date, "DATS"),
                field("T", 20, 12, RfcType::Time, "TIMS"),
                field("N", 32, 6, RfcType::Numc, "NUMC"),
            ],
            row_bytes: 38,
        };
        let image = meta.encode(&[]).expect("encodes");
        let text = |range: std::ops::Range<usize>| {
            let units: Vec<u16> = image[range].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        };
        assert_eq!(text(0..4), "  ");
        assert_eq!(text(4..20), "00000000");
        assert_eq!(text(20..32), "000000");
        assert_eq!(text(32..38), "000");
    }
}

#[cfg(test)]
mod narrow_matches_sap_tests {
    use super::*;

    /// The narrow layout SAP's library reports for erpl's boundary-value
    /// fixture ZERPL_TYPES_BV (erpl issue #255's audit), measured with
    /// `oracle/nwrfc_types_bv.cpp`: every field's offset, and the row width.
    ///
    /// The shim used to report `nucOffset = ucOffset / 2`, which is right only
    /// while every field before it is text; packed, integer, float and raw
    /// fields keep their width in both layouts, so every offset after the
    /// first of them was wrong. And packed fields are unaligned (byte
    /// alignment) in both layouts: aligning an 8-byte BCD to 8 moved Q14_3
    /// from 117 to 120.
    #[test]
    fn the_narrow_layout_is_the_one_sap_reports() {
        let sap: &[(&str, RfcType, usize, usize, usize, usize)] = &[
        // (name, type, ucLength, ucOffset, nucLength, nucOffset) as SAP's library reports them
        ("CLIENT", RfcType::Char, 6, 0, 3, 0),
        ("ROW_ID", RfcType::Char, 16, 6, 8, 3),
        ("P1_0", RfcType::Bcd, 1, 22, 1, 11),
        ("P2_0", RfcType::Bcd, 2, 23, 2, 12),
        ("P2_1", RfcType::Bcd, 2, 25, 2, 14),
        ("P2_2", RfcType::Bcd, 2, 27, 2, 16),
        ("P3_1", RfcType::Bcd, 2, 29, 2, 18),
        ("P4_1", RfcType::Bcd, 3, 31, 3, 20),
        ("P4_2", RfcType::Bcd, 3, 34, 3, 23),
        ("P5_5", RfcType::Bcd, 3, 37, 3, 26),
        ("P16_2", RfcType::Bcd, 9, 40, 9, 29),
        ("P30_14", RfcType::Bcd, 16, 49, 16, 38),
        ("P31_14", RfcType::Bcd, 16, 65, 16, 54),
        ("P31_0", RfcType::Bcd, 16, 81, 16, 70),
        ("WAERS", RfcType::Char, 10, 98, 5, 86),
        ("C13_2", RfcType::Bcd, 7, 108, 7, 91),
        ("C16_2", RfcType::Bcd, 9, 115, 9, 98),
        ("MEINS", RfcType::Char, 6, 124, 3, 107),
        ("Q13_3", RfcType::Bcd, 7, 130, 7, 110),
        ("Q14_3", RfcType::Bcd, 8, 137, 8, 117),
        ("N10", RfcType::Numc, 20, 146, 10, 125),
        ("CH10", RfcType::Char, 20, 166, 10, 135),
        ("I1", RfcType::Int1, 1, 186, 1, 145),
        ("I2", RfcType::Int2, 2, 188, 2, 146),
        ("I4", RfcType::Int4, 4, 192, 4, 148),
        ("I8", RfcType::Int8, 8, 200, 8, 152),
        ("FL", RfcType::Float, 8, 208, 8, 160),
        ("DF16", RfcType::DecFloat16, 8, 216, 8, 168),
        ("DF34", RfcType::DecFloat34, 16, 224, 16, 176),
        ("DT", RfcType::Date, 16, 240, 8, 192),
        ("TM", RfcType::Time, 12, 256, 6, 200),
        ("RW", RfcType::Byte, 16, 268, 16, 206),
        ("AC", RfcType::Numc, 12, 284, 6, 222),
        ("PR", RfcType::Int2, 2, 296, 2, 228),
        ("LG", RfcType::Char, 2, 298, 1, 230),
        ("UT", RfcType::Utclong, 8, 304, 8, 232),
        ];
        let unicode = StructureMeta {
            name: "ZERPL_TYPES_BV".to_string(),
            fields: sap
                .iter()
                .map(|&(name, ty, uc_len, uc_off, _, _)| FieldMeta {
                    name: name.to_string(),
                    offset: uc_off,
                    length_bytes: uc_len,
                    ty,
                    data_type: String::new(),
                    decimals: 0,
                    ref_type: String::new(),
                })
                .collect(),
            row_bytes: 320,
        };
        let narrow = unicode.narrow();
        for (field, &(name, _, _, _, nuc_len, nuc_off)) in narrow.fields.iter().zip(sap) {
            assert_eq!((field.offset, field.length_bytes), (nuc_off, nuc_len), "{name}");
        }
        assert_eq!(narrow.row_bytes, 240, "row width");
    }
}
