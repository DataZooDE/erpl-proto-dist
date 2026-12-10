//! Mapping a call onto a basXML document, and back (spec 17-basxml.md).
//!
//! The wire crate knows the token grammar and the value rules; this knows the
//! dictionary. It is the half that needs `FunctionMeta` and `StructureMeta`,
//! which is why it lives here and not beside the codec.
//!
//! The split is the same one `encode_call_parameters` already uses: the
//! functions here are pure, taking the layouts the caller has already
//! resolved, so the blocking and async drivers share them and neither has to
//! reach into the other's I/O.

use std::collections::BTreeMap;
use std::sync::Arc;

use erpl_proto_wire::asxml::{self, Node, Param, TypedLeaf};
use erpl_proto_wire::basxml::{Content, Document, Element};
use erpl_proto_wire::types::{RfcType, RfcValue};

use crate::meta::FunctionMeta;
use crate::structure::StructureMeta;
use crate::{Error, Result};

/// Row types a call needs described before its document can be built.
///
/// Resolving them costs a round trip each, so the caller does it once and
/// hands the results to [`build_document`], which is then pure.
pub(crate) fn required_layouts(meta: &FunctionMeta, used: &[String]) -> Vec<String> {
    let mut wanted = Vec::new();
    for parameter in &meta.parameters {
        let structured = parameter.is_table()
            || matches!(parameter.ty, RfcType::Structure | RfcType::DeepStructure);
        if !structured || parameter.ref_type.is_empty() {
            continue;
        }
        // Outputs are needed too: a reply's structures must be read back.
        let named = used.iter().any(|n| n.eq_ignore_ascii_case(&parameter.name));
        let is_output = !matches!(parameter.direction, crate::Direction::Import);
        // An output on the deep route (spec BXML-14) is converted
        // structurally and needs no layout; a *named* deep import is still
        // rendered from the caller's image and does.
        let needed = named || (is_output && !parameter.is_deep());
        if needed && !wanted.contains(&parameter.ref_type) {
            wanted.push(parameter.ref_type.clone());
        }
    }
    wanted
}

/// How deep a structure may nest a structure before the metadata is refused.
///
/// DDIC cannot nest a structure in itself by value, so a real layout is a few
/// levels deep at most. The layouts come from the network, though, and a
/// `STRU` member whose `ref_type` leads back to an ancestor would otherwise
/// recurse until the stack overflowed -- in both directions.
const MAX_NESTING: usize = 32;

fn too_deep(layout: &StructureMeta, member: &str) -> Error {
    Error::Unsupported {
        feature: "basxml",
        detail: format!(
            "{}.{member} nests structures more than {MAX_NESTING} deep; the layout refers to itself",
            layout.name
        ),
    }
}

fn layout_of<'a>(
    layouts: &'a BTreeMap<String, Arc<StructureMeta>>,
    ref_type: &str,
    parameter: &str,
) -> Result<&'a Arc<StructureMeta>> {
    layouts.get(ref_type).ok_or_else(|| Error::Unsupported {
        feature: "basxml",
        detail: format!("no row type described for {parameter} ({ref_type})"),
    })
}

/// A structure's components as a typed tree, in DDIC order.
///
/// Every component is present even when initial (spec BXML-7), which is why
/// this walks the layout rather than the values.
///
/// A member may itself be a table or a structure (spec STR-3, BXML-14). A
/// nested table is eight reference bytes in the image and its rows are not
/// representable there, so it is sent empty, which the receiver accepts
/// (spec DEEP-10). A nested structure's bytes are inline, and it is expanded
/// from its own layout: an empty structure element is a deserialization
/// failure, message 209.
fn structure_node(
    layout: &StructureMeta,
    values: &BTreeMap<String, RfcValue>,
    layouts: &BTreeMap<String, Arc<StructureMeta>>,
) -> Result<Node> {
    structure_node_at(layout, values, layouts, 0)
}

fn structure_node_at(
    layout: &StructureMeta,
    values: &BTreeMap<String, RfcValue>,
    layouts: &BTreeMap<String, Arc<StructureMeta>>,
    depth: usize,
) -> Result<Node> {
    let mut members = Vec::with_capacity(layout.fields.len());
    for field in &layout.fields {
        let value = values
            .get(&field.name.to_ascii_uppercase())
            .cloned()
            .unwrap_or_else(|| initial_for(field.ty));
        let node = if matches!(field.ty, RfcType::Table) {
            Node::Table(Vec::new())
        } else if field.data_type == "STRU" && !field.ref_type.is_empty() {
            if depth >= MAX_NESTING {
                return Err(too_deep(layout, &field.name));
            }
            let inner = layout_of(
                layouts,
                &field.ref_type,
                &format!("{}.{}", layout.name, field.name),
            )?;
            // The member's own bytes, or an initial image when the caller's
            // image did not reach it.
            let mut image = match value {
                RfcValue::Bytes(bytes) => bytes,
                _ => Vec::new(),
            };
            if image.len() < inner.row_bytes {
                image.resize(inner.row_bytes, 0);
            }
            structure_node_at(inner, &row_values(inner, &image)?, layouts, depth + 1)?
        } else {
            Node::Leaf(TypedLeaf {
                value,
                ty: field.ty,
                decimals: field.decimals as u32,
                length_bytes: field.length_bytes as u32,
            })
        };
        members.push((field.name.clone(), node));
    }
    Ok(Node::Structure(members))
}

/// The value a component carries when the caller set nothing.
fn initial_for(ty: RfcType) -> RfcValue {
    match ty {
        RfcType::Int1 | RfcType::Int2 | RfcType::Int4 | RfcType::Int8 => RfcValue::Int(0),
        RfcType::Float => RfcValue::Float(0.0),
        RfcType::Byte | RfcType::XString => RfcValue::Bytes(Vec::new()),
        _ => RfcValue::Text(String::new()),
    }
}

/// Splits a row image into its component values using the row's layout.
fn row_values(layout: &StructureMeta, image: &[u8]) -> Result<BTreeMap<String, RfcValue>> {
    let decoded = layout.decode(image)?;
    Ok(decoded
        .into_iter()
        .map(|(name, value)| (name.to_ascii_uppercase(), value))
        .collect())
}

/// Builds the document a call sends.
///
/// Only the parameters the caller set are emitted (spec BXML-12): a request
/// carries what was supplied, not the interface's full shape.
pub(crate) fn build_document(
    meta: &FunctionMeta,
    layouts: &BTreeMap<String, Arc<StructureMeta>>,
    // Decimal scale per BCD parameter name. Resolved by the caller, which has
    // the connection: a packed decimal carries its digits and its sign and
    // nothing about where the point goes (spec VAL-6), and the scale lives in
    // the DDIC element rather than the interface.
    scales: &BTreeMap<String, u32>,
    imports: &[(String, RfcValue)],
    tables: &[crate::TableInput],
) -> Result<Document> {
    let mut params: Vec<Param> = Vec::with_capacity(imports.len() + tables.len());

    for (name, value) in imports {
        let parameter = meta.parameter(name).ok_or_else(|| Error::Unsupported {
            feature: "basxml",
            detail: format!("{} has no parameter named {name}", meta.name),
        })?;
        let node = match parameter.ty {
            RfcType::Structure | RfcType::DeepStructure => {
                let layout = layout_of(layouts, &parameter.ref_type, &parameter.name)?;
                let image = match value {
                    RfcValue::Bytes(bytes) => bytes.clone(),
                    other => other.as_str().unwrap_or_default().as_bytes().to_vec(),
                };
                structure_node(layout, &row_values(layout, &image)?, layouts)?
            }
            // A table supplied through the ordinary parameter path -- which is
            // how a CHANGING table arrives -- must be rendered as one. Falling
            // through to the leaf below asks the renderer for a `Table` from a
            // scalar, which it rightly refuses.
            _ if parameter.is_table() => {
                let layout = layout_of(layouts, &parameter.ref_type, &parameter.name)?;
                let image = match value {
                    RfcValue::Bytes(image) => image,
                    // Anything else is refused rather than treated as an empty
                    // table. Rows silently vanishing is worse than the type
                    // error this replaced: the call then succeeds, having sent
                    // nothing the caller asked for.
                    other => {
                        return Err(Error::Unsupported {
                            feature: "basxml",
                            detail: format!(
                                "table {} needs its rows as bytes, got {}",
                                parameter.name,
                                match other {
                                    RfcValue::Text(_) => "text",
                                    RfcValue::Int(_) => "an integer",
                                    RfcValue::Float(_) => "a float",
                                    RfcValue::Undecoded { .. } => "an undecoded value",
                                    RfcValue::Bytes(_) => unreachable!(),
                                }
                            ),
                        })
                    }
                };
                if image.is_empty() {
                    Node::Table(Vec::new())
                } else if layout.row_bytes == 0 {
                    // Rows of no width cannot be counted from a byte image, so
                    // a non-empty one describes a table that cannot exist.
                    return Err(Error::Unsupported {
                        feature: "basxml",
                        detail: format!(
                            "table {} has a zero-width row type ({}), so {} bytes describe no rows",
                            parameter.name,
                            parameter.ref_type,
                            image.len()
                        ),
                    });
                } else if image.len() % layout.row_bytes != 0 {
                    // A partial trailing row is corruption, and the classic
                    // table decoder already refuses it (`structure.rs`).
                    // Accepting it here would manufacture a complete-looking
                    // table from a truncated image.
                    return Err(Error::Unsupported {
                        feature: "basxml",
                        detail: format!(
                            "table {}: {} bytes is not a whole number of {}-byte rows",
                            parameter.name,
                            image.len(),
                            layout.row_bytes
                        ),
                    });
                } else {
                    Node::Table(
                        image
                            .chunks(layout.row_bytes)
                            .map(|row| structure_node(layout, &row_values(layout, row)?, layouts))
                            .collect::<Result<Vec<_>>>()?,
                    )
                }
            }
            // A structure's fields already carry their scale; a top-level
            // parameter's does not, and hardcoding zero here renders a BCD
            // without its decimals -- `0` where the reference sends
            // `0.000000000`. ABAP answers a short dump, not a value error.
            ty => Node::Leaf(TypedLeaf {
                value: value.clone(),
                ty,
                decimals: scales.get(&parameter.name).copied().unwrap_or(0),
                length_bytes: parameter.length_bytes,
            }),
        };
        params.push(Param { name: parameter.name.clone(), node });
    }

    // Tables are emitted in the function's declared order, and every table
    // the function has is emitted -- empty if the caller supplied none,
    // including the ones that only carry results back.
    //
    // Both halves matter and neither is obvious. The reference sends
    // `ET_RETURN` with `lines=0` on a call that supplies no such table, and it
    // sends the tables in metadata order rather than the order the caller
    // happened to pass them. A request that differs either way is not a
    // smaller request but a structurally different one: ABAP answers
    // `RUNT_INTERNAL_ERROR`, a short dump inside the callee naming neither the
    // parameter nor the cause.
    //
    // Only basXML is affected. The classic encoding carries tables in their
    // own records and the same call succeeds there, which is why this looked
    // like a value problem and is a shape problem.
    for parameter in &meta.parameters {
        if !parameter.is_table() {
            continue;
        }
        let supplied = tables
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(&parameter.name));
        let rows = match supplied.map(|t| (&t.rows, t.rows.images())) {
            Some((_, Some(images))) => {
                let layout = layout_of(layouts, &parameter.ref_type, &parameter.name)?;
                images
                    .map(|image| structure_node(layout, &row_values(layout, image)?, layouts))
                    .collect::<Result<Vec<_>>>()?
            }
            // A pre-encoded block has no row boundaries here; basXML needs the
            // rows themselves, so this is refused rather than sent as one blob.
            Some(_) => {
                return Err(Error::Unsupported {
                    feature: "basxml",
                    detail: format!("table {} was given as a pre-encoded block", parameter.name),
                })
            }
            None => Vec::new(),
        };
        params.push(Param {
            name: parameter.name.clone(),
            node: Node::Table(rows),
        });
    }

    asxml::to_document(&params).map_err(|e| Error::Unsupported {
        feature: "basxml",
        detail: e.to_string(),
    })
}

/// Restores the blank padding a fixed-width character field carries classically.
///
/// `STRING` has no declared width and is left alone; so is a value already at
/// or beyond its width, which a trim can only have shortened.
fn pad_fixed_width(value: RfcValue, ty: RfcType, width_chars: usize) -> RfcValue {
    if !matches!(ty, RfcType::Char | RfcType::Numc) || width_chars == 0 {
        return value;
    }
    match value {
        // Counted in UTF-16 code units, which is what the declared width is
        // measured in (spec META-2). Counting Rust `char`s pads an emoji --
        // one char, two units -- one unit too wide.
        RfcValue::Text(text) if text.encode_utf16().count() < width_chars => {
            let missing = width_chars - text.encode_utf16().count();
            let mut padded = text;
            padded.extend(std::iter::repeat_n(' ', missing));
            RfcValue::Text(padded)
        }
        other => other,
    }
}

/// Reads a reply document into the same shape a classic reply produces.
///
/// A reply is written by ABAP rather than by the client library and differs
/// from a request in ways that matter here (spec BXML-13); the differences are
/// absorbed so a caller cannot tell which serialization answered.
pub(crate) fn document_into_result(
    document: &Document,
    meta: &FunctionMeta,
    layouts: &BTreeMap<String, Arc<StructureMeta>>,
    out: &mut crate::client::CallResult,
) -> Result<()> {
    for element in &document.params {
        let Some(parameter) = meta.parameter(&element.name) else {
            // A parameter the interface does not declare cannot be typed, but
            // dropping it loses data outright -- which is what stale metadata
            // looks like. The classic path keeps such a value as text, so this
            // does too, and the caller can still see it arrived.
            if let Content::Text(text) = &element.content {
                out.params.push((element.name.clone(), text.clone()));
                out.values.push((element.name.clone(), RfcValue::Text(text.clone())));
            }
            continue;
        };
        // A table announces itself two ways and both must be honoured
        // (`ParameterMeta::is_table`). A classic TABLES parameter says so in
        // its *direction*, its `ty` being the row's type -- matching on `ty`
        // dropped every table in a basXML reply, silently, and the caller saw
        // a successful call with no rows. A CHANGING parameter may instead be
        // typed `Table` itself, and matching on direction drops that one.
        // Spec BXML-14: what the classic encoding carries in the deep
        // section -- a deep structure, a table outside the TABLES position --
        // is delivered as the section would have delivered it, a
        // `DeepElement` tree. Its members may be tables and structures
        // themselves, which no flat image can hold: imaged, the first nested
        // table member was refused as "a Table cannot be rendered from a
        // structured value" (issue #60). No layout is needed for this.
        if parameter.is_deep() {
            let tree = asxml::deep_element(element);
            out.deep.push(erpl_proto_wire::deep::flatten(&tree));
            out.deep_tree.push(tree);
            continue;
        }
        if parameter.is_table() {
            let layout = layout_of(layouts, &parameter.ref_type, &parameter.name)?;
            out.tables.push(table_from_element(element, layout, layouts)?);
            continue;
        }
        match parameter.ty {
            RfcType::Structure | RfcType::DeepStructure => {
                let layout = layout_of(layouts, &parameter.ref_type, &parameter.name)?;
                let image = image_from_element(element, layout, layouts)?;
                out.values.push((parameter.name.clone(), RfcValue::Bytes(image)));
            }
            ty => {
                let value = asxml::parse_leaf(&element.content, ty, parameter.length_bytes)
                    .map_err(|e| Error::Unsupported {
                        feature: "basxml",
                        detail: format!("{}: {e}", parameter.name),
                    })?;
                // Char values arrive right-trimmed (spec BXML-7) where the
                // classic path returns them blank-padded to the declared
                // width. A caller must not be able to tell which encoding
                // answered, so the padding is restored here rather than
                // leaving every string a different length depending on a
                // server-side attribute nobody set.
                let value = pad_fixed_width(value, ty, parameter.length_chars());
                if let Some(text) = value.as_str() {
                    out.params.push((parameter.name.clone(), text.to_string()));
                }
                out.values.push((parameter.name.clone(), value));
            }
        }
    }
    Ok(())
}

/// A table element's rows, re-imaged so callers see the same bytes the classic
/// path produces.
///
/// Row elements are *not* named `item` in a reply — ABAP names them after the
/// line type (spec BXML-13) — so every child is taken as a row rather than
/// matched by name. Matching on `item` here is what silently produces an empty
/// table.
fn table_from_element(
    element: &Element,
    layout: &Arc<StructureMeta>,
    layouts: &BTreeMap<String, Arc<StructureMeta>>,
) -> Result<crate::Table> {
    let rows = match &element.content {
        Content::Elements(children) => children
            .iter()
            .map(|row| image_from_element(row, layout, layouts))
            .collect::<Result<Vec<_>>>()?,
        // `lines="0"` with no children.
        Content::Empty => Vec::new(),
        other => {
            return Err(Error::Unsupported {
                feature: "basxml",
                detail: format!("table {} carries {other:?} rather than rows", element.name),
            })
        }
    };
    // The width the server declares for a table is the *aligned* row --
    // `RFC_FUNINT`'s 404, `BICS_PROV_META_DATA_CELL`'s 736 -- even though each
    // row it sends stops at the fields' extent (402, 734): spec TBL-1. The
    // classic path takes the declared width as the stride and zero-pads every
    // row up to it, so a basXML table must do the same, or its stride depends
    // on the serialization (spec BXML-15). (A *structure* image is different: it is rebuilt
    // `fields_end()` wide, as the classic path delivers it -- BXML-14.)
    let stride = layout.row_bytes.max(layout.fields_end());
    Ok(crate::Table {
        name: element.name.clone(),
        row_len: stride,
        declared_rows: rows.len(),
        rows: crate::Rows::from_rows(stride, rows)?,
        stream: crate::ImageBuf::new(),
        compressed: crate::ImageBuf::new(),
        undecodable: None,
        trailing: crate::ImageBuf::new(),
    })
}

/// Rebuilds a row image from its component elements.
///
/// The image is what every existing consumer expects, so a basXML reply is
/// indistinguishable from a classic one once it reaches a caller.
fn image_from_element(
    element: &Element,
    layout: &Arc<StructureMeta>,
    layouts: &BTreeMap<String, Arc<StructureMeta>>,
) -> Result<Vec<u8>> {
    image_from_element_at(element, layout, layouts, 0)
}

fn image_from_element_at(
    element: &Element,
    layout: &Arc<StructureMeta>,
    layouts: &BTreeMap<String, Arc<StructureMeta>>,
    depth: usize,
) -> Result<Vec<u8>> {
    let children: &[Element] = match &element.content {
        Content::Elements(children) => children,
        Content::Empty => &[],
        other => {
            return Err(Error::Unsupported {
                feature: "basxml",
                detail: format!("{} carries {other:?} rather than components", element.name),
            })
        }
    };
    // Zero-filled, not blank-filled: a row's alignment gaps carry zero bytes,
    // and each field writes its own padding -- `encode_value_scaled` blanks a
    // character field to its width. Filling with blanks left 0x20 in the gaps,
    // which made a basXML row image differ from the classic one for any
    // structure ABAP had to align.
    //
    // Sized to where the fields end, not to `row_bytes`: the server sends a
    // classic image without its trailing alignment padding (spec TBL-1), and a
    // caller comparing the two encodings sees the two extra bytes.
    // `BICS_PROV_STATE_AXIS_FLAT` is ten bytes of fields in a twelve-byte row.
    let width = layout.fields_end();
    // The width is a sum of untrusted offsets and lengths; the same cap the
    // classic decoder applies (`StructureMeta::decode_table`) keeps an absurd
    // layout from becoming an absurd allocation.
    if width > crate::structure::MAX_ROW_BYTES {
        return Err(Error::Unsupported {
            feature: "basxml",
            detail: format!(
                "{} claims a {width}-byte row, past the {}-byte limit",
                layout.name,
                crate::structure::MAX_ROW_BYTES
            ),
        });
    }
    let mut image = vec![0u8; width];
    // Which bytes a field has already claimed. A DDIC layout does not overlap,
    // so an overlap means the metadata is wrong, and writing anyway would
    // return a plausible row built from two fields' bytes.
    let mut claimed = vec![false; width];
    for field in &layout.fields {
        if field.length_bytes == 0 {
            continue;
        }
        // Checked, because the offsets come from the network: `offset +
        // length` on untrusted metadata wraps in release and panics in debug.
        let end = field.end().ok_or_else(|| Error::Unsupported {
            feature: "basxml",
            detail: format!("{} has an out-of-range offset", field.name),
        })?;
        if end > image.len() {
            return Err(Error::Unsupported {
                feature: "basxml",
                detail: format!("{} runs past its row", field.name),
            });
        }
        if claimed[field.offset..end].iter().any(|c| *c) {
            return Err(Error::Unsupported {
                feature: "basxml",
                detail: format!("{} overlaps another field in {}", field.name, layout.name),
            });
        }
        claimed[field.offset..end].fill(true);

        // Spec STR-3: a nested table member is eight reference bytes in the
        // image and its rows are not representable there. Left zero, as a
        // classic image leaves them; a caller who needs the rows gets them
        // through the deep route (BXML-14), never from an image.
        if matches!(field.ty, RfcType::Table) {
            continue;
        }
        // A nested structure's bytes are inline, rebuilt from its own layout
        // (spec STR-6). Absent from the reply, it is initial.
        if field.data_type == "STRU" && !field.ref_type.is_empty() {
            if depth >= MAX_NESTING {
                return Err(too_deep(layout, &field.name));
            }
            let inner = layout_of(
                layouts,
                &field.ref_type,
                &format!("{}.{}", layout.name, field.name),
            )?;
            let member = children
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(&field.name))
                .cloned()
                .unwrap_or_else(|| Element::empty(&field.name));
            let nested = image_from_element_at(&member, inner, layouts, depth + 1)?;
            // The member's own layout ends within the component's declared
            // width (its extent is unpadded, the component's is aligned). A
            // wider one is a disagreement between two layouts, and cutting
            // it to fit would return a plausible row built from a truncated
            // member.
            if nested.len() > field.length_bytes {
                return Err(Error::Unsupported {
                    feature: "basxml",
                    detail: format!(
                        "{}.{} is {} bytes but its type {} needs {}",
                        layout.name,
                        field.name,
                        field.length_bytes,
                        field.ref_type,
                        nested.len()
                    ),
                });
            }
            image[field.offset..field.offset + nested.len()].copy_from_slice(&nested);
            continue;
        }

        let content = children
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&field.name))
            .map(|c| c.content.clone())
            .unwrap_or(Content::Empty);
        let value = asxml::parse_leaf(&content, field.ty, field.length_bytes as u32).map_err(|e| {
            Error::Unsupported { feature: "basxml", detail: format!("{}: {e}", field.name) }
        })?;
        let encoded = erpl_proto_wire::types::encode_value_scaled(
            &value,
            field.ty,
            field.length_bytes as u32,
            field.decimals as u32,
        )
        .map_err(Error::Value)?;
        let width = encoded.len().min(field.length_bytes);
        image[field.offset..field.offset + width].copy_from_slice(&encoded[..width]);
    }
    Ok(image)
}

#[cfg(test)]
mod tests {
    //! Nested members (spec BXML-14): a structure's member may itself be a
    //! table (`TTYP`, eight reference bytes in the image) or a structure
    //! (`STRU`, its bytes inline). Issue #60 is what happens when the mapping
    //! treats every member as a scalar.

    use super::*;
    use crate::meta::ParameterMeta;
    use crate::structure::FieldMeta;
    use crate::Direction;
    use erpl_proto_wire::basxml::{Attr, Element, Ns};
    use erpl_proto_wire::deep::DeepElement;

    fn param(name: &str, direction: Direction, ty: RfcType, ref_type: &str) -> ParameterMeta {
        ParameterMeta {
            name: name.into(),
            direction,
            ty,
            length_bytes: 0,
            ref_type: ref_type.into(),
            ref_field: String::new(),
        }
    }

    fn field(name: &str, offset: usize, len: usize, ty: RfcType, data_type: &str, ref_type: &str) -> FieldMeta {
        FieldMeta {
            name: name.into(),
            offset,
            length_bytes: len,
            ty,
            data_type: data_type.into(),
            decimals: 0,
            ref_type: ref_type.into(),
        }
    }

    /// `ROW`: a CHAR(2), a nested table, a nested structure `INNER` of two INT4.
    fn layouts() -> BTreeMap<String, Arc<StructureMeta>> {
        let row = StructureMeta {
            name: "ROW".into(),
            fields: vec![
                field("A", 0, 4, RfcType::Char, "CHAR", ""),
                field("T", 8, 8, RfcType::Table, "TTYP", "TT"),
                field("S", 16, 8, RfcType::Structure, "STRU", "INNER"),
            ],
            row_bytes: 24,
        };
        let inner = StructureMeta {
            name: "INNER".into(),
            fields: vec![
                field("X", 0, 4, RfcType::Int4, "INT4", ""),
                field("Y", 4, 4, RfcType::Int4, "INT4", ""),
            ],
            row_bytes: 8,
        };
        [("ROW".to_string(), Arc::new(row)), ("INNER".to_string(), Arc::new(inner))]
            .into_iter()
            .collect()
    }

    fn meta() -> FunctionMeta {
        FunctionMeta {
            name: "Z_NESTED".into(),
            parameters: vec![
                param("E_DEEP", Direction::Export, RfcType::DeepStructure, "ROW"),
                param("E_T", Direction::Export, RfcType::Table, "ROW"),
                param("I_S", Direction::Import, RfcType::Structure, "ROW"),
                param("T_TAB", Direction::Table, RfcType::Structure, "ROW"),
            ],
            basxml: true,
        }
    }

    fn reply_table(name: &str, rows: Vec<Element>) -> Element {
        Element {
            name: name.into(),
            ns: Ns::None,
            attrs: vec![Attr { name: "lines".into(), ns: Ns::Hint, value: rows.len().to_string() }],
            content: if rows.is_empty() { Content::Empty } else { Content::Elements(rows) },
        }
    }

    /// One `ROW` as ABAP writes it back: rows named after the line type.
    fn row_element(name: &str) -> Element {
        Element::structure(
            name,
            vec![
                Element::text("A", "ab"),
                reply_table("T", vec![Element::text("TT", "q")]),
                Element::structure("S", vec![Element::text("X", "1"), Element::text("Y", "2")]),
            ],
        )
    }

    fn expected_row_image() -> Vec<u8> {
        let mut image = vec![0u8; 24];
        image[0..4].copy_from_slice(&[b'a', 0, b'b', 0]);
        image[16..20].copy_from_slice(&1i32.to_le_bytes());
        image[20..24].copy_from_slice(&2i32.to_le_bytes());
        image
    }

    #[test]
    fn a_deep_export_takes_the_deep_route_without_a_layout() {
        // The exact #60 shape: a deep structure whose member is a table of
        // rows that each carry a nested table. No layout is needed to deliver
        // it, and none is given.
        let document = Document {
            abap_version: "1.0".into(),
            params: vec![Element::structure(
                "E_DEEP",
                vec![reply_table("CHARS", vec![row_element("ROW")])],
            )],
        };
        let mut out = crate::client::CallResult::default();
        document_into_result(&document, &meta(), &BTreeMap::new(), &mut out).unwrap();

        assert!(out.values.is_empty() && out.tables.is_empty());
        let leaf = |n: &str, t: &str| DeepElement { name: n.into(), text: t.into(), children: vec![] };
        let node = |n: &str, c: Vec<DeepElement>| DeepElement { name: n.into(), text: String::new(), children: c };
        assert_eq!(
            out.deep_tree,
            vec![node(
                "E_DEEP",
                vec![node(
                    "CHARS",
                    vec![node(
                        "item",
                        vec![
                            leaf("A", "ab"),
                            node("T", vec![leaf("item", "q")]),
                            node("S", vec![leaf("X", "1"), leaf("Y", "2")]),
                        ]
                    )]
                )]
            )]
        );
        assert_eq!(out.deep.len(), 1);
        assert_eq!(out.deep[0].name, "E_DEEP");
        assert_eq!(out.deep[0].rows.len(), 1, "CHARS is a row of E_DEEP in the flat view");
    }

    #[test]
    fn an_export_table_takes_the_deep_route_and_a_tables_parameter_the_image_route() {
        // Spec DEEP-7: a table outside the TABLES position is a deep value;
        // one in it is a classic table and comes back as row images.
        let document = Document {
            abap_version: "1.0".into(),
            params: vec![
                reply_table("E_T", vec![row_element("ROW"), row_element("ROW")]),
                reply_table("T_TAB", vec![row_element("ROW")]),
            ],
        };
        let mut out = crate::client::CallResult::default();
        document_into_result(&document, &meta(), &layouts(), &mut out).unwrap();

        assert_eq!(out.deep_tree.len(), 1);
        assert_eq!(out.deep_tree[0].name, "E_T");
        assert_eq!(out.deep_tree[0].children.len(), 2);
        assert!(out.deep_tree[0].children.iter().all(|row| row.name == "item"));

        assert_eq!(out.tables.len(), 1);
        assert_eq!(out.tables[0].name, "T_TAB");
        // The nested structure's bytes are in the row; the nested table's
        // reference bytes are zero, as in a classic image (spec STR-3).
        assert_eq!(out.tables[0].rows.to_vec(), vec![expected_row_image()]);
    }

    #[test]
    fn a_nested_structure_without_its_layout_is_refused_by_name() {
        let document = Document {
            abap_version: "1.0".into(),
            params: vec![reply_table("T_TAB", vec![row_element("ROW")])],
        };
        let mut layouts = layouts();
        layouts.remove("INNER");
        let mut out = crate::client::CallResult::default();
        let err = document_into_result(&document, &meta(), &layouts, &mut out).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("S") && text.contains("INNER"), "{text}");
    }

    #[test]
    fn a_request_sends_a_nested_table_empty_and_a_nested_structure_expanded() {
        // Spec DEEP-10: an empty nested table element is accepted; an empty
        // nested *structure* element is not, so its members must appear.
        let imports = vec![("I_S".to_string(), RfcValue::Bytes(expected_row_image()))];
        let document =
            build_document(&meta(), &layouts(), &BTreeMap::new(), &imports, &[]).unwrap();

        let i_s = document.params.iter().find(|p| p.name == "I_S").expect("I_S");
        let Content::Elements(members) = &i_s.content else {
            panic!("I_S is a structure: {:?}", i_s.content)
        };
        assert_eq!(
            members.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            ["A", "T", "S"]
        );
        assert_eq!(members[0].content, Content::Text("ab".into()));
        assert_eq!(members[1], Element::table("T", Vec::new()), "an empty nested table");
        assert_eq!(
            members[2],
            Element::structure("S", vec![Element::text("X", "1"), Element::text("Y", "2")])
        );
    }

    /// A layout whose `STRU` member refers back to itself: impossible in DDIC,
    /// possible on the wire. Both directions must refuse it rather than
    /// recurse until the stack overflows.
    fn self_referencing_layouts() -> BTreeMap<String, Arc<StructureMeta>> {
        let looped = StructureMeta {
            name: "ROW".into(),
            fields: vec![
                field("A", 0, 4, RfcType::Char, "CHAR", ""),
                field("S", 8, 16, RfcType::Structure, "STRU", "ROW"),
            ],
            row_bytes: 24,
        };
        [("ROW".to_string(), Arc::new(looped))].into_iter().collect()
    }

    #[test]
    fn a_self_referencing_layout_is_refused_in_both_directions() {
        let layouts = self_referencing_layouts();
        let document = Document {
            abap_version: "1.0".into(),
            params: vec![reply_table("T_TAB", vec![Element::structure("ROW", vec![])])],
        };
        let mut out = crate::client::CallResult::default();
        let err = document_into_result(&document, &meta(), &layouts, &mut out).unwrap_err();
        assert!(err.to_string().contains("refers to itself"), "{err}");

        let imports = vec![("I_S".to_string(), RfcValue::Bytes(vec![0; 24]))];
        let err = build_document(&meta(), &layouts, &BTreeMap::new(), &imports, &[]).unwrap_err();
        assert!(err.to_string().contains("refers to itself"), "{err}");
    }

    #[test]
    fn a_nested_structure_wider_than_its_component_is_refused_not_cut() {
        let mut layouts = layouts();
        let wide = StructureMeta {
            name: "INNER".into(),
            fields: vec![field("X", 0, 16, RfcType::Char, "CHAR", "")],
            row_bytes: 16,
        };
        layouts.insert("INNER".into(), Arc::new(wide));
        let document = Document {
            abap_version: "1.0".into(),
            params: vec![reply_table("T_TAB", vec![row_element("ROW")])],
        };
        let mut out = crate::client::CallResult::default();
        let err = document_into_result(&document, &meta(), &layouts, &mut out).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("ROW.S") && text.contains("needs 16"), "{text}");
    }

    #[test]
    fn an_absurd_row_width_is_refused_before_it_is_allocated() {
        let mut layouts = layouts();
        let huge = StructureMeta {
            name: "ROW".into(),
            fields: vec![field("A", 0, usize::MAX / 2, RfcType::Char, "CHAR", "")],
            row_bytes: usize::MAX / 2,
        };
        layouts.insert("ROW".into(), Arc::new(huge));
        let document = Document {
            abap_version: "1.0".into(),
            params: vec![reply_table("T_TAB", vec![row_element("ROW")])],
        };
        let mut out = crate::client::CallResult::default();
        let err = document_into_result(&document, &meta(), &layouts, &mut out).unwrap_err();
        assert!(err.to_string().contains("past the"), "{err}");
    }

    #[test]
    fn required_layouts_skips_deep_route_outputs_but_keeps_named_deep_imports() {
        let mut meta = meta();
        meta.parameters.push(param("I_DEEP", Direction::Import, RfcType::DeepStructure, "DEEPIN"));
        meta.parameters.push(param("E_OTHER", Direction::Export, RfcType::Table, "OTHER"));
        let wanted = required_layouts(&meta, &["I_S".into(), "I_DEEP".into()]);
        assert!(wanted.contains(&"ROW".to_string()), "T_TAB's rows are imaged");
        assert!(wanted.contains(&"DEEPIN".to_string()), "a named deep import is rendered");
        assert!(!wanted.contains(&"OTHER".to_string()), "a deep-route output needs no layout");
    }

    /// A table row whose fields end short of its alignment: INT4 + CHAR(1) is
    /// six bytes of fields in an eight-byte row. The classic path reports the
    /// width the server *declares* -- the aligned row, `RFC_FUNINT`'s 404 --
    /// and zero-pads each shorter row up to it (spec TBL-1, TBL-12). A basXML
    /// reply must produce the same table, or a caller sees a different stride
    /// depending on which serialization the server chose. Found on a4h 816 by
    /// the classic-vs-basXML BICS differential: `BICS_PROV_META_DATA_CELL` is
    /// 734 bytes of fields in a 736-byte row, and basXML reported 734.
    #[test]
    fn a_table_row_takes_the_aligned_width_the_server_declares() {
        let padded = StructureMeta {
            name: "PADDED".into(),
            fields: vec![
                field("X", 0, 4, RfcType::Int4, "INT4", ""),
                field("C", 4, 2, RfcType::Char, "CHAR", ""),
            ],
            row_bytes: 8,
        };
        assert_eq!(padded.fields_end(), 6);
        let layouts: BTreeMap<String, Arc<StructureMeta>> =
            [("PADDED".to_string(), Arc::new(padded))].into_iter().collect();
        let meta = FunctionMeta {
            name: "Z_PADDED".into(),
            parameters: vec![param("T_PAD", Direction::Table, RfcType::Structure, "PADDED")],
            basxml: true,
        };
        let row = |x: &str, c: &str| {
            Element::structure("PADDED", vec![Element::text("X", x), Element::text("C", c)])
        };
        let document = Document {
            abap_version: "1.0".into(),
            params: vec![reply_table("T_PAD", vec![row("7", "a"), row("9", "b")])],
        };
        let mut out = crate::client::CallResult::default();
        document_into_result(&document, &meta, &layouts, &mut out).unwrap();

        let table = &out.tables[0];
        assert_eq!(table.row_len, 8, "the declared, aligned width -- as the classic path reports it");
        let mut first = vec![0u8; 8];
        first[0..4].copy_from_slice(&7i32.to_le_bytes());
        first[4..6].copy_from_slice(&[b'a', 0]);
        let mut second = vec![0u8; 8];
        second[0..4].copy_from_slice(&9i32.to_le_bytes());
        second[4..6].copy_from_slice(&[b'b', 0]);
        assert_eq!(table.rows.to_vec(), vec![first, second], "rows zero-padded to the stride");
    }
}
