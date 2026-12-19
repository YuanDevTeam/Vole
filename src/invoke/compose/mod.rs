//! Stateless composition of complete global and profile override documents.
mod defaults;
mod merge;
#[cfg(not(target_vendor = "apple"))]
mod quickjs;
#[cfg(test)]
mod tests;

use super::{InvokeFailure, InvokeResponse, RawRequestEnvelope};
use crate::{
    config::{MAX_CONFIG_BYTES, i18n, yaml},
    http_processing::scripts,
};
use serde::{
    Deserialize,
    de::{self, SeqAccess, Visitor},
};
use serde_json::{json, value::RawValue};
use serde_yaml_ng::{Mapping, Value};
use std::{
    collections::HashSet,
    fmt,
    io::{self, Write},
    time::{Duration, Instant},
};

const MAX_STEPS: usize = 64;
const MAX_SCRIPT: usize = 64 * 1024;
const MAX_DOCUMENT: usize = 2 * 1024 * 1024;
const MAX_INPUT: usize = 2 * MAX_CONFIG_BYTES;
pub(super) const MAX_PAYLOAD: usize = 6 * MAX_INPUT + 64 * 1024;
const STEP_TIME: Duration = Duration::from_millis(500);
const CHAIN_TIME: Duration = Duration::from_secs(5);
#[cfg(not(target_vendor = "apple"))]
const PRELUDE: &str = include_str!("../../http_processing/scripts/runtime.js");
const CONFIG_PRELUDE: &str = include_str!("runtime.js");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input<'a> {
    #[serde(borrow)]
    source_yaml: &'a RawValue,
    #[serde(borrow)]
    profile_name: &'a RawValue,
    #[serde(default, borrow, deserialize_with = "scope")]
    global_overrides: Scope<'a>,
    #[serde(default, borrow, deserialize_with = "scope")]
    profile_overrides: Scope<'a>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope<'a> {
    #[serde(default, borrow, deserialize_with = "documents")]
    subscriptions: Vec<InlineDocument<'a>>,
    #[serde(default, borrow, deserialize_with = "documents")]
    local: Vec<InlineDocument<'a>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InlineDocument<'a> {
    #[serde(borrow)]
    id: &'a RawValue,
    #[serde(borrow)]
    yaml: &'a RawValue,
}
struct Document {
    id: String,
    yaml: String,
}
struct Request {
    source_yaml: String,
    profile_name: String,
    documents: Vec<Document>,
}

fn scope<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Scope<'de>, D::Error> {
    let raw = <&RawValue>::deserialize(d)?;
    if !raw.get().starts_with('{') {
        return Err(de::Error::custom("override scope must be an object"));
    }
    serde_json::from_str(raw.get()).map_err(de::Error::custom)
}

fn documents<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<InlineDocument<'de>>, D::Error> {
    struct Documents;
    impl<'de> Visitor<'de> for Documents {
        type Value = Vec<InlineDocument<'de>>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an array of override documents")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut result = Vec::new();
            while result.len() < MAX_STEPS {
                let Some(raw) = seq.next_element::<&RawValue>()? else {
                    return Ok(result);
                };
                if !raw.get().starts_with('{') {
                    return Err(de::Error::custom("override entry must be an object"));
                }
                result.push(serde_json::from_str(raw.get()).map_err(de::Error::custom)?);
            }
            if seq.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("too many override documents"));
            }
            Ok(result)
        }
    }
    d.deserialize_seq(Documents)
}

fn string(raw: &RawValue, max: usize, label: &str) -> Result<String, InvokeFailure> {
    super::bounded_json_string_len(raw.get(), max)
        .map_err(|_| fail(label, "string exceeds its limit or is invalid"))?;
    serde_json::from_str(raw.get()).map_err(|_| fail(label, "invalid JSON string"))
}

impl Input<'_> {
    fn admit(self) -> Result<Request, InvokeFailure> {
        let source_yaml = string(self.source_yaml, MAX_CONFIG_BYTES, "source")?;
        let profile_name = string(self.profile_name, 1024, "input")?;
        let mut remaining = MAX_INPUT - source_yaml.len();
        let mut ids = HashSet::new();
        let lists = [
            self.global_overrides.subscriptions,
            self.global_overrides.local,
            self.profile_overrides.subscriptions,
            self.profile_overrides.local,
        ];
        let count: usize = lists.iter().map(Vec::len).sum();
        if count > MAX_STEPS {
            return Err(fail("input", "too many override documents"));
        }
        let mut documents = Vec::with_capacity(count);
        for list in lists {
            // The UI lists the highest priority first. Apply it last.
            for raw in list.into_iter().rev() {
                let id = string(raw.id, 96, "input")?;
                if id.is_empty()
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    || !ids.insert(id.clone())
                {
                    return Err(fail("input", "invalid or duplicate document id"));
                }
                let yaml = string(raw.yaml, remaining.min(MAX_DOCUMENT), &id)?;
                remaining -= yaml.len();
                documents.push(Document { id, yaml });
            }
        }
        Ok(Request {
            source_yaml,
            profile_name,
            documents,
        })
    }
}

pub(super) fn dispatch(
    raw: &RawRequestEnvelope<'_>,
    len: usize,
) -> Result<Option<InvokeResponse>, InvokeFailure> {
    if raw.method != "composeConfig" {
        return Ok(None);
    }
    if raw.instance_id.is_some() {
        return Err(InvokeFailure::invalid_request(
            "composeConfig must omit instanceId",
        ));
    }
    if len > MAX_PAYLOAD || len - raw.payload.get().len() > 64 * 1024 {
        return Err(InvokeFailure::invalid_request(
            "composeConfig input exceeds its limit",
        ));
    }
    if !raw.payload.get().starts_with('{') {
        return Err(InvokeFailure::invalid_request(
            "composeConfig payload must be an object",
        ));
    }
    let input: Input<'_> = serde_json::from_str(raw.payload.get())
        .map_err(|_| InvokeFailure::invalid_request("invalid composeConfig payload"))?;
    Ok(Some(InvokeResponse::success(
        json!({"configYaml": compose(input.admit()?)?}),
    )))
}

fn fail(stage: &str, message: &str) -> InvokeFailure {
    InvokeFailure::new(format!("composeConfig [{stage}]: {message}"))
}

struct Override {
    merge: Option<Mapping>,
    script: Option<String>,
}

impl Document {
    fn parse(&self, budget: &mut usize) -> Result<Override, InvokeFailure> {
        let Value::Mapping(mut fields) = yaml::parse_with_budget(self.yaml.as_bytes(), budget)
            .map_err(|_| fail(&self.id, "invalid or oversized override YAML"))?
        else {
            return Err(fail(&self.id, "override document must be a mapping"));
        };
        if let Some(name) = fields.shift_remove("name")
            && !name.as_str().is_some_and(|name| !name.trim().is_empty())
        {
            return Err(fail(&self.id, "name must be a nonblank string"));
        }
        if let Some(description) = fields.shift_remove("description")
            && !description.is_null()
            && !description.as_str().is_some_and(i18n::valid_description)
        {
            return Err(fail(&self.id, "description must be a valid string"));
        }
        if let Some(localized) = fields.shift_remove("i18n") {
            i18n::validate_localized_yaml_value(localized)
                .map_err(|_| fail(&self.id, "i18n must be a valid locale mapping"))?;
        }
        let merge = match fields.shift_remove("merge") {
            Some(Value::Mapping(map)) => Some(map),
            Some(_) => return Err(fail(&self.id, "merge must be a mapping")),
            None => None,
        };
        let script = match fields.shift_remove("js") {
            Some(Value::Mapping(mut js)) => match js.shift_remove("source") {
                Some(Value::String(source))
                    if !source.trim().is_empty() && source.len() <= MAX_SCRIPT =>
                {
                    Some(source)
                }
                _ => {
                    return Err(fail(
                        &self.id,
                        "js.source must be a nonblank string of at most 64 KiB",
                    ));
                }
            },
            Some(_) => return Err(fail(&self.id, "js must be a mapping with inline source")),
            None => None,
        };
        // Unknown fields at the override root and inside `js` are ignored by design.
        if merge.is_none() && script.is_none() {
            return Err(fail(
                &self.id,
                "override document requires merge or js.source",
            ));
        }
        Ok(Override { merge, script })
    }
}

fn js_input(v: &Value, field: &str) -> Result<(), &'static str> {
    const MAX: f64 = 9_007_199_254_740_991.0;
    match v {
        Value::Number(n)
            if n.as_f64().is_none_or(|v| {
                !v.is_finite()
                    || (v.fract() == 0. && v.abs() > MAX)
                    || (v == 0. && v.is_sign_negative())
            }) =>
        {
            Err("configuration number cannot round-trip through JavaScript")
        }
        Value::Sequence(items) => items.iter().try_for_each(|item| js_input(item, "")),
        Value::Mapping(map) => {
            // ECMAScript enumerates array-index keys first and in ascending order.
            // DNS policies and provider declarations preserve order in the runtime.
            let ordered = merge::ordered_mapping(field);
            let mut last = None;
            let mut saw_string = false;
            for (key, value) in map {
                let key = key.as_str().unwrap();
                if ordered {
                    let index = key
                        .parse::<u32>()
                        .ok()
                        .filter(|n| *n < u32::MAX && n.to_string() == key);
                    if let Some(i) = index {
                        if saw_string || last.is_some_and(|n| i <= n) {
                            return Err(
                                "configuration mapping order cannot round-trip through JavaScript",
                            );
                        }
                        last = Some(i);
                    } else {
                        saw_string = true;
                    }
                }
                js_input(value, key)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn javascript(
    root: &Value,
    name: &str,
    source: &str,
    stage: &str,
    until: Instant,
) -> Result<Value, InvokeFailure> {
    let program = scripts::compile_config(source)
        .map_err(|_| fail(stage, "invalid or unsupported main function"))?;
    js_input(root, "").map_err(|message| fail(stage, message))?;
    if Instant::now() >= until {
        return Err(fail(stage, "composition timed out"));
    }
    let input = serde_json::to_string(&(root, name))
        .map_err(|_| fail(stage, "input cannot be represented as JSON"))?;
    if input.len() > MAX_INPUT {
        return Err(fail(stage, "expanded JSON exceeds its input limit"));
    }
    let deadline = until.min(Instant::now() + STEP_TIME);
    #[cfg(target_vendor = "apple")]
    let result = scripts::evaluate_config(&program, &input, CONFIG_PRELUDE, deadline);
    #[cfg(not(target_vendor = "apple"))]
    let result = quickjs::run(&program, &input, deadline);
    if Instant::now() >= deadline {
        return Err(fail(stage, "JavaScript execution timed out"));
    }
    let json = result.map_err(|_| fail(stage, "JavaScript execution or result rejected"))?;
    let mut next: Value =
        serde_json::from_str(&json).map_err(|_| fail(stage, "invalid JSON result"))?;
    merge::restore_yaml_numbers(root, &mut next);
    Ok(next)
}

struct Output(Vec<u8>);
impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > MAX_CONFIG_BYTES - self.0.len() {
            return Err(io::Error::other("YAML size limit"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn compose(input: Request) -> Result<String, InvokeFailure> {
    let until = Instant::now() + CHAIN_TIME;
    let mut budget = MAX_CONFIG_BYTES * 4;
    let (source, normalized) = defaults::parse_source(&input.source_yaml, &mut budget, until)?;
    let override_names = if input.documents.is_empty() {
        HashSet::new()
    } else {
        defaults::scan_override_target_names(input.documents.iter().map(|doc| doc.yaml.as_str()))
    };
    let mut root = source.clone();
    let completed = defaults::apply_node_only_defaults(&mut root, &override_names);
    let synthesized = normalized || completed;
    if !synthesized && input.documents.is_empty() {
        return Ok(input.source_yaml);
    }
    let mut origins = merge::Origins::default();
    let mut remaining_steps = MAX_STEPS;
    for document in input.documents {
        if Instant::now() >= until {
            return Err(fail(&document.id, "composition timed out"));
        }
        let parts = document.parse(&mut budget)?;
        let count = usize::from(parts.merge.is_some()) + usize::from(parts.script.is_some());
        remaining_steps = remaining_steps
            .checked_sub(count)
            .ok_or_else(|| fail(&document.id, "override chain exceeds 64 steps"))?;
        if let Some(fields) = parts.merge {
            let stage = format!("{}.merge", document.id);
            merge::layer(&mut root, fields, &stage, &mut origins)?;
        }
        if let Some(script) = parts.script {
            let stage = format!("{}.js.source", document.id);
            let next = javascript(&root, &input.profile_name, &script, &stage, until)?;
            merge::script(&mut root, next, &stage, &mut origins)?;
        }
    }
    if Instant::now() >= until {
        return Err(fail("output", "composition timed out"));
    }
    if !synthesized && merge::equivalent(&source, &root, "") {
        return Ok(input.source_yaml);
    }
    merge::check_references(&root, &origins)?;
    let mut output = Output(Vec::new());
    serde_yaml_ng::to_writer(&mut output, &root)
        .map_err(|_| fail("output", "cannot encode YAML within limit"))?;
    if Instant::now() >= until {
        return Err(fail("output", "composition timed out"));
    }
    String::from_utf8(output.0).map_err(|_| fail("output", "invalid YAML encoding"))
}
