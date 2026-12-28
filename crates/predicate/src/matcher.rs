use cel::common::ast::{EntryExpr, Expr, IdedExpr, LiteralValue};
use cel::{Context, Env, Program, Value as CelValue};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

const SOURCE_BYTES_MAX: usize = 16_384;
const AST_NODES_MAX: usize = 2_048;
const DEPTH_MAX: usize = 64;
const EVENT_BYTES_MAX: usize = 1_048_576;
const EVENT_NODES_MAX: usize = 4_096;
const WORK_MAX: u64 = 1_000_000;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Condition {
    pub cel: String,
    pub event_type: String,
    pub operator: String,
    pub field_checks: BTreeMap<String, Value>,
    pub quota: Option<Value>,
}

pub enum MatchResult {
    Matched,
    NotMatched,
    EvaluationError,
}

pub struct Matcher {
    program: Program,
    environment: Arc<Env>,
    literal_collection_max: u64,
    source_bytes: usize,
}

impl Matcher {
    pub fn new(condition: &Condition) -> Result<Self, String> {
        if condition.quota.is_some() {
            return Err("tool-call quotas require admission state".into());
        }
        if !condition.cel.is_empty() {
            return Self::from_expression(&condition.cel);
        }
        Self::from_expression(&condition_to_cel(condition)?)
    }

    pub fn from_expression(expression: &str) -> Result<Self, String> {
        if expression.len() > SOURCE_BYTES_MAX {
            return Err("CEL expression exceeds 16384 bytes".into());
        }
        let mut environment = Env::stdlib().with_optional_support(false);
        cel::extensions::strings(&mut environment)
            .map_err(|_| "CEL string extension registration failed")?;
        crate::go_regex::register(&mut environment)?;
        // The engine parser has its own recursion limit. The expanded AST is
        // independently bounded below before it can reach evaluation.
        let program = environment
            .compile(expression)
            .map_err(|_| "invalid CEL expression")?;
        let mut nodes = 0;
        let mut literal_collection_max = 1;
        ast_work(
            program.expression(),
            0,
            1,
            &mut nodes,
            &mut literal_collection_max,
        )?;
        if !boolean_expression(program.expression()) {
            return Err("condition must be a boolean expression".into());
        }
        Ok(Self {
            program,
            environment: Arc::new(environment),
            literal_collection_max,
            source_bytes: expression.len(),
        })
    }

    /// Evaluation errors are non-matches, like the Go enforcement path.
    /// Input and resource-limit errors are explicit rather than partial results.
    pub fn matches(&self, event: &Value) -> Result<bool, String> {
        Ok(matches!(self.evaluate(event)?, MatchResult::Matched))
    }

    // Hooks fail open for the entire policy on runtime errors, whereas the
    // standalone per-event matcher preserves Go-compatible non-match behavior.
    pub fn evaluate(&self, event: &Value) -> Result<MatchResult, String> {
        if !event.is_object() {
            return Err("CEL event must be a JSON object".into());
        }
        let mut bounds = EventBounds::default();
        let mut event = event_value(event, 0, &mut bounds)?;
        name_input_both_ways(&mut event);
        let mut nodes = 0;
        let mut literal_collection_max = self.literal_collection_max;
        let work = ast_work(
            self.program.expression(),
            0,
            bounds.collection_max.max(literal_collection_max),
            &mut nodes,
            &mut literal_collection_max,
        )?;
        let operand_bytes = bounds.bytes.saturating_add(self.source_bytes).max(1) as u64;
        if work > WORK_MAX || work.saturating_mul(operand_bytes) > 268_435_456 {
            return Err("CEL evaluation exceeds work budget".into());
        }
        let mut context = Context::with_env(Arc::clone(&self.environment));
        context.add_variable_from_value("e", event);
        match self.program.execute(&context) {
            Ok(CelValue::Bool(true)) => Ok(MatchResult::Matched),
            Ok(CelValue::Bool(false)) => Ok(MatchResult::NotMatched),
            Ok(_) => Err("condition result is not boolean".into()),
            Err(_) => Ok(MatchResult::EvaluationError),
        }
    }
}

/// Agents call the input of a tool `tool_input` and the service calls it
/// `tool_args`. A rule may use either name, whichever one the event has.
fn name_input_both_ways(event: &mut CelValue) {
    let CelValue::Map(fields) = event else {
        return;
    };
    let fields = Arc::make_mut(&mut fields.map);
    for (absent, present) in [("tool_input", "tool_args"), ("tool_args", "tool_input")] {
        let key = |name: &str| cel::objects::Key::String(Arc::new(name.to_owned()));
        if !fields.contains_key(&key(absent))
            && let Some(input) = fields.get(&key(present)).cloned()
        {
            fields.insert(key(absent), input);
        }
    }
}

fn boolean_expression(expression: &IdedExpr) -> bool {
    match &expression.expr {
        Expr::Literal(LiteralValue::Boolean(_)) | Expr::Comprehension(_) => true,
        Expr::Select(select) => select.test,
        Expr::Call(call) => match call.func_name.as_str() {
            "_&&_" | "_||_" | "!_" => call.args.iter().all(boolean_expression),
            "_?_:_" => call.args.len() == 3 && call.args.iter().all(boolean_expression),
            "_==_" | "_!=_" | "_>_" | "_>=_" | "_<_" | "_<=_" | "@in" | "_in_" | "contains"
            | "startsWith" | "endsWith" | "matches" => true,
            _ => false,
        },
        _ => false,
    }
}

// Boolean accumulators cannot grow a list/string on every iteration. List-
// producing map/filter macros are deliberately unsupported, not unmetered.
fn ast_work(
    expression: &IdedExpr,
    depth: usize,
    collection_max: u64,
    nodes: &mut usize,
    literal_collection_max: &mut u64,
) -> Result<u64, String> {
    *nodes += 1;
    if depth > DEPTH_MAX || *nodes > AST_NODES_MAX {
        return Err("CEL AST exceeds size or depth limit".into());
    }
    let mut children: Vec<&IdedExpr> = Vec::new();
    let mut multiplier = 1;
    match &expression.expr {
        Expr::Call(call) => {
            if call.func_name == "matches" {
                let argument_count = if call.target.is_some() { 1 } else { 2 };
                if call.args.len() != argument_count {
                    return Err("regex matching requires a string and literal pattern".into());
                }
                let Some(IdedExpr {
                    expr: Expr::Literal(LiteralValue::String(pattern)),
                    ..
                }) = call.args.last()
                else {
                    return Err(
                        "regex patterns must be string literals in the Go/RE2 subset".into(),
                    );
                };
                crate::go_regex::compile(pattern)?;
            }
            if !matches!(
                call.func_name.as_str(),
                "_?_:_"
                    | "_&&_"
                    | "_||_"
                    | "!_"
                    | "_-_"
                    | "_+_"
                    | "_*_"
                    | "_/_"
                    | "_%_"
                    | "_==_"
                    | "_!=_"
                    | "_>=_"
                    | "_<=_"
                    | "_>_"
                    | "_<_"
                    | "-_"
                    | "_[_]"
                    | "@in"
                    | "@not_strictly_false"
                    | "type"
                    | "size"
                    | "contains"
                    | "startsWith"
                    | "endsWith"
                    | "matches"
                    | "lowerAscii"
                    | "upperAscii"
                    | "trim"
                    | "string"
                    | "bytes"
                    | "double"
                    | "int"
                    | "uint"
                    | "bool"
            ) {
                return Err("CEL function is outside the bounded local subset".into());
            }
            if let Some(target) = &call.target {
                children.push(target);
            }
            children.extend(&call.args);
        }
        Expr::Select(select) => children.push(&select.operand),
        Expr::List(list) => {
            *literal_collection_max = (*literal_collection_max).max(list.elements.len() as u64);
            children.extend(&list.elements);
        }
        Expr::Map(map) => {
            for entry in &map.entries {
                if let EntryExpr::MapEntry(entry) = &entry.expr {
                    children.extend([&entry.key, &entry.value]);
                }
            }
        }
        Expr::Comprehension(comprehension) => {
            if !matches!(
                comprehension.accu_init.expr,
                Expr::Literal(LiteralValue::Boolean(_))
            ) {
                return Err(
                    "only boolean-accumulator CEL comprehensions are supported (all/exists)".into(),
                );
            }
            multiplier = match &comprehension.iter_range.expr {
                Expr::List(list) => list.elements.len() as u64,
                Expr::Select(_) | Expr::Ident(_) => collection_max,
                _ => return Err("CEL comprehension range must be a literal or event field".into()),
            };
            children.extend([
                &comprehension.iter_range,
                &comprehension.accu_init,
                &comprehension.loop_cond,
                &comprehension.loop_step,
                &comprehension.result,
            ]);
        }
        Expr::Struct(_) | Expr::Unspecified => {
            return Err("CEL struct expressions are unsupported".into());
        }
        Expr::Literal(_) | Expr::Ident(_) => {}
    }
    let mut work = 1_u64;
    for child in children {
        work = work.saturating_add(
            ast_work(
                child,
                depth + 1,
                collection_max,
                nodes,
                literal_collection_max,
            )?
            .saturating_mul(multiplier),
        );
    }
    if work > WORK_MAX {
        return Err("CEL evaluation exceeds work budget".into());
    }
    Ok(work)
}

#[derive(Default)]
struct EventBounds {
    nodes: usize,
    bytes: usize,
    collection_max: u64,
}

fn event_value(value: &Value, depth: usize, bounds: &mut EventBounds) -> Result<CelValue, String> {
    bounds.nodes += 1;
    bounds.bytes = bounds.bytes.saturating_add(8);
    if depth > DEPTH_MAX || bounds.nodes > EVENT_NODES_MAX || bounds.bytes > EVENT_BYTES_MAX {
        return Err("CEL event exceeds size or depth limit".into());
    }
    Ok(match value {
        Value::Null => CelValue::Null,
        Value::Bool(value) => CelValue::Bool(*value),
        Value::Number(number) => {
            let text = number.to_string();
            bounds.bytes = bounds.bytes.saturating_add(text.len());
            if bounds.bytes > EVENT_BYTES_MAX {
                return Err("CEL event exceeds size limit".into());
            }
            if text.contains(['.', 'e', 'E']) {
                let number = number
                    .as_f64()
                    .filter(|number| number.is_finite())
                    .ok_or("JSON number exceeds CEL double range")?;
                CelValue::Float(number)
            } else if let Some(number) = number.as_i64() {
                CelValue::Int(number)
            } else if let Some(number) = number.as_u64() {
                CelValue::UInt(number)
            } else {
                return Err("JSON integer exceeds CEL integer range".into());
            }
        }
        Value::String(value) => {
            bounds.bytes = bounds.bytes.saturating_add(value.len());
            if bounds.bytes > EVENT_BYTES_MAX {
                return Err("CEL event exceeds size limit".into());
            }
            CelValue::String(Arc::new(value.clone()))
        }
        Value::Array(values) => {
            bounds.collection_max = bounds.collection_max.max(values.len() as u64);
            if values.len() > EVENT_NODES_MAX {
                return Err("CEL event exceeds node limit".into());
            }
            CelValue::List(Arc::new(
                values
                    .iter()
                    .map(|value| event_value(value, depth + 1, bounds))
                    .collect::<Result<_, _>>()?,
            ))
        }
        Value::Object(values) => {
            bounds.collection_max = bounds.collection_max.max(values.len() as u64);
            if values.len() > EVENT_NODES_MAX {
                return Err("CEL event exceeds node limit".into());
            }
            let mut map = HashMap::new();
            for (key, value) in values {
                bounds.bytes = bounds.bytes.saturating_add(key.len());
                if bounds.bytes > EVENT_BYTES_MAX {
                    return Err("CEL event exceeds size limit".into());
                }
                map.insert(
                    cel::objects::Key::String(Arc::new(key.clone())),
                    event_value(value, depth + 1, bounds)?,
                );
            }
            CelValue::Map(map.into())
        }
    })
}

// Go strings.ToLower uses Unicode simple mappings, not contextual/full casing.
fn lowercase_expected(value: &str) -> String {
    value
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect()
}

fn literal(value: &str) -> Result<String, String> {
    serde_json::to_string(value).map_err(|_| "CEL string encoding failed".into())
}
fn number(value: f64) -> String {
    let text = value.to_string();
    if text.contains(['.', 'e', 'E']) {
        text
    } else {
        format!("{text}.0")
    }
}
fn numeric(accessor: &str) -> String {
    format!("(type({accessor}) == int || type({accessor}) == uint || type({accessor}) == double)")
}

fn path(field: &str) -> Result<(String, String), String> {
    let mut accessor = "e".to_owned();
    let mut guards = Vec::new();
    for part in field.split('.') {
        // Go emits dot accessors. Reject invalid identifiers rather than allowing
        // structured field names to inject CEL syntax.
        if part.is_empty()
            || !part.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphabetic() || byte == b'_' || (index > 0 && byte.is_ascii_digit())
            })
        {
            return Err("structured field path must contain CEL identifiers".into());
        }
        accessor.push('.');
        accessor.push_str(part);
        guards.push(format!("has({accessor})"));
    }
    Ok((accessor, guards.join(" && ")))
}

/// An operator map such as `{"gt": 10}`. A stored rule may hold a value that
/// its operator cannot use. That part is left out, and the rest still requires
/// a number.
fn range_check(
    accessor: &str,
    presence: String,
    values: &serde_json::Map<String, Value>,
) -> Result<String, String> {
    let equal = match values.get("eq") {
        Some(bound) => equals(accessor, bound)?,
        None => None,
    };
    // Equals also compares text, true and false, so on its own it must not
    // require a number.
    if let Some(equal) = &equal
        && values.len() == 1
    {
        return Ok(format!("{presence} && {equal}"));
    }
    let mut checks = vec![presence, numeric(accessor)];
    checks.extend(equal);
    for (operation, symbol) in [("gt", ">"), ("lt", "<"), ("gte", ">="), ("lte", "<=")] {
        match values.get(operation) {
            Some(Value::Number(bound)) => {
                let bound = finite(bound)?;
                checks.push(format!("double({accessor}) {symbol} {}", number(bound)));
            }
            Some(Value::Object(bound)) => {
                if let Some(field) = referenced_field(bound) {
                    let (right, guard) = path(field)?;
                    checks.extend([
                        guard,
                        numeric(&right),
                        format!("double({accessor}) {symbol} double({right})"),
                    ]);
                }
            }
            _ => {}
        }
    }
    Ok(checks.join(" && "))
}

/// Compares the whole value. Case and spaces count in text. A number, `true` or
/// `false` equals the same word written as text, in both directions. `None` if
/// the bound cannot be compared.
fn equals(accessor: &str, bound: &Value) -> Result<Option<String>, String> {
    let text = |expected: &str| -> Result<String, String> {
        Ok(format!(
            "(type({accessor}) == string && {accessor} == {})",
            literal(expected)?
        ))
    };
    let same_number = |expected: f64| {
        format!(
            "({} && double({accessor}) >= {} && double({accessor}) <= {})",
            numeric(accessor),
            number(expected - 1e-9),
            number(expected + 1e-9)
        )
    };
    let same_boolean =
        |expected: bool| format!("(type({accessor}) == bool && {accessor} == {expected})");
    Ok(match bound {
        Value::Number(bound) => {
            let bound = finite(bound)?;
            Some(format!(
                "({} || {})",
                same_number(bound),
                text(&bound.to_string())?
            ))
        }
        Value::Bool(bound) => Some(same_boolean(*bound)),
        Value::String(bound) if bound.is_empty() => None,
        Value::String(bound) => {
            let number = typed_number(bound);
            let boolean = bound.parse::<bool>().ok();
            let other = number.map(same_number).or(boolean.map(same_boolean));
            Some(match other {
                Some(other) => format!("({} || {other})", text(bound)?),
                None => text(bound)?,
            })
        }
        Value::Object(bound) => match referenced_field(bound) {
            Some(field) => {
                let (right, guard) = path(field)?;
                let both = |kind: &str| {
                    format!(
                        "(type({accessor}) == {kind} && type({right}) == {kind} && {accessor} == {right})"
                    )
                };
                Some(format!(
                    "{guard} && (({} && {} && double({accessor}) == double({right})) || {} || {})",
                    numeric(accessor),
                    numeric(&right),
                    both("string"),
                    both("bool")
                ))
            }
            None => None,
        },
        Value::Null | Value::Array(_) => None,
    })
}

/// A number that a person typed. Like the service, it accepts `_` between two
/// digits, as in `1_000`.
fn typed_number(text: &str) -> Option<f64> {
    let digit = |byte: Option<&u8>| byte.is_some_and(u8::is_ascii_digit);
    let bytes = text.as_bytes();
    let separated = bytes.iter().enumerate().all(|(index, byte)| {
        *byte != b'_' || (index > 0 && digit(bytes.get(index - 1)) && digit(bytes.get(index + 1)))
    });
    if !separated {
        return None;
    }
    let number = text.replace('_', "").parse::<f64>().ok()?;
    number.is_finite().then_some(number)
}

/// The field that a bound of the form `{"field": "path"}` names.
fn referenced_field(bound: &serde_json::Map<String, Value>) -> Option<&str> {
    bound
        .get("field")
        .and_then(Value::as_str)
        .filter(|field| bound.len() == 1 && !field.is_empty())
}

fn finite(bound: &serde_json::Number) -> Result<f64, String> {
    bound
        .as_f64()
        .filter(|value| value.is_finite())
        .ok_or_else(|| "condition bound exceeds double range".into())
}

pub fn condition_to_cel(condition: &Condition) -> Result<String, String> {
    if condition.event_type.len() > SOURCE_BYTES_MAX
        || condition.field_checks.len() > EVENT_NODES_MAX
    {
        return Err("structured condition exceeds size limit".into());
    }
    let mut checks = Vec::new();
    let mut bounds = EventBounds::default();
    for (field, expected) in &condition.field_checks {
        bounds.bytes = bounds.bytes.saturating_add(field.len());
        event_value(expected, 0, &mut bounds)?;
        checks.push(format!("({})", field_check(field, expected)?));
        if checks.iter().map(String::len).sum::<usize>() > SOURCE_BYTES_MAX {
            return Err("structured condition exceeds size limit".into());
        }
    }
    let body = if checks.is_empty() {
        "true".into()
    } else {
        format!(
            "({})",
            checks.join(if condition.operator.eq_ignore_ascii_case("OR") {
                " || "
            } else {
                " && "
            })
        )
    };
    if condition.event_type.is_empty() {
        Ok(body)
    } else {
        Ok(format!(
            "(has(e.event_type) && type(e.event_type) == string && e.event_type == {}) && {body}",
            literal(&condition.event_type)?
        ))
    }
}

fn field_check(field: &str, expected: &Value) -> Result<String, String> {
    let (accessor, presence) = path(field)?;
    Ok(match expected {
        Value::String(value) => format!(
            "{presence} && type({accessor}) == string && {accessor}.lowerAscii().contains({})",
            literal(&lowercase_expected(value))?
        ),
        Value::Bool(value) => {
            format!("{presence} && type({accessor}) == bool && {accessor} == {value}")
        }
        Value::Number(value) => format!(
            "{presence} && {} && double({accessor}) == {}",
            numeric(&accessor),
            number(
                value
                    .as_f64()
                    .filter(|value| value.is_finite())
                    .ok_or("condition number exceeds double range")?
            )
        ),
        Value::Array(values) => {
            let mut positive = Vec::new();
            let mut negative = Vec::new();
            for value in values.iter().filter_map(Value::as_str) {
                if let Some(value) = value.strip_prefix("NOT ") {
                    negative.push(literal(&lowercase_expected(value))?);
                } else {
                    positive.push(literal(&lowercase_expected(value))?);
                }
            }
            let hit = format!(
                "(type({accessor}) == list ? {accessor}.exists(el, type(el) == string && el.lowerAscii().contains(x)) : (type({accessor}) == string && {accessor}.lowerAscii().contains(x)))"
            );
            let mut checks = vec![presence];
            if !negative.is_empty() {
                checks.push(format!("!([{}].exists(x, {hit}))", negative.join(",")));
            }
            if !positive.is_empty() {
                checks.push(format!("[{}].exists(x, {hit})", positive.join(",")));
            }
            checks.join(" && ")
        }
        Value::Object(values) => {
            if let Some(pattern) = ["matches", "regex", "matches_regex"]
                .iter()
                .find_map(|key| values.get(*key).and_then(Value::as_str))
            {
                if crate::go_regex::compile(pattern)?.is_none() {
                    "false".into()
                } else {
                    format!(
                        "{presence} && type({accessor}) == string && {accessor}.matches({})",
                        literal(pattern)?
                    )
                }
            } else {
                range_check(&accessor, presence, values)?
            }
        }
        Value::Null => "false".into(),
    })
}
