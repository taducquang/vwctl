//! Output formatting helpers for the CLI.

use super::Format;
use crate::error::Result;
use serde::Serialize;
use serde_json::Value;

fn cell(v: &Value) -> String {
    let s = match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(cell).collect::<Vec<_>>().join(", "),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Object(_) => v.to_string(),
    };
    let s = s.replace(['\n', '\r'], " ");
    if s.chars().count() > 60 {
        let mut t: String = s.chars().take(57).collect();
        t.push_str("...");
        t
    } else {
        s
    }
}

fn print_table(rows: &[Value], columns: &[(&str, &str)]) {
    if rows.is_empty() {
        println!("(none)");
        return;
    }
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| columns.iter().map(|(_, k)| r.get(*k).map(cell).unwrap_or_default()).collect())
        .collect();
    let widths: Vec<usize> = columns
        .iter()
        .enumerate()
        .map(|(i, (h, _))| cells.iter().map(|r| r[i].chars().count()).max().unwrap_or(0).max(h.chars().count()))
        .collect();
    let line = |vals: Vec<&str>| {
        let parts: Vec<String> = vals
            .iter()
            .enumerate()
            .map(|(i, v)| format!("{v:<w$}", w = widths[i]))
            .collect();
        println!("{}", parts.join("  ").trim_end());
    };
    line(columns.iter().map(|(h, _)| *h).collect());
    println!("{}", widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>().join("  "));
    for r in &cells {
        line(r.iter().map(String::as_str).collect());
    }
}

fn print_object(v: &Value, indent: usize) {
    if let Value::Object(m) = v {
        for (k, val) in m {
            match val {
                Value::Null => {}
                Value::Object(_) => {
                    println!("{:indent$}{k}:", "", indent = indent);
                    print_object(val, indent + 2);
                }
                Value::Array(a) if a.iter().any(|x| x.is_object()) => {
                    println!("{:indent$}{k}:", "", indent = indent);
                    for item in a {
                        println!("{:indent$}-", "", indent = indent + 2);
                        print_object(item, indent + 4);
                    }
                }
                Value::Array(a) if a.is_empty() => {}
                other => {
                    let text = match other {
                        Value::String(s) => s.clone(),
                        Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(", "),
                        o => o.to_string(),
                    };
                    println!("{:indent$}{k}: {text}", "", indent = indent);
                }
            }
        }
    } else {
        println!("{v}");
    }
}

/// Print any serializable value in the requested format. `columns` is used for list tables.
pub fn emit<T: Serialize>(format: Format, data: &T, columns: &[(&str, &str)]) -> Result<()> {
    let v = serde_json::to_value(data)?;
    match format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&v)?),
        Format::Raw => println!("{v}"),
        Format::Table => match &v {
            Value::Array(rows) => {
                if columns.is_empty() {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    print_table(rows, columns)
                }
            }
            Value::Object(_) => print_object(&v, 0),
            other => println!("{}", other.as_str().map(str::to_string).unwrap_or_else(|| other.to_string())),
        },
    }
    Ok(())
}

pub fn info(msg: &str) {
    eprintln!("{msg}");
}
