//! Every public function, and every method of a public trait, documents its timing.

use std::fs;
use std::path::Path;

fn missing_timing_docs(source: &str) -> (usize, Vec<String>) {
    let mut docs = String::new();
    let mut attribute_depth = 0_i32;
    let mut in_trait = false;
    let mut checked = 0;
    let mut missing = Vec::new();
    for raw in source.lines() {
        let line = raw.trim();
        // Helpers inside test modules are not part of the contract.
        if line == "#[cfg(test)]" {
            break;
        }
        if raw.starts_with("pub trait ") {
            in_trait = true;
        } else if raw.starts_with('}') {
            in_trait = false;
        }
        if let Some(comment) = line.strip_prefix("///") {
            docs.push_str(comment);
            docs.push('\n');
            continue;
        }
        if line.starts_with("#[") || attribute_depth > 0 {
            attribute_depth += line.chars().filter(|&c| c == '[').count() as i32;
            attribute_depth -= line.chars().filter(|&c| c == ']').count() as i32;
            continue;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let declaration = line.starts_with("pub fn ")
            || line.starts_with("pub const fn ")
            || (in_trait && raw.starts_with("    fn "));
        if declaration {
            checked += 1;
            let docs = docs.to_ascii_lowercase();
            if docs.contains("constant time") == docs.contains("variable time") {
                missing.push(line.to_owned());
            }
        }
        docs.clear();
    }
    (checked, missing)
}

fn sources(dir: &Path, found: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push((
                path.display().to_string(),
                fs::read_to_string(&path).unwrap(),
            ));
        }
    }
}

#[test]
fn the_scanner_requires_exactly_one_timing_classification_on_each_declaration() {
    let fixture = "\
/// Constant time.
pub fn documented() {}
pub fn undocumented() {}
/// VARIABLE TIME.
#[inline]
pub const fn accepted() {}
pub trait Provider {
    /// Constant time and variable time.
    fn ambiguous(&self);
    /// Constant time exactly when the row is.
    fn forwarded(&self);
    fn bare(&self);
}
impl Provider for Row {
    fn bare(&self) {}
}
fn private() {}
#[cfg(test)]
mod tests {
    pub fn helper() {}
}
";
    let (checked, missing) = missing_timing_docs(fixture);
    assert_eq!(checked, 6);
    assert_eq!(
        missing,
        [
            "pub fn undocumented() {}",
            "fn ambiguous(&self);",
            "fn bare(&self);",
        ]
    );
}

#[test]
fn every_public_function_and_trait_method_has_an_unambiguous_timing_doc() {
    let mut found = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    let mut report = Vec::new();
    let mut total = 0;
    for (name, source) in &found {
        let (checked, missing) = missing_timing_docs(source);
        total += checked;
        for line in missing {
            report.push(format!("{name}: {line}"));
        }
    }
    assert!(total > 200, "only {total} declarations scanned");
    assert!(
        report.is_empty(),
        "missing timing docs:\n{}",
        report.join("\n")
    );
}
