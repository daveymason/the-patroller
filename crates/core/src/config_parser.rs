use serde_json::{Map, Number, Value};

/// Strip JSONC `//` line comments, `/* ... */` block comments, and trailing commas
/// while preserving exact line numbers (newlines are always kept in place).
pub fn strip_jsonc(input: &str) -> String {
    // Pass 1: replace comments outside string literals with spaces (preserving \r and \n).
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < len {
        let c = chars[i];
        if in_string {
            no_comments.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if c == '"' {
            in_string = true;
            no_comments.push(c);
            i += 1;
            continue;
        }

        // Line comment: // ...
        if c == '/' && i + 1 < len && chars[i + 1] == '/' {
            no_comments.push(' ');
            no_comments.push(' ');
            i += 2;
            while i < len && chars[i] != '\n' && chars[i] != '\r' {
                no_comments.push(' ');
                i += 1;
            }
            continue;
        }

        // Block comment: /* ... */
        if c == '/' && i + 1 < len && chars[i + 1] == '*' {
            no_comments.push(' ');
            no_comments.push(' ');
            i += 2;
            while i < len {
                if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    no_comments.push(' ');
                    no_comments.push(' ');
                    i += 2;
                    break;
                }
                if chars[i] == '\n' || chars[i] == '\r' {
                    no_comments.push(chars[i]);
                } else {
                    no_comments.push(' ');
                }
                i += 1;
            }
            continue;
        }

        no_comments.push(c);
        i += 1;
    }

    // Pass 2: replace trailing commas before `}` or `]` outside strings with spaces.
    let chars2: Vec<char> = no_comments.chars().collect();
    let len2 = chars2.len();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    in_string = false;
    escaped = false;

    while j < len2 {
        let c = chars2[j];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            j += 1;
            continue;
        }

        if c == '"' {
            in_string = true;
            out.push(c);
            j += 1;
            continue;
        }

        if c == ',' {
            let mut k = j + 1;
            while k < len2 && chars2[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < len2 && (chars2[k] == '}' || chars2[k] == ']') {
                out.push(' ');
                j += 1;
                continue;
            }
        }

        out.push(c);
        j += 1;
    }

    out
}

/// Parse JSON or JSONC (comments + trailing commas) into a `serde_json::Value`.
pub fn parse_jsonc(input: &str) -> Result<Value, (usize, String)> {
    let cleaned = strip_jsonc(input);
    serde_json::from_str(&cleaned).map_err(|err| (err.line().max(1), err.to_string()))
}

#[derive(Debug)]
struct YamlLine<'a> {
    line_no: usize,
    indent: usize,
    raw: &'a str,
    trimmed: String,
}

/// Parse a basic YAML agent/MCP configuration document into a `serde_json::Value`.
///
/// Supports mappings, sequences (including lists of mappings), inline flow lists/maps,
/// single/double quoted strings (with Unicode escapes), block scalars (`|`/`>`),
/// comments (`#`), and `---`/`...` document markers without external YAML dependencies.
pub fn parse_yaml(input: &str) -> Result<Value, (usize, String)> {
    // Allow JSON-in-YAML since JSON is a valid YAML 1.2 subset.
    let trimmed_all = input.trim();
    if trimmed_all.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if trimmed_all.starts_with('{') || trimmed_all.starts_with('[') {
        return parse_jsonc(input);
    }

    let lines: Vec<YamlLine<'_>> = input
        .lines()
        .enumerate()
        .map(|(idx, raw)| {
            let line_no = idx + 1;
            let raw_no_cr = raw.strip_suffix('\r').unwrap_or(raw);
            let indent = raw_no_cr.bytes().take_while(|&b| b == b' ').count();
            let without_comment = strip_yaml_comment(raw_no_cr[indent..].trim_end());
            YamlLine {
                line_no,
                indent,
                raw: raw_no_cr,
                trimmed: without_comment.trim().to_string(),
            }
        })
        .collect();

    // Check for tabs used as indentation
    for line in &lines {
        if line.raw.starts_with('\t') {
            return Err((
                line.line_no,
                "tabs are not permitted for YAML indentation".to_string(),
            ));
        }
    }

    let mut pos = 0;
    skip_ignored_yaml_lines(&lines, &mut pos);
    if pos >= lines.len() {
        return Ok(Value::Object(Map::new()));
    }

    let root_indent = lines[pos].indent;
    let val = parse_yaml_node(&lines, &mut pos, root_indent)?;
    Ok(val)
}

fn skip_ignored_yaml_lines(lines: &[YamlLine<'_>], pos: &mut usize) {
    while *pos < lines.len() {
        let t = lines[*pos].trimmed.as_str();
        if t.is_empty() || t == "---" || t == "..." {
            *pos += 1;
        } else {
            break;
        }
    }
}

fn parse_yaml_node(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    expected_indent: usize,
) -> Result<Value, (usize, String)> {
    skip_ignored_yaml_lines(lines, pos);
    if *pos >= lines.len() {
        return Ok(Value::Null);
    }

    let line = &lines[*pos];
    if line.indent < expected_indent {
        return Ok(Value::Null);
    }

    if is_sequence_line(&line.trimmed) {
        parse_yaml_sequence(lines, pos, line.indent)
    } else if split_yaml_key_value(&line.trimmed).is_some() {
        parse_yaml_mapping(lines, pos, line.indent)
    } else {
        let val = parse_yaml_inline_value(&line.trimmed, line.line_no)?;
        *pos += 1;
        Ok(val)
    }
}

fn is_sequence_line(trimmed: &str) -> bool {
    trimmed == "-" || trimmed.starts_with("- ")
}

fn parse_yaml_sequence(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    seq_indent: usize,
) -> Result<Value, (usize, String)> {
    let mut items = Vec::new();

    loop {
        skip_ignored_yaml_lines(lines, pos);
        if *pos >= lines.len() {
            break;
        }
        let line = &lines[*pos];
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            return Err((
                line.line_no,
                format!(
                    "unexpected indentation (expected {seq_indent}, got {})",
                    line.indent
                ),
            ));
        }
        if !is_sequence_line(&line.trimmed) {
            break;
        }

        let after_dash = line.trimmed.strip_prefix('-').unwrap_or("");
        let spaces_after = after_dash.bytes().take_while(|&b| b == b' ').count();
        let rest = after_dash.trim();
        let item_line_no = line.line_no;
        let item_indent = seq_indent + 1 + spaces_after;
        *pos += 1;

        if rest.is_empty() {
            skip_ignored_yaml_lines(lines, pos);
            if *pos < lines.len() && lines[*pos].indent > seq_indent {
                let nested_indent = lines[*pos].indent;
                items.push(parse_yaml_node(lines, pos, nested_indent)?);
            } else {
                items.push(Value::Null);
            }
        } else if is_block_scalar_indicator(rest) {
            let text = consume_block_scalar(lines, pos, seq_indent, rest);
            items.push(Value::String(text));
        } else if !rest.starts_with('{')
            && !rest.starts_with('[')
            && let Some((first_key, first_val_str)) = split_yaml_key_value(rest)
        {
            // Sequence item that begins an inline mapping (e.g., `- name: foo`)
            let mut map = Map::new();
            let first_val =
                parse_mapping_entry_value(lines, pos, item_indent, first_val_str, item_line_no)?;
            map.insert(unquote_yaml_key(first_key), first_val);

            // Continue reading sibling keys at `item_indent`
            parse_yaml_mapping_entries(lines, pos, item_indent, &mut map)?;
            items.push(Value::Object(map));
        } else {
            items.push(parse_yaml_inline_value(rest, item_line_no)?);
        }
    }

    Ok(Value::Array(items))
}

fn parse_yaml_mapping(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    map_indent: usize,
) -> Result<Value, (usize, String)> {
    let mut map = Map::new();
    parse_yaml_mapping_entries(lines, pos, map_indent, &mut map)?;
    Ok(Value::Object(map))
}

fn parse_yaml_mapping_entries(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    map_indent: usize,
    map: &mut Map<String, Value>,
) -> Result<(), (usize, String)> {
    loop {
        skip_ignored_yaml_lines(lines, pos);
        if *pos >= lines.len() {
            break;
        }
        let line = &lines[*pos];
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err((
                line.line_no,
                format!(
                    "unexpected indentation (expected {map_indent}, got {})",
                    line.indent
                ),
            ));
        }
        if is_sequence_line(&line.trimmed) {
            break;
        }

        let Some((raw_key, raw_val)) = split_yaml_key_value(&line.trimmed) else {
            return Err((
                line.line_no,
                format!("expected 'key: value' mapping entry, found '{}'", line.trimmed),
            ));
        };

        let key = unquote_yaml_key(raw_key);
        let val_str = raw_val.to_string();
        let entry_line_no = line.line_no;
        *pos += 1;

        let val = parse_mapping_entry_value(lines, pos, map_indent, &val_str, entry_line_no)?;
        map.insert(key, val);
    }
    Ok(())
}

fn parse_mapping_entry_value(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    parent_indent: usize,
    val_str: &str,
    entry_line_no: usize,
) -> Result<Value, (usize, String)> {
    let v = val_str.trim();
    if v.is_empty() {
        skip_ignored_yaml_lines(lines, pos);
        if *pos < lines.len() {
            let next = &lines[*pos];
            if next.indent > parent_indent {
                return parse_yaml_node(lines, pos, next.indent);
            }
            // YAML allows block sequences indented at the same level as their parent key
            if next.indent == parent_indent && is_sequence_line(&next.trimmed) {
                return parse_yaml_sequence(lines, pos, next.indent);
            }
        }
        Ok(Value::Null)
    } else if is_block_scalar_indicator(v) {
        Ok(Value::String(consume_block_scalar(
            lines,
            pos,
            parent_indent,
            v,
        )))
    } else {
        parse_yaml_inline_value(v, entry_line_no)
    }
}

fn is_block_scalar_indicator(s: &str) -> bool {
    matches!(s, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn consume_block_scalar(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    parent_indent: usize,
    indicator: &str,
) -> String {
    let folded = indicator.starts_with('>');
    let mut block_indent: Option<usize> = None;
    let mut collected: Vec<String> = Vec::new();

    while *pos < lines.len() {
        let raw = lines[*pos].raw;
        if raw.trim().is_empty() {
            collected.push(String::new());
            *pos += 1;
            continue;
        }
        let indent = lines[*pos].indent;
        if indent <= parent_indent {
            break;
        }
        let bi = *block_indent.get_or_insert(indent);
        let slice_start = bi.min(raw.len());
        collected.push(raw[slice_start..].to_string());
        *pos += 1;
    }

    // Trim trailing empty lines unless `+` chomping
    if !indicator.ends_with('+') {
        while collected.last().is_some_and(|l| l.is_empty()) {
            collected.pop();
        }
    }

    if folded {
        collected.join(" ")
    } else {
        collected.join("\n")
    }
}

fn strip_yaml_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;

    for (idx, c) in s.char_indices() {
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            prev_ws = false;
            continue;
        }
        if in_double {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            prev_ws = false;
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                prev_ws = false;
            }
            '"' => {
                in_double = true;
                prev_ws = false;
            }
            '#' if prev_ws => return &s[..idx],
            _ => prev_ws = c.is_ascii_whitespace(),
        }
    }
    s
}

/// Split a YAML mapping line into `(key, value)` on the first unquoted `:` followed by whitespace or EOL.
fn split_yaml_key_value(s: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = s.as_bytes();

    for (idx, c) in s.char_indices() {
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            ':' => {
                let next = bytes.get(idx + 1).copied();
                if next.is_none() || matches!(next, Some(b' ' | b'\t')) {
                    let key = s[..idx].trim();
                    if key.is_empty() {
                        return None;
                    }
                    let val = s[idx + 1..].trim();
                    return Some((key, val));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_yaml_key(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        unescape_double_quoted(&t[1..t.len() - 1])
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("''", "'")
    } else {
        t.to_string()
    }
}

fn parse_yaml_inline_value(raw: &str, line_no: usize) -> Result<Value, (usize, String)> {
    let s = raw.trim();
    if s.is_empty() || s == "null" || s == "~" {
        return Ok(Value::Null);
    }
    if s == "true" {
        return Ok(Value::Bool(true));
    }
    if s == "false" {
        return Ok(Value::Bool(false));
    }

    // Flow array `[ ... ]`
    if s.starts_with('[') {
        if !s.ends_with(']') {
            return Err((line_no, "unterminated inline YAML sequence '['".to_string()));
        }
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(Value::Array(Vec::new()));
        }
        let parts = split_flow_items(inner);
        let mut arr = Vec::with_capacity(parts.len());
        for part in parts {
            let p = part.trim();
            if !p.is_empty() {
                arr.push(parse_yaml_inline_value(p, line_no)?);
            }
        }
        return Ok(Value::Array(arr));
    }

    // Flow map `{ ... }`
    if s.starts_with('{') {
        if !s.ends_with('}') {
            return Err((line_no, "unterminated inline YAML mapping '{'".to_string()));
        }
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(Value::Object(Map::new()));
        }
        let parts = split_flow_items(inner);
        let mut map = Map::new();
        for part in parts {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let Some((k, v)) = split_yaml_key_value(p) else {
                return Err((
                    line_no,
                    format!("invalid inline YAML mapping entry '{p}'"),
                ));
            };
            map.insert(unquote_yaml_key(k), parse_yaml_inline_value(v, line_no)?);
        }
        return Ok(Value::Object(map));
    }

    // Quoted strings
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return Ok(Value::String(unescape_double_quoted(&s[1..s.len() - 1])));
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Ok(Value::String(s[1..s.len() - 1].replace("''", "'")));
    }

    // Numbers (integers / floats)
    if let Ok(i) = s.parse::<i64>() {
        return Ok(Value::Number(Number::from(i)));
    }
    if s.contains('.')
        && let Ok(f) = s.parse::<f64>()
        && let Some(n) = Number::from_f64(f)
    {
        return Ok(Value::Number(n));
    }

    Ok(Value::String(s.to_string()))
}

fn split_flow_items(s: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut depth_bracket = 0usize;
    let mut depth_brace = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, c) in s.char_indices() {
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '[' => depth_bracket += 1,
            ']' => depth_bracket = depth_bracket.saturating_sub(1),
            '{' => depth_brace += 1,
            '}' => depth_brace = depth_brace.saturating_sub(1),
            ',' if depth_bracket == 0 && depth_brace == 0 => {
                items.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    items.push(&s[start..]);
    items
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else {
                    out.push_str("\\u");
                    out.push_str(&hex);
                }
            }
            Some('U') => {
                let hex: String = chars.by_ref().take(8).collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else {
                    out.push_str("\\U");
                    out.push_str(&hex);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}
