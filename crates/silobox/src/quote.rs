//! Command lines for Windows programs.

/// One line that a program splits back into `arguments`.
pub fn join(arguments: &[String]) -> String {
    let quoted: Vec<_> = arguments.iter().map(|a| quote(a)).collect();
    quoted.join(" ")
}

/// Quotes an argument the way Windows programs split their command line.
fn quote(argument: &str) -> String {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"']) {
        return argument.into();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in argument.chars() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        // Backslashes are only special before a quote.
        let count = if c == '"' {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        out.extend(std::iter::repeat_n('\\', count));
        out.push(c);
        backslashes = 0;
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_quoted_only_when_needed() {
        assert_eq!(quote("/c"), "/c");
        assert_eq!(quote(r"C:\x\"), r"C:\x\");
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("a b"), r#""a b""#);
        assert_eq!(quote(r"a b\"), r#""a b\\""#);
        assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(join(&["a".into(), "b c".into()]), r#"a "b c""#);
    }
}
