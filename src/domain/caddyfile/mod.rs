//! A light Caddyfile reader: lines as tokens, blocks as children, and the
//! snippets found in the configuration files

pub mod snippets;

/// Parsed bodies of the snippets, by name
pub type Bodies = std::collections::HashMap<String, Vec<Node>>;

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub tokens: Vec<String>,
    pub children: Option<Vec<Node>>,
    /// First and last line (0-based) of the directive or block
    pub span: (usize, usize),
}

impl Node {
    pub fn is(&self, words: &[&str]) -> bool {
        self.tokens.len() == words.len() && self.tokens.iter().zip(words).all(|(a, b)| a == b)
    }
}

/// Splits one line into tokens. Quotes and backquotes group words; `#` at the
/// start of a token begins a comment. Returns None for an unclosed quote.
pub fn tokenize(line: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            break;
        }
        let mut tok = String::new();
        if c == '"' || c == '`' {
            let quote = c;
            tok.push(chars.next()?);
            let mut closed = false;
            while let Some(ch) = chars.next() {
                tok.push(ch);
                if ch == '\\' && quote == '"' {
                    if let Some(n) = chars.next() {
                        tok.push(n);
                    }
                    continue;
                }
                if ch == quote {
                    closed = true;
                    break;
                }
            }
            // Caddy goes on with the same token after a closing quote ("x"{ is x{):
            // refused rather than read differently from Caddy
            if !closed || chars.peek().is_some_and(|n| !n.is_whitespace()) {
                return None;
            }
        } else {
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                tok.push(ch);
                chars.next();
            }
        }
        tokens.push(tok);
    }
    Some(tokens)
}

/// Reads a Caddyfile fragment into a tree of directives and blocks.
pub fn parse(text: &str) -> Result<Vec<Node>, String> {
    let mut stack: Vec<Node> = vec![Node { tokens: vec![], children: Some(vec![]), span: (0, 0) }];
    for (n, line) in text.lines().enumerate() {
        let mut tokens = tokenize(line).ok_or_else(|| format!("line {}: unclosed quote", n + 1))?;
        if tokens.is_empty() {
            continue;
        }
        if tokens.iter().any(|t| t.starts_with("<<")) {
            return Err(format!("line {}: heredoc", n + 1));
        }
        if tokens.len() == 1 && tokens[0] == "}" {
            if stack.len() < 2 {
                return Err(format!("line {}: unexpected }}", n + 1));
            }
            let mut node = stack.pop().unwrap();
            node.span.1 = n;
            stack.last_mut().unwrap().children.as_mut().unwrap().push(node);
            continue;
        }
        let opens = tokens.last().map(|t| t == "{").unwrap_or(false);
        if opens {
            tokens.pop();
        }
        // Checked after removing the opening brace: `} other {` must not pass
        if tokens.iter().any(|t| t == "{" || t == "}") {
            return Err(format!("line {}: brace in the middle of a line", n + 1));
        }
        if opens {
            stack.push(Node { tokens, children: Some(vec![]), span: (n, n) });
            continue;
        }
        stack.last_mut().unwrap().children.as_mut().unwrap().push(Node { tokens, children: None, span: (n, n) });
    }
    if stack.len() != 1 {
        return Err("unclosed block".into());
    }
    Ok(stack.pop().unwrap().children.unwrap())
}

/// Comment lines at the top of the file, before anything else
pub fn leading_comment(text: &str) -> String {
    text.lines()
        .take_while(|l| l.trim_start().starts_with('#') || l.trim().is_empty())
        .filter(|l| l.trim_start().starts_with('#'))
        .map(|l| l.trim_start().trim_start_matches('#').trim().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn split_hosts(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .flat_map(|t| t.split(','))
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .collect()
}

/// Snippets imported anywhere in parsed directives
pub fn imports_nodes(nodes: &[Node]) -> Vec<String> {
    let mut out = Vec::new();
    walk_imports(nodes, &mut out);
    out
}

fn walk_imports(nodes: &[Node], out: &mut Vec<String>) {
    for n in nodes {
        if n.tokens.len() >= 2 && n.tokens[0] == "import" && !out.contains(&n.tokens[1]) {
            out.push(n.tokens[1].clone());
        }
        if let Some(c) = &n.children {
            walk_imports(c, out);
        }
    }
}

/// Snippets imported anywhere in a site file
pub fn imports(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(nodes) = parse(text) {
        walk_imports(&nodes, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn braces_in_line() {
        assert!(parse("(a) {\n\t} evil.example.com {\n\t\troute { route {\n\t\t}\n\t}\n}\n").is_err());
        assert!(parse("a {\n\troute { x\n\t}\n}\n").is_err());
        assert!(parse("{\n\tadmin off\n}\n").is_ok());
    }
}
