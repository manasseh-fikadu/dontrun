//! The setup.py question that needs a syntax tree: is every `cmdclass` value
//! a build command from a well-known package?
//!
//! The Python version uses the `ast` module. This walks a tree-sitter tree
//! and answers "no" whenever it can't follow something.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use tree_sitter::{Node, Parser};

// Build command classes from well-known packages. A cmdclass made only of
// these compiles extensions and runs no project code of its own. A subclass
// defined in setup.py is not on this list, so it stays critical.
const KNOWN_BUILDERS: [&str; 6] = [
    "torch.utils.cpp_extension.BuildExtension",
    "setuptools.command.build_ext.build_ext",
    "distutils.command.build_ext.build_ext",
    "pybind11.setup_helpers.build_ext",
    "Cython.Distutils.build_ext",
    "Cython.Build.build_ext",
];

#[derive(Default)]
struct Names<'t> {
    src: &'t str,
    /// Local name -> full name.
    imports: HashMap<&'t str, String>,
    /// Names bound or patched other than by an import.
    rebound: HashSet<&'t str>,
    /// Dict literals and item values assigned to a name.
    dicts: HashMap<&'t str, Vec<Node<'t>>>,
    /// Dict names changed in ways this doesn't follow.
    unclear: HashSet<&'t str>,
    /// Every `cmdclass=` value.
    values: Vec<Node<'t>>,
}

/// The builders named, when every cmdclass value in setup.py is a known builder.
///
/// Anything this can't follow returns None, which keeps the finding critical:
/// a cmdclass built by a call, a dict changed with `.update()`, or a builder
/// name that setup.py rebinds or patches.
pub fn builder_cmdclass(text: &str) -> Option<String> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(text, None)?;
    if tree.root_node().has_error() {
        return None;
    }
    let mut found = Names {
        src: text,
        ..Names::default()
    };
    let mut queue = VecDeque::from([tree.root_node()]);
    while let Some(node) = queue.pop_front() {
        // Python 2 only, so `ast.parse` fails on these.
        if matches!(node.kind(), "print_statement" | "exec_statement") {
            return None;
        }
        found.visit(node);
        queue.extend(children(node));
    }
    found.builders()
}

fn children(node: Node) -> Vec<Node> {
    node.named_children(&mut node.walk())
        .filter(|c| c.kind() != "comment")
        .collect()
}

fn unwrap_parens(mut node: Node) -> Node {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = children(node).into_iter().next() else {
            break;
        };
        node = inner;
    }
    node
}

impl<'t> Names<'t> {
    fn text(&self, node: Node<'t>) -> &'t str {
        &self.src[node.byte_range()]
    }

    /// The name at the start of `a.b.c`.
    fn base(&self, mut node: Node<'t>) -> Option<&'t str> {
        while node.kind() == "attribute" {
            node = unwrap_parens(node.child_by_field_name("object")?);
        }
        (node.kind() == "identifier").then(|| self.text(node))
    }

    /// Record every name an assignment target binds or patches.
    fn bind(&mut self, target: Node<'t>) {
        match target.kind() {
            "identifier" | "attribute" => {
                if let Some(name) = self.base(target) {
                    self.rebound.insert(name);
                }
            }
            "subscript" => {}
            _ => {
                for child in children(target) {
                    self.bind(child);
                }
            }
        }
    }

    fn import(&mut self, node: Node<'t>, module: Option<&str>) {
        for item in node.children_by_field_name("name", &mut node.walk()) {
            let alias = item.child_by_field_name("alias").map(|a| self.text(a));
            let name = self.text(item.child_by_field_name("name").unwrap_or(item));
            let head = name.split('.').next().unwrap_or(name);
            let (local, full) = match (module, alias) {
                (Some(module), alias) => (alias.unwrap_or(name), format!("{module}.{name}")),
                (None, Some(alias)) => (alias, name.to_string()),
                (None, None) => (head, head.to_string()),
            };
            self.imports.insert(local, full);
        }
    }

    fn visit(&mut self, node: Node<'t>) {
        let field = |name| node.child_by_field_name(name);
        match node.kind() {
            "import_from_statement" => {
                if let Some(module) = field("module_name").filter(|m| m.kind() == "dotted_name") {
                    self.import(node, Some(self.text(module)));
                }
            }
            "import_statement" => self.import(node, None),
            "class_definition" | "function_definition" => {
                self.rebound.extend(field("name").map(|n| self.text(n)));
            }
            "attribute" => self.unclear.extend(self.base(node)),
            "assignment" => {
                let Some(target) = field("left") else { return };
                self.bind(target);
                if field("type").is_some() {
                    return;
                }
                let Some(mut value) = field("right") else {
                    return;
                };
                while value.kind() == "assignment" {
                    let Some(next) = value.child_by_field_name("right") else {
                        return;
                    };
                    value = next;
                }
                self.assign(unwrap_parens(target), unwrap_parens(value));
            }
            "augmented_assignment" => {
                let Some(target) = field("left") else { return };
                self.bind(target);
                if target.kind() == "identifier" {
                    self.unclear.insert(self.text(target));
                }
            }
            "for_statement" | "for_in_clause" | "type_alias_statement" => {
                field("left")
                    .into_iter()
                    .for_each(|target| self.bind(target));
            }
            "named_expression" => field("name")
                .into_iter()
                .for_each(|target| self.bind(target)),
            "as_pattern" => field("alias")
                .into_iter()
                .for_each(|target| self.bind(target)),
            "delete_statement" => self.bind(node),
            "keyword_argument" if field("name").is_some_and(|n| self.text(n) == "cmdclass") => {
                self.values.extend(field("value"));
            }
            _ => {}
        }
    }

    fn assign(&mut self, target: Node<'t>, value: Node<'t>) {
        if target.kind() == "identifier" {
            let name = self.text(target);
            if value.kind() == "dictionary" {
                self.dicts.entry(name).or_default().push(value);
            } else {
                self.unclear.insert(name);
            }
        } else if target.kind() == "subscript"
            && let Some(of) = target.child_by_field_name("value")
            && of.kind() == "identifier"
        {
            self.dicts.entry(self.text(of)).or_default().push(value);
        }
    }

    fn builders(&self) -> Option<String> {
        let mut names = BTreeSet::new();
        let mut todo = self.values.clone();
        let mut seen = HashSet::new();
        while let Some(value) = todo.pop() {
            let value = unwrap_parens(value);
            if value.kind() == "dictionary" {
                for pair in children(value) {
                    // Anything else is a **spread from somewhere else.
                    if pair.kind() != "pair" {
                        return None;
                    }
                    todo.push(pair.child_by_field_name("value")?);
                }
                continue;
            }
            let name = self.text(value);
            if let Some(values) = self
                .dicts
                .get(name)
                .filter(|_| value.kind() == "identifier")
            {
                if self.unclear.contains(name) {
                    return None;
                }
                if seen.insert(name) {
                    todo.extend(values);
                }
                continue;
            }
            let full = self.qualified(value)?;
            if !KNOWN_BUILDERS.contains(&full.as_str()) {
                return None;
            }
            names.insert(full.rsplit('.').next().unwrap_or(&full).to_string());
        }
        let joined = names.into_iter().collect::<Vec<_>>().join(", ");
        Some(joined).filter(|j| !j.is_empty())
    }

    /// `BuildExtension` or `BuildExtension.with_options(...)` as its imported full name.
    fn qualified(&self, mut node: Node<'t>) -> Option<String> {
        if node.kind() == "call" {
            let function = node.child_by_field_name("function")?;
            let called = function.child_by_field_name("attribute")?;
            if self.text(called) != "with_options" {
                return None;
            }
            node = unwrap_parens(function.child_by_field_name("object")?);
        }
        let mut parts = Vec::new();
        while node.kind() == "attribute" {
            parts.push(self.text(node.child_by_field_name("attribute")?));
            node = unwrap_parens(node.child_by_field_name("object")?);
        }
        let name = self.text(node);
        if node.kind() != "identifier" || self.rebound.contains(name) {
            return None;
        }
        parts.push(self.imports.get(name)?);
        parts.reverse();
        Some(parts.join("."))
    }
}

#[cfg(test)]
mod tests {
    use super::builder_cmdclass;

    const HEAD: &str = "from setuptools import setup\n\
                        from torch.utils.cpp_extension import BuildExtension\n";

    fn builder(body: &str) -> Option<String> {
        builder_cmdclass(&format!("{HEAD}{body}"))
    }

    #[test]
    fn known_builders() {
        for body in [
            "setup(cmdclass={'build_ext': BuildExtension})\n",
            "setup(cmdclass={'build_ext': BuildExtension.with_options(use_ninja=False)})\n",
            "c = {}\nc['build_ext'] = (BuildExtension)\nsetup(cmdclass=c)\n",
        ] {
            assert_eq!(builder(body).as_deref(), Some("BuildExtension"), "{body}");
        }
    }

    #[test]
    fn anything_else_stays_critical() {
        for body in [
            "class X: ...\nsetup(cmdclass={'build_ext': X})\n",
            "BuildExtension = object\nsetup(cmdclass={'build_ext': BuildExtension})\n",
            "BuildExtension.run = f\nsetup(cmdclass={'build_ext': BuildExtension})\n",
            "with open(f) as BuildExtension: pass\nsetup(cmdclass={'a': BuildExtension})\n",
            "c = {'a': BuildExtension}\nc.update(x)\nsetup(cmdclass=c)\n",
            "setup(cmdclass={'a': BuildExtension, **more})\n",
            "setup(cmdclass=commands())\n",
            "print 'python 2'\nsetup(cmdclass={'build_ext': BuildExtension})\n",
            "setup(cmdclass={'build_ext': BuildExtension}\n",
        ] {
            assert_eq!(builder(body), None, "{body}");
        }
    }
}
