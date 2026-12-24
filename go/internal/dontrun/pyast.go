package dontrun

import (
	"slices"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
	python "github.com/tree-sitter/tree-sitter-python/bindings/go"
)

// The setup.py question that needs a syntax tree: is every cmdclass value a
// build command from a well-known package?
//
// The Python version uses the ast module. This walks a tree-sitter tree and
// answers "no" whenever it can't follow something.

// Build command classes from well-known packages. A cmdclass made only of these
// compiles extensions and runs no project code of its own. A subclass defined in
// setup.py is not on this list, so it stays critical.
var knownBuilders = []string{
	"torch.utils.cpp_extension.BuildExtension",
	"setuptools.command.build_ext.build_ext",
	"distutils.command.build_ext.build_ext",
	"pybind11.setup_helpers.build_ext",
	"Cython.Distutils.build_ext",
	"Cython.Build.build_ext",
}

type pyNames struct {
	src []byte
	// imports maps a local name to its full name.
	imports map[string]string
	// rebound holds names bound or patched other than by an import.
	rebound map[string]bool
	// dicts holds dict literals and item values assigned to a name.
	dicts map[string][]*sitter.Node
	// unclear holds dict names changed in ways this doesn't follow.
	unclear map[string]bool
	// values is every cmdclass= value.
	values []*sitter.Node
}

// builderCmdclass is the builders named, when every cmdclass value in setup.py
// is a known builder.
//
// Anything this can't follow returns "", which keeps the finding critical: a
// cmdclass built by a call, a dict changed with .update(), or a builder name
// that setup.py rebinds or patches.
func builderCmdclass(text string) string {
	parser := sitter.NewParser()
	defer parser.Close()
	if parser.SetLanguage(sitter.NewLanguage(python.Language())) != nil {
		return ""
	}
	names := pyNames{
		src: []byte(text), imports: map[string]string{}, rebound: map[string]bool{},
		dicts: map[string][]*sitter.Node{}, unclear: map[string]bool{},
	}
	tree := parser.Parse(names.src, nil)
	defer tree.Close()
	if tree.RootNode().HasError() {
		return ""
	}
	queue := []*sitter.Node{tree.RootNode()}
	for len(queue) > 0 {
		node := queue[0]
		// Python 2 only, so ast.parse fails on these.
		if kind := node.Kind(); kind == "print_statement" || kind == "exec_statement" {
			return ""
		}
		names.visit(node)
		queue = append(queue[1:], children(node)...)
	}
	return names.builders()
}

func children(node *sitter.Node) []*sitter.Node {
	var out []*sitter.Node
	for i := range node.NamedChildCount() {
		if child := node.NamedChild(i); child.Kind() != "comment" {
			out = append(out, child)
		}
	}
	return out
}

func unwrapParens(node *sitter.Node) *sitter.Node {
	for node.Kind() == "parenthesized_expression" {
		inner := children(node)
		if len(inner) == 0 {
			break
		}
		node = inner[0]
	}
	return node
}

func (n *pyNames) text(node *sitter.Node) string { return node.Utf8Text(n.src) }

// base is the name at the start of a.b.c, or "".
func (n *pyNames) base(node *sitter.Node) string {
	for node.Kind() == "attribute" {
		node = unwrapParens(node.ChildByFieldName("object"))
	}
	if node.Kind() != "identifier" {
		return ""
	}
	return n.text(node)
}

// bind records every name an assignment target binds or patches.
func (n *pyNames) bind(target *sitter.Node) {
	if target == nil {
		return
	}
	switch target.Kind() {
	case "identifier", "attribute":
		n.rebound[n.base(target)] = true
	case "subscript":
	default:
		for _, child := range children(target) {
			n.bind(child)
		}
	}
}

func (n *pyNames) imported(node *sitter.Node, module string) {
	cursor := node.Walk()
	defer cursor.Close()
	for _, item := range node.ChildrenByFieldName("name", cursor) {
		name, alias := n.text(&item), ""
		if a := item.ChildByFieldName("alias"); a != nil {
			name, alias = n.text(item.ChildByFieldName("name")), n.text(a)
		}
		local, full := name, module+"."+name
		if module == "" {
			local, full = before(name, "."), before(name, ".")
			if alias != "" {
				full = name
			}
		}
		if alias != "" {
			local = alias
		}
		n.imports[local] = full
	}
}

func (n *pyNames) visit(node *sitter.Node) {
	field := node.ChildByFieldName
	switch node.Kind() {
	case "import_from_statement":
		if module := field("module_name"); module != nil && module.Kind() == "dotted_name" {
			n.imported(node, n.text(module))
		}
	case "import_statement":
		n.imported(node, "")
	case "class_definition", "function_definition":
		n.bind(field("name"))
	case "attribute":
		n.unclear[n.base(node)] = true
	case "assignment":
		n.bind(field("left"))
		value := field("right")
		if field("type") != nil || value == nil {
			return
		}
		for value.Kind() == "assignment" {
			if value = value.ChildByFieldName("right"); value == nil {
				return
			}
		}
		n.assign(unwrapParens(field("left")), unwrapParens(value))
	case "augmented_assignment":
		n.bind(field("left"))
		if left := field("left"); left != nil && left.Kind() == "identifier" {
			n.unclear[n.text(left)] = true
		}
	case "for_statement", "for_in_clause", "type_alias_statement":
		n.bind(field("left"))
	case "named_expression":
		n.bind(field("name"))
	case "as_pattern":
		n.bind(field("alias"))
	case "delete_statement":
		n.bind(node)
	case "keyword_argument":
		if name := field("name"); name != nil && n.text(name) == "cmdclass" && field("value") != nil {
			n.values = append(n.values, field("value"))
		}
	}
}

func (n *pyNames) assign(target, value *sitter.Node) {
	if target.Kind() == "identifier" {
		name := n.text(target)
		if value.Kind() == "dictionary" {
			n.dicts[name] = append(n.dicts[name], value)
		} else {
			n.unclear[name] = true
		}
	} else if target.Kind() == "subscript" {
		if of := target.ChildByFieldName("value"); of != nil && of.Kind() == "identifier" {
			n.dicts[n.text(of)] = append(n.dicts[n.text(of)], value)
		}
	}
}

func (n *pyNames) builders() string {
	names, seen := map[string]bool{}, map[string]bool{}
	todo := slices.Clone(n.values)
	for len(todo) > 0 {
		value := unwrapParens(todo[len(todo)-1])
		todo = todo[:len(todo)-1]
		if value.Kind() == "dictionary" {
			for _, pair := range children(value) {
				// Anything else is a **spread from somewhere else.
				if pair.Kind() != "pair" {
					return ""
				}
				todo = append(todo, pair.ChildByFieldName("value"))
			}
			continue
		}
		name := n.text(value)
		if values := n.dicts[name]; value.Kind() == "identifier" && values != nil {
			if n.unclear[name] {
				return ""
			}
			if !seen[name] {
				seen[name] = true
				todo = append(todo, values...)
			}
			continue
		}
		full := n.qualified(value)
		if !slices.Contains(knownBuilders, full) {
			return ""
		}
		names[full[strings.LastIndexByte(full, '.')+1:]] = true
	}
	return strings.Join(sortedKeys(names), ", ")
}

// qualified is BuildExtension or BuildExtension.with_options(...) as its
// imported full name, or "".
func (n *pyNames) qualified(node *sitter.Node) string {
	if node.Kind() == "call" {
		function := node.ChildByFieldName("function")
		if function == nil || function.Kind() != "attribute" ||
			n.text(function.ChildByFieldName("attribute")) != "with_options" {
			return ""
		}
		node = unwrapParens(function.ChildByFieldName("object"))
	}
	attributes := ""
	for node.Kind() == "attribute" {
		attributes = "." + n.text(node.ChildByFieldName("attribute")) + attributes
		node = unwrapParens(node.ChildByFieldName("object"))
	}
	name := n.text(node)
	if node.Kind() != "identifier" || n.rebound[name] || n.imports[name] == "" {
		return ""
	}
	return n.imports[name] + attributes
}
