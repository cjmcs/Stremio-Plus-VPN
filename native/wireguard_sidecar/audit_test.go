package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestDefaultNetworkStackUseIsAudited pins every use of Go's host network
// stack and resolver. Application traffic must use the tunnel's netstack;
// the host stack may only serve the loopback endpoints. WireGuard's own
// encrypted UDP transport is opened by conn.NewDefaultBind in tunnel.go.
func TestDefaultNetworkStackUseIsAudited(t *testing.T) {
	allowed := map[string]bool{
		"main.go:startSidecar":                 true, // loopback API and SOCKS listeners
		"udp.go:serveSOCKS5UDP":                true, // loopback UDP relay
		"socksclient.go:socksClient.open":      true, // diagnostic client to the loopback proxy
		"socksclient.go:socksClient.associate": true,
		"diagnose.go:diagnosticRun.terminate":  true, // checks the loopback ports closed
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fileSet, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			owner := function.Name.Name
			if function.Recv != nil && len(function.Recv.List) == 1 {
				receiver := function.Recv.List[0].Type
				if star, ok := receiver.(*ast.StarExpr); ok {
					receiver = star.X
				}
				if ident, ok := receiver.(*ast.Ident); ok {
					owner = ident.Name + "." + owner
				}
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := selector.X.(*ast.Ident)
				if !ok {
					return true
				}
				hostNetwork := (pkg.Name == "net" && (strings.HasPrefix(selector.Sel.Name, "Dial") ||
					strings.HasPrefix(selector.Sel.Name, "Listen") || strings.HasPrefix(selector.Sel.Name, "Lookup") ||
					strings.HasPrefix(selector.Sel.Name, "Resolve") || selector.Sel.Name == "Dialer" ||
					selector.Sel.Name == "Resolver" || selector.Sel.Name == "DefaultResolver")) ||
					(pkg.Name == "http" && (selector.Sel.Name == "Get" || selector.Sel.Name == "Post" ||
						selector.Sel.Name == "DefaultClient"))
				key := name + ":" + owner
				if hostNetwork && !allowed[key] {
					t.Errorf("%s uses host network API %s.%s", key, pkg.Name, selector.Sel.Name)
				}
				return true
			})
		}
	}
}
