package main

import (
	"go/ast"
	"go/token"
)

const maxInitSteps = 400

type initName struct {
	Name      string `json:"name"`
	StartByte int    `json:"startByte"`
	EndByte   int    `json:"endByte"`
}

type initStep struct {
	Kind      string     `json:"kind"`
	Names     []initName `json:"names"`
	StartByte int        `json:"startByte"`
	EndByte   int        `json:"endByte"`
}

type packageInitialization struct {
	Status       string     `json:"status"`
	Values       string     `json:"values"`
	Dependencies string     `json:"dependencies"`
	Steps        []initStep `json:"steps"`
}

func emptyInitialization(status string) *packageInitialization {
	return &packageInitialization{Status: status, Values: "NOT_EVALUATED", Dependencies: "NOT_FOLLOWED", Steps: []initStep{}}
}

func buildPackageInitialization(file *ast.File, positions *token.FileSet) *packageInitialization {
	result := emptyInitialization("RECORDED")
	offset := func(pos token.Pos) int { return positions.PositionFor(pos, false).Offset }
	add := func(kind string, node ast.Node, names []*ast.Ident) {
		if result.Status != "RECORDED" {
			return
		}
		if len(result.Steps) >= maxInitSteps {
			result.Status = "TRUNCATED"
			result.Steps = []initStep{}
			return
		}
		recorded := make([]initName, 0, len(names))
		for _, name := range names {
			if name == nil {
				result.Status = "UNMODELED"
				result.Steps = []initStep{}
				return
			}
			recorded = append(recorded, initName{Name: name.Name, StartByte: offset(name.Pos()), EndByte: offset(name.End())})
		}
		result.Steps = append(result.Steps, initStep{Kind: kind, Names: recorded, StartByte: offset(node.Pos()), EndByte: offset(node.End())})
	}
	for _, declaration := range file.Decls {
		switch item := declaration.(type) {
		case *ast.GenDecl:
			if item.Tok != token.VAR && item.Tok != token.CONST {
				continue
			}
			kind := "VAR"
			if item.Tok == token.CONST {
				kind = "CONST"
			}
			for _, spec := range item.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					return emptyInitialization("UNMODELED")
				}
				if kind == "VAR" && value.Values == nil {
					continue
				}
				add(kind, value, value.Names)
			}
		case *ast.FuncDecl:
			if item.Recv == nil && item.Name != nil && item.Name.Name == "init" && item.Type != nil && item.Type.TypeParams == nil {
				add("INIT_FUNCTION", item, []*ast.Ident{item.Name})
			}
		}
		if result.Status == "TRUNCATED" {
			return result
		}
	}
	return result
}
