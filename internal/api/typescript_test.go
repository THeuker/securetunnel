package api

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The web console's TypeScript types are generated from the admin API's Go
// types, so the two cannot drift apart. After changing a type here, run
//
//	go test ./internal/api -run TypeScript -update
//
// then rebuild the console (cd web; npm run build).

var update = flag.Bool("update", false, "rewrite web/src/api/types.gen.ts")

const tsFile = "../../web/src/api/types.gen.ts"

// tsTypes are the admin API's bodies, in the order they are written.
var tsTypes = []any{
	Organization{}, OfficeIPs{}, Site{}, Connector{}, Edge{}, WaitingConnector{}, EdgeUpdate{}, EdgesDNS{}, EdgeDNS{}, Resource{}, Domain{}, DomainDNS{}, HostDNS{},
	Policy{}, PolicyTemplate{}, PolicyTest{}, PolicyTestResult{}, IdentityProvider{}, User{},
	EnrollmentToken{}, CreateEnrollmentToken{}, AuditEvent{}, AccessEvent{},
	Admin{}, APIToken{}, ServiceToken{}, Whoami{}, Settings{}, OrgContents{}, Alert{}, Channel{}, ChannelTest{}, Instance{}, UpdateInstance{}, Checklist{}, ResourceCheck{}, ResetRequest{}, ResetResult{}, SetupState{}, Error{},
}

func TestTypeScript(t *testing.T) {
	got := typeScript()
	if *update {
		if err := os.WriteFile(tsFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(tsFile)
	if err != nil {
		t.Fatalf("%v; run go test ./internal/api -run TypeScript -update", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Fatalf("%s is out of date with the Go types; run go test ./internal/api -run TypeScript -update, then rebuild the console", tsFile)
	}
}

func typeScript() []byte {
	var b bytes.Buffer
	b.WriteString("// Code generated from internal/api by TestTypeScript. DO NOT EDIT.\n")
	b.WriteString("// Run: go test ./internal/api -run TypeScript -update\n\n")
	fmt.Fprintf(&b, "export type Role = %q | %q | %q\n", RoleViewer, RoleOperator, RoleAdmin)
	for _, v := range tsTypes {
		t := reflect.TypeOf(v)
		fmt.Fprintf(&b, "\nexport interface %s {\n", t.Name())
		for _, f := range jsonFields(t) {
			tag := f.Tag.Get("json")
			name, opts, _ := strings.Cut(tag, ",")
			if name == "" {
				name = f.Name
			}
			optional := strings.Contains(opts, "omitempty") || strings.Contains(opts, "omitzero") || f.Type.Kind() == reflect.Pointer
			q := ""
			if optional {
				q = "?"
			}
			fmt.Fprintf(&b, "  %s%s: %s\n", name, q, tsType(f.Type))
		}
		b.WriteString("}\n")
	}
	return b.Bytes()
}

// jsonFields lists a struct's fields as encoding/json sees them: embedded
// structs without a tag are flattened into their parent.
func jsonFields(t reflect.Type) []reflect.StructField {
	var out []reflect.StructField
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if f.Anonymous && tag == "" && f.Type.Kind() == reflect.Struct {
			out = append(out, jsonFields(f.Type)...)
			continue
		}
		if !f.IsExported() || tag == "-" {
			continue
		}
		out = append(out, f)
	}
	return out
}

func tsType(t reflect.Type) string {
	if t == reflect.TypeOf(time.Time{}) {
		return "string"
	}
	switch t.Kind() {
	case reflect.Pointer:
		return tsType(t.Elem())
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return "number"
	case reflect.Slice:
		return tsType(t.Elem()) + "[]"
	case reflect.Map:
		return "Record<string, " + tsType(t.Elem()) + ">"
	case reflect.Struct:
		return t.Name()
	}
	panic("no TypeScript type for " + t.String())
}
