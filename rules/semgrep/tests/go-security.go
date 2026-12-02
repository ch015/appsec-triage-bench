// Test cases for ../go-security.yaml (semgrep --test). Not real code.
package main

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"unsafe"
)

func run(prog, arg string) {
	// ruleid: atb.go.cmdi.exec-nonconstant
	exec.Command(prog, arg)
	// ruleid: atb.go.cmdi.exec-nonconstant
	exec.Command("sh", "-c", arg)
	// ok: atb.go.cmdi.exec-nonconstant
	exec.Command("ls", "-l")
}

func hashes(b []byte) {
	// ruleid: atb.go.hash.weak
	md5.Sum(b)
	// ok: atb.go.hash.weak
	sha256.Sum256(b)
}

func rnd() int {
	// ruleid: atb.go.random.math-rand
	return rand.Intn(10)
}

func client() *tls.Config {
	// ruleid: atb.go.tls.skip-verify
	return &tls.Config{InsecureSkipVerify: true}
}

func query(db *sql.DB, id string) {
	// ruleid: atb.go.sqli.string-built
	db.Query(fmt.Sprintf("select * from t where id = %s", id))
	// ok: atb.go.sqli.string-built
	db.Query("select * from t where id = ?", id)
	// ok: atb.go.sqli.string-built
	_ = errors.New("not a query: " + id)
}

func files(p string) {
	// ruleid: atb.go.path.variable-open
	os.Open(p)
	// ok: atb.go.path.variable-open
	os.Open("/etc/hosts")
	// ruleid: atb.go.perm.loose-file-mode
	os.WriteFile(p, nil, 0o666)
	// ok: atb.go.perm.loose-file-mode
	os.WriteFile(p, nil, 0o600)
	// ruleid: atb.go.perm.loose-file-mode
	os.MkdirAll(p, 0o777)
}

func ptr(x *int) {
	// ruleid: atb.go.unsafe.pointer
	_ = unsafe.Pointer(x)
}
