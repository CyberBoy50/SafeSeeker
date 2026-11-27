// VULNERABLE Go fixture -- test data only.
package main

import (
	"database/sql"
	"encoding/gob"
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("id")
	q := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", user) // Q-05
	_ = q
	_ = sql.DB{}
	exec.Command(user) // C-06
	f, _ := os.Open(r.URL.Path) // T-08 (os.Open with request path)
	_ = f
	dec := gob.NewDecoder(r.Body) // D-06
	_ = dec
}
