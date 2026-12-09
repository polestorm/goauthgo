package sqlstore_test

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/polestorm/goauthgo/sqlstore"
)

// The application opens the database with its driver, for example github.com/jackc/pgx/v5/stdlib, and gives the
// handle to the store.
func Example() {
	db, err := sql.Open("pgx", "postgres://app@db.example.org/app")
	if err != nil {
		fmt.Println("no driver named pgx is linked into this example")
		return
	}
	defer db.Close()
	s := sqlstore.New(db)
	if err := s.Migrate(context.Background()); err != nil {
		fmt.Println(err)
	}
}

func ExampleSchema() {
	fmt.Println(len(sqlstore.Schema()), "migrations")
	// Output:
	// 4 migrations
}
