module github.com/polestorm/goauthgo/adapters/gosigngo

go 1.26.0

require (
	github.com/polestorm/goauthgo v0.1.0
	github.com/polestorm/gosigngo v0.1.0
)

// W repozytorium adapter buduje się z biblioteką z tego samego drzewa. U odbiorcy ten wiersz nie działa
// (Go pomija replace w zależnościach) i obowiązuje wersja z require.
replace github.com/polestorm/goauthgo => ../..
