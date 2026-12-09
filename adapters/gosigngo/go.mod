module github.com/polestorm/goauthgo/adapters/gosigngo

go 1.26.0

require (
	github.com/polestorm/goauthgo v0.0.0
	github.com/polestorm/gosigngo v0.0.0
)

// Oba moduły leżą obok siebie na dysku (rodzina go*go); po ich wydaniu replace zastąpią wersje.
replace github.com/polestorm/goauthgo => ../..

replace github.com/polestorm/gosigngo => ../../../gosigngo
