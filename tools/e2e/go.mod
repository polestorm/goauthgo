module github.com/polestorm/goauthgo/tools/e2e

go 1.26.0

require (
	github.com/chromedp/cdproto v0.161.4
	github.com/chromedp/chromedp v0.24.8
	github.com/polestorm/goauthgo v0.0.0
)

require github.com/go-json-experiment/json v0.0.0-20260213210345-44df1a37e875 // indirect

replace github.com/polestorm/goauthgo => ../..
