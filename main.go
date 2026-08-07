package main

import (
	"embed"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
//go:embed schema.yaml
var assets embed.FS

func main() {
	// app.go에 정의된 NewApp() 함수를 호출합니다.
	app := NewApp()

	// Wails 애플리케이션을 설정하고 실행합니다.
	err := wails.Run(&options.App{
		Title:  "ns2tmsh v1.0.1",
		Width:  1280,
		Height: 720,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 255, G: 255, B: 255, A: 1},
		OnStartup:        app.startup,
		Bind: []interface{}{
			app,
		},
	})

	if err != nil {
		println("Error:", err.Error())
	}
}
