package main

import (
	mtlsfunctions "MyContainer/mtls/c2functions"
	"github.com/MythicMeta/MythicContainer"
)

func main() {
	mtlsfunctions.Initialize()
	MythicContainer.StartAndRunForever([]MythicContainer.MythicServices{
		MythicContainer.MythicServiceC2,
	})
}
