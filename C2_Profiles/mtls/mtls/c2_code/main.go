package main

import (
	"github.com/MythicMeta/MythicContainer/logging"
	"mythicMTLS/server"
	"os"
)

func main() {
	err := server.InitializeLocalConfig()
	if err != nil {
		os.Exit(1)
	}
	for index, instance := range server.Config.Instances {
		logging.LogInfo("Initializing mTLS listener", "instance", index+1)
		logging.LogInfo("Starting mTLS listener", "instance", index+1)
		go server.StartListener(instance)
	}

	forever := make(chan bool)
	<-forever
}
