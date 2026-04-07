package server

import (
	"encoding/json"
	"github.com/MythicMeta/MythicContainer/logging"
	"log"
	"os"
	"path/filepath"
)

type config struct {
	Instances []instanceConfig `json:"instances"`
}

type instanceConfig struct {
	Port           int    `json:"port"`
	ServerKeyPath  string `json:"server_key_path"`
	ServerCertPath string `json:"server_cert_path"`
	ClientCAPath   string `json:"client_ca_path"`
	Debug          bool   `json:"debug"`
	BindIP         string `json:"bind_ip"`
}

var (
	Config     = config{}
	configPath = "config.json"
)

func InitializeLocalConfig() error {
	if !fileExists(filepath.Join(getCwdFromExe(), configPath)) {
		_, err := os.Create(filepath.Join(getCwdFromExe(), configPath))
		if err != nil {
			logging.LogError(err, "[-] config.json doesn't exist and couldn't be created")
			return err
		}
	}
	fileData, err := os.ReadFile(configPath)
	if err != nil {
		logging.LogError(err, "Failed to read in config.json file")
		return err
	}
	err = json.Unmarshal(fileData, &Config)
	if err != nil {
		logging.LogError(err, "Failed to unmarshal config bytes")
		return err
	}
	logging.LogInfo("[+] Successfully read in config.json")
	return nil
}

func getCwdFromExe() string {
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("[-] Failed to get path to current executable: %v", err)
	}
	return filepath.Dir(exe)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false
		}
	}
	return !info.IsDir()
}
