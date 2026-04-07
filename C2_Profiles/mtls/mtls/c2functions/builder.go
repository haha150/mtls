package c2functions

import (
	"MyContainer/mtls/mythicGraphql"
	"context"
	"encoding/json"
	"fmt"
	c2structs "github.com/MythicMeta/MythicContainer/c2_structs"
	"github.com/MythicMeta/MythicContainer/logging"
	"github.com/MythicMeta/MythicContainer/utils/sharedStructs"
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

func getC2JsonConfig() (*config, error) {
	currentConfig := config{}
	if configBytes, err := os.ReadFile(filepath.Join(".", "mtls", "c2_code", "config.json")); err != nil {
		return nil, err
	} else if err = json.Unmarshal(configBytes, &currentConfig); err != nil {
		logging.LogError(err, "Failed to unmarshal config bytes")
		return nil, err
	} else {
		return &currentConfig, nil
	}
}

var version = "0.1.0"
var mtlsC2Definition = c2structs.C2Profile{
	Name:             "mtls",
	Author:           "@custom",
	Description:      fmt.Sprintf("Mutual TLS (mTLS) C2 profile using raw TLS sockets with length-prefixed message framing. Both server and agent authenticate via certificates. No HTTP layer. Version: %s", version),
	IsP2p:            false,
	IsServerRouted:   true,
	ServerBinaryPath: filepath.Join(".", "mtls", "c2_code", "mythic_mtls_server"),
	ConfigCheckFunction: func(message c2structs.C2ConfigCheckMessage) c2structs.C2ConfigCheckMessageResponse {
		response := c2structs.C2ConfigCheckMessageResponse{
			Success: true,
			Message: fmt.Sprintf("Called config check\n%v", message),
		}
		// Validate callback_domains
		domains, err := message.GetArrayArg("callback_domains")
		if err != nil {
			response.Success = false
			response.Error = fmt.Sprintf("Error getting callback_domains: %v\n", err)
			return response
		}
		if len(domains) == 0 {
			response.Success = false
			response.Error = "Must specify at least one callback domain"
			return response
		}
		// Validate port is configured
		cfg, err := getC2JsonConfig()
		if err != nil {
			response.Success = false
			response.Error = fmt.Sprintf("Error reading server config: %v", err)
			return response
		}
		if len(cfg.Instances) == 0 {
			response.Success = false
			response.Error = "No listener instances configured in config.json"
			return response
		}
		response.Message = "mTLS configuration validated successfully!"
		response.RestartInternalServer = true
		return response
	},
	GetRedirectorRulesFunction: func(message c2structs.C2GetRedirectorRuleMessage) c2structs.C2GetRedirectorRuleMessageResponse {
		response := c2structs.C2GetRedirectorRuleMessageResponse{
			Success: true,
			Message: "mTLS uses raw TLS sockets — no HTTP redirectors apply.\nUse a TCP-level passthrough proxy instead.\n\nFor nginx stream TLS passthrough:\n\nstream {\n    server {\n        listen <EXTERNAL_PORT>;\n        proxy_pass <C2_SERVER>:<C2_PORT>;\n    }\n}\n\nFor socat:\n  socat TCP-LISTEN:<EXTERNAL_PORT>,fork TCP:<C2_SERVER>:<C2_PORT>\n",
		}
		return response
	},
	OPSECCheckFunction: func(message c2structs.C2OPSECMessage) c2structs.C2OPSECMessageResponse {
		response := c2structs.C2OPSECMessageResponse{
			Success: true,
			Message: "OPSEC Notes:\n- mTLS uses raw TLS sockets with no HTTP fingerprint (no User-Agent, no HTTP headers).\n- Only TLS handshake metadata (JA3/JA4) is visible to network inspection.\n- Persistent connections reduce connection setup noise.\n- Client certificates provide strong mutual authentication.\n- Ensure CA certificate and client keys are properly protected.",
		}
		return response
	},
	GetIOCFunction: func(message c2structs.C2GetIOCMessage) c2structs.C2GetIOCMessageResponse {
		response := c2structs.C2GetIOCMessageResponse{Success: true}
		domains, err := message.GetArrayArg("callback_domains")
		if err != nil {
			response.Success = false
			response.Error = fmt.Sprintf("Error getting callback domains: %v\n", err)
			return response
		}
		for _, domain := range domains {
			response.IOCs = append(response.IOCs, c2structs.IOC{
				Type: "url",
				IOC:  domain,
			})
		}
		return response
	},
	SampleMessageFunction: func(message c2structs.C2SampleMessageMessage) c2structs.C2SampleMessageResponse {
		response := c2structs.C2SampleMessageResponse{Success: true, Message: "\n"}
		domains, err := message.GetArrayArg("callback_domains")
		if err != nil || len(domains) == 0 {
			response.Success = false
			response.Error = "No callback domains specified"
			return response
		}
		response.Message += "=== mTLS C2 Profile — Raw TLS Socket ===\n\n"
		response.Message += "Protocol: Raw TLS over TCP (no HTTP)\n"
		response.Message += fmt.Sprintf("Target: %s\n\n", domains[0])
		response.Message += "Message Framing: [4-byte big-endian length][payload]\n\n"
		response.Message += "Connection Flow:\n"
		response.Message += "  1. Agent opens TCP connection to C2 server\n"
		response.Message += "  2. TLS handshake with mutual certificate verification\n"
		response.Message += "     - Server presents server_cert.pem (signed by CA)\n"
		response.Message += "     - Agent presents client_cert.pem (signed by same CA)\n"
		response.Message += "  3. Connection stays open (persistent)\n"
		response.Message += "  4. Agent sends: [4-byte length][Mythic agent message bytes]\n"
		response.Message += "  5. Server responds: [4-byte length][Mythic response bytes]\n"
		response.Message += "  6. Repeat from step 4 until disconnect\n\n"
		response.Message += "Network Signature:\n"
		response.Message += "  - Appears as generic TLS traffic (no HTTP metadata)\n"
		response.Message += "  - Only JA3/JA4 fingerprints visible to inspection\n"
		response.Message += "  - Persistent connection (similar to database or API tunnel)\n"
		return response
	},
	HostFileFunction: func(message c2structs.C2HostFileMessage) c2structs.C2HostFileMessageResponse {
		// Raw socket profile does not support HTTP-based file hosting
		return c2structs.C2HostFileMessageResponse{
			Success: false,
			Error:   "File hosting not supported over raw mTLS sockets. Use a separate HTTP-based profile for payload staging.",
		}
	},
	OnContainerStartFunction: func(message sharedStructs.ContainerOnStartMessage) sharedStructs.ContainerOnStartMessageResponse {
		response := sharedStructs.ContainerOnStartMessageResponse{}
		logging.LogInfo("called onStart function", "operation", message.OperationName)
		client := mythicGraphql.NewClient("https://127.0.0.1:7443/graphql/", message.APIToken)
		_, err := GetPayloadsQuery(context.Background(), client)
		if err != nil {
			response.EventLogErrorMessage = fmt.Sprintf("Failed to fetch payloads: %v\n", err)
			return response
		}
		response.RestartInternalServer = true
		return response
	},
}

var mtlsC2Parameters = []c2structs.C2Parameter{
	{
		Name:          "callback_domains",
		Description:   "Callback host:port for the agent to connect to via raw TLS",
		DefaultValue:  []string{"example.com:8443"},
		ParameterType: c2structs.C2_PARAMETER_TYPE_ARRAY,
		Required:      true,
	},
	{
		Name:          "domain_rotation",
		Description:   "How to rotate between callback domains. fail-over tries each in order, round-robin cycles through all.",
		ParameterType: c2structs.C2_PARAMETER_TYPE_CHOOSE_ONE,
		Choices: []string{
			"fail-over",
			"round-robin",
			"random",
		},
	},
	{
		Name:          "failover_threshold",
		Description:   "Number of failed attempts before switching to next domain",
		DefaultValue:  5,
		ParameterType: c2structs.C2_PARAMETER_TYPE_NUMBER,
	},
	{
		Name:          "callback_interval",
		Description:   "Callback Interval in seconds",
		DefaultValue:  10,
		ParameterType: c2structs.C2_PARAMETER_TYPE_NUMBER,
		Required:      false,
		VerifierRegex: "^[0-9]+$",
	},
	{
		Name:          "callback_jitter",
		Description:   "Callback Jitter in percent",
		DefaultValue:  23,
		ParameterType: c2structs.C2_PARAMETER_TYPE_NUMBER,
		Required:      false,
		VerifierRegex: "^[0-9]+$",
	},
	{
		Name:          "encrypted_exchange_check",
		Description:   "Perform Key Exchange",
		DefaultValue:  true,
		ParameterType: c2structs.C2_PARAMETER_TYPE_BOOLEAN,
		Required:      false,
	},
	{
		Name:          "AESPSK",
		Description:   "Encryption Type",
		DefaultValue:  "aes256_hmac",
		ParameterType: c2structs.C2_PARAMETER_TYPE_CHOOSE_ONE,
		Required:      false,
		IsCryptoType:  true,
		Choices: []string{
			"aes256_hmac",
			"none",
		},
	},
	{
		Name:          "killdate",
		Description:   "Date when the agent should stop executing",
		DefaultValue:  365,
		ParameterType: c2structs.C2_PARAMETER_TYPE_DATE,
		Required:      false,
	},
	{
		Name:          "client_cert_pem",
		Description:   "Base64-encoded client certificate PEM (i.e. base64 of the .pem file contents). Leave empty to auto-generate from the server CA.",
		DefaultValue:  "",
		ParameterType: c2structs.C2_PARAMETER_TYPE_STRING,
		Required:      false,
	},
	{
		Name:          "client_key_pem",
		Description:   "Base64-encoded client private key PEM (i.e. base64 of the .pem file contents). Leave empty to auto-generate.",
		DefaultValue:  "",
		ParameterType: c2structs.C2_PARAMETER_TYPE_STRING,
		Required:      false,
	},
	{
		Name:          "ca_cert_pem",
		Description:   "Base64-encoded CA certificate PEM (i.e. base64 of the .pem file contents). Leave empty to auto-fetch from the mTLS server.",
		DefaultValue:  "",
		ParameterType: c2structs.C2_PARAMETER_TYPE_STRING,
		Required:      false,
	},
}

func Initialize() {
	c2structs.AllC2Data.Get("mtls").AddC2Definition(mtlsC2Definition)
	c2structs.AllC2Data.Get("mtls").AddParameters(mtlsC2Parameters)
}
