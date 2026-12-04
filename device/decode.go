package device

import (
	"encoding/json"

	"github.com/google/uuid"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

// successResponse mirrors models.SuccessResponse JSON (capitalized keys, no tags).
type successResponse struct {
	Code     int
	Message  string
	Response json.RawMessage
}

// DecodeResponse unmarshals a device API body into dest, accepting wrapped or raw JSON.
func DecodeResponse(data []byte, dest any) error {
	if dest == nil {
		return nil
	}
	var wrapped successResponse
	if err := json.Unmarshal(data, &wrapped); err == nil && len(wrapped.Response) > 0 {
		if err := json.Unmarshal(wrapped.Response, dest); err != nil {
			logger.Log(0, "device api: failed to decode wrapped response:", err.Error())
			return err
		}
		return nil
	}
	if err := json.Unmarshal(data, dest); err != nil {
		logger.Log(0, "device api: failed to decode response:", err.Error())
		return err
	}
	return nil
}

type registerPayload struct {
	ServerConf    models.ServerConfig `json:"server_config"`
	RequestedHost schema.Host         `json:"requested_host"`
	Host          schema.Host         `json:"host"`
}

// DecodeRegisterResponse parses a device register response body.
func DecodeRegisterResponse(data []byte) (models.RegisterResponse, error) {
	var payload registerPayload
	var wrapped successResponse
	if err := json.Unmarshal(data, &wrapped); err == nil && len(wrapped.Response) > 0 {
		if err := json.Unmarshal(wrapped.Response, &payload); err != nil {
			return models.RegisterResponse{}, err
		}
	} else if err := json.Unmarshal(data, &payload); err != nil {
		return models.RegisterResponse{}, err
	}

	registerResponse := models.RegisterResponse{
		ServerConf:    payload.ServerConf,
		RequestedHost: payload.RequestedHost,
	}
	if registerResponse.RequestedHost.ID == uuid.Nil && payload.Host.ID != uuid.Nil {
		registerResponse.RequestedHost = payload.Host
	}
	return registerResponse, nil
}
