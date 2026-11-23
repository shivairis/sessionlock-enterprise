package sessionlock

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-resty/resty/v2"
)

// Client is the SessionLock API client
type Client struct {
	baseURL string
	apiKey  string
	client  *resty.Client
}

// NewClient creates a new SessionLock client
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		client: resty.New().
			SetTimeout(30 * time.Second).
			SetHeader("Authorization", "Bearer "+apiKey).
			SetHeader("Content-Type", "application/json"),
	}
}

// RiskScoreComponents represents the breakdown of risk scores
type RiskScoreComponents struct {
	CombinedScore     float64                 `json:"combined_score"`
	HeuristicScore    float64                 `json:"heuristic_score"`
	BehavioralScore   float64                 `json:"behavioral_score"`
	ThreatScore       float64                 `json:"threat_score"`
	BiometricScore    float64                 `json:"biometric_score"`
	Confidence        float64                 `json:"confidence"`
	Threshold         float64                 `json:"threshold"`
	ExceedsThreshold  bool                    `json:"exceeds_threshold"`
	Anomalies         []map[string]interface{} `json:"anomalies"`
	ThreatDetails     map[string]interface{}  `json:"threat_details"`
	BiometricDetails  map[string]interface{}  `json:"biometric_details"`
	ProfileStats      map[string]interface{}  `json:"profile_stats"`
}

// RiskAssessment represents a risk assessment response
type RiskAssessment struct {
	Action     string             `json:"action"`
	RiskScore  RiskScoreComponents `json:"risk_score"`
	Reason     string             `json:"reason"`
	RequiresTOTP bool             `json:"requires_totp"`
	SessionID  string             `json:"session_id"`
}

// SessionContext represents a session
type SessionContext struct {
	SessionID       string                 `json:"session_id"`
	UserID          string                 `json:"user_id"`
	TenantID        string                 `json:"tenant_id"`
	CreatedAt       float64                `json:"created_at"`
	LastActivity    float64                `json:"last_activity"`
	IP              string                 `json:"ip"`
	ASN             string                 `json:"asn"`
	Country         string                 `json:"country"`
	UserAgent       string                 `json:"user_agent"`
	UAFingerprint   string                 `json:"ua_fingerprint"`
	TLSChannel      string                 `json:"tls_channel"`
	TLSFingerprint  string                 `json:"tls_fingerprint"`
	Sensitivity     string                 `json:"sensitivity"`
	Action          string                 `json:"action"`
	Decisions       []map[string]interface{} `json:"decisions"`
	RiskScores      []map[string]interface{} `json:"risk_scores"`
	BiometricFeatures map[string]interface{} `json:"biometric_features"`
	VerifiedSignals map[string]int         `json:"verified_signals"`
	StepUpCount     int                    `json:"step_up_count"`
	Revoked         bool                   `json:"revoked"`
}

// BiometricData represents biometric events
type BiometricData struct {
	Keystrokes []KeystrokeEvent `json:"keystrokes"`
	Mouse      []MouseEvent     `json:"mouse"`
	Touch      []TouchEvent     `json:"touch"`
}

type KeystrokeEvent struct {
	DwellTime  float64 `json:"dwell_time"`
	FlightTime float64 `json:"flight_time"`
	Timestamp  float64 `json:"timestamp"`
}

type MouseEvent struct {
	X           float64 `json:"x"`
	Y           float64 `json:"y"`
	Velocity    float64 `json:"velocity"`
	Acceleration float64 `json:"acceleration"`
	Timestamp   float64 `json:"timestamp"`
}

type TouchEvent struct {
	Pressure     float64 `json:"pressure"`
	Duration     float64 `json:"duration"`
	SwipeVelocity float64 `json:"swipe_velocity"`
	Timestamp    float64 `json:"timestamp"`
}

// ThreatIntelResult represents threat intelligence check result
type ThreatIntelResult struct {
	IP          string   `json:"ip"`
	RiskScore   float64  `json:"risk_score"`
	Confidence  float64  `json:"confidence"`
	Categories  []string `json:"categories"`
	Sources     []string `json:"sources"`
	IsMock      bool     `json:"is_mock"`
}

// AssessRisk performs a risk assessment
func (c *Client) AssessRisk(ctx context.Context, userID, sessionID, tenantID string, contextMap map[string]interface{}, biometrics *BiometricData) (*RiskAssessment, error) {
	payload := map[string]interface{}{
		"user_id":    userID,
		"tenant_id":  tenantID,
		"session_id": sessionID,
	}
	for k, v := range contextMap {
		payload[k] = v
	}
	if biometrics != nil {
		payload["biometrics"] = biometrics
	}

	var result RiskAssessment
	resp, err := c.client.R().
		SetContext(ctx).
		SetBody(payload).
		SetResult(&result).
		Post("/api/v1/risk/assess")
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		return nil, fmt.Errorf("API error: %s", resp.String())
	}
	return &result, nil
}

// VerifyStepUp verifies a step-up challenge
func (c *Client) VerifyStepUp(ctx context.Context, sessionID, userID, totpCode, tenantID string) (map[string]interface{}, error) {
	var result map[string]interface{}
	resp, err := c.client.R().
		SetContext(ctx).
		SetBody(map[string]interface{}{
			"user_id":    userID,
			"tenant_id":  tenantID,
			"totp_code":  totpCode,
		}).
		SetResult(&result).
		Post(fmt.Sprintf("/api/v1/sessions/%s/verify", sessionID))
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		return nil, fmt.Errorf("API error: %s", resp.String())
	}
	return result, nil
}

// GetSession retrieves session details
func (c *Client) GetSession(ctx context.Context, sessionID, tenantID string) (*SessionContext, error) {
	var result SessionContext
	resp, err := c.client.R().
		SetContext(ctx).
		SetResult(&result).
		Get(fmt.Sprintf("/api/v1/sessions/%s", sessionID))
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		return nil, fmt.Errorf("API error: %s", resp.String())
	}
	return &result, nil
}

// CollectBiometrics sends biometric data
func (c *Client) CollectBiometrics(ctx context.Context, userID, sessionID, tenantID string, biometrics *BiometricData) (map[string]interface{}, error) {
	payload := map[string]interface{}{
		"user_id":    userID,
		"tenant_id":  tenantID,
		"session_id": sessionID,
	}
	biometricsJSON, _ := json.Marshal(biometrics)
	var biometricsMap map[string]interface{}
	json.Unmarshal(biometricsJSON, &biometricsMap)
	for k, v := range biometricsMap {
		payload[k] = v
	}

	var result map[string]interface{}
	resp, err := c.client.R().
		SetContext(ctx).
		SetBody(payload).
		SetResult(&result).
		Post("/api/v1/biometrics/collect")
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		return nil, fmt.Errorf("API error: %s", resp.String())
	}
	return result, nil
}

// CheckThreat checks an IP against threat intelligence
func (c *Client) CheckThreat(ctx context.Context, ip, tenantID string) (*ThreatIntelResult, error) {
	var result ThreatIntelResult
	resp, err := c.client.R().
		SetContext(ctx).
		SetBody(map[string]interface{}{
			"ip":         ip,
			"tenant_id":  tenantID,
		}).
		SetResult(&result).
		Post("/api/v1/threat/check")
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		return nil, fmt.Errorf("API error: %s", resp.String())
	}
	return &result, nil
}